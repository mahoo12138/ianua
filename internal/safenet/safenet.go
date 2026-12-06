package safenet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	// ErrBlockedAddress is returned when a target host or resolved IP violates the outbound SSRF policy.
	ErrBlockedAddress = errors.New("目标地址不被出站安全策略允许")
	// ErrRedirectBlocked is returned when an outbound HTTP client receives a 3xx redirect.
	ErrRedirectBlocked = errors.New("出站请求禁止自动跟随重定向")
)

// UpstreamStatusError carries only the HTTP status code from a remote integration
// without leaking raw response bodies to API callers.
type UpstreamStatusError struct {
	Service    string
	StatusCode int
}

func (e *UpstreamStatusError) Error() string {
	if e.Service != "" {
		return fmt.Sprintf("%s 返回状态码 HTTP %d", e.Service, e.StatusCode)
	}
	return fmt.Sprintf("上游服务返回状态码 HTTP %d", e.StatusCode)
}

var (
	// Always blocked: cloud metadata endpoints, link-local, unspecified, multicast, broadcast.
	alwaysBlockedPrefixes = mustParsePrefixes(
		"0.0.0.0/8",          // RFC 1122 unspecified / "this network"
		"169.254.0.0/16",     // IPv4 link-local & AWS/GCP/Azure metadata (169.254.169.254)
		"100.100.100.200/32", // Alibaba Cloud metadata
		"224.0.0.0/4",        // IPv4 multicast
		"240.0.0.0/4",        // Reserved / broadcast
		"::/128",             // IPv6 unspecified
		"fe80::/10",          // IPv6 link-local
		"fd00:ec2::254/128",  // AWS IPv6 IMDS
		"ff00::/8",           // IPv6 multicast
	)

	// Blocked unless explicitly allowlisted via OUTBOUND_ALLOW_CIDRS.
	defaultBlockedPrefixes = mustParsePrefixes(
		"127.0.0.0/8",   // IPv4 loopback
		"::1/128",       // IPv6 loopback
		"10.0.0.0/8",    // RFC 1918
		"172.16.0.0/12", // RFC 1918
		"192.168.0.0/16", // RFC 1918
		"100.64.0.0/10", // RFC 6598 CGNAT
		"fc00::/7",      // RFC 4193 IPv6 ULA
	)

	blockedHostnames = map[string]bool{
		"localhost":                true,
		"localhost.localdomain":    true,
		"ip6-localhost":            true,
		"ip6-loopback":             true,
		"metadata.google.internal": true,
		"metadata.goog":            true,
		"metadata":                 true,
		"instance-data":            true,
	}
)

func mustParsePrefixes(raws ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raws))
	for _, r := range raws {
		out = append(out, netip.MustParsePrefix(r))
	}
	return out
}

// ParseCIDRList parses a comma-separated list of CIDR prefixes or single IP addresses.
func ParseCIDRList(raw string) []netip.Prefix {
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out
}

// Policy enforces outbound SSRF protections on both pre-save host validation and dial-time IP checks.
type Policy struct {
	AllowedCIDRs []netip.Prefix
}

// NewPolicy constructs a Policy with optional explicitly allowed private/internal CIDRs.
func NewPolicy(allowed []netip.Prefix) *Policy {
	cp := make([]netip.Prefix, len(allowed))
	copy(cp, allowed)
	return &Policy{AllowedCIDRs: cp}
}

// DefaultPolicy returns a strict Policy blocking loopback, private networks, and cloud metadata.
func DefaultPolicy() *Policy {
	return &Policy{}
}

// CheckIP verifies whether a resolved IP address is permitted under this policy.
func (p *Policy) CheckIP(addr netip.Addr) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: 无效的 IP 地址", ErrBlockedAddress)
	}
	addr = addr.Unmap()
	for _, pfx := range alwaysBlockedPrefixes {
		if pfx.Contains(addr) {
			return fmt.Errorf("%w: 禁止访问元数据或链路本地地址", ErrBlockedAddress)
		}
	}
	if p != nil {
		for _, allowed := range p.AllowedCIDRs {
			if allowed.Contains(addr) {
				return nil
			}
		}
	}
	for _, pfx := range defaultBlockedPrefixes {
		if pfx.Contains(addr) {
			return fmt.Errorf("%w: 禁止访问环回或未放行的内网地址", ErrBlockedAddress)
		}
	}
	if !addr.IsGlobalUnicast() {
		return fmt.Errorf("%w: 非公网单播地址", ErrBlockedAddress)
	}
	return nil
}

// ValidateHost checks a configured hostname or literal IP before persisting or dialing.
// Note: DNS-based hosts are still verified again at dial time via DialControl against DNS rebinding.
func (p *Policy) ValidateHost(host string) error {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if h == "" || strings.ContainsAny(h, " \t\r\n/@\\") {
		return fmt.Errorf("%w: 主机名无效", ErrBlockedAddress)
	}
	if blockedHostnames[h] || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".internal.cloudapp.net") {
		return fmt.Errorf("%w: 禁止使用本地或云元数据主机名", ErrBlockedAddress)
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return p.CheckIP(addr)
	}
	// Reject non-canonical numeric IPv4 forms (e.g. decimal 2130706433, hex 0x7f000001, octal 0177.0.0.1).
	if isNumericIPv4Obfuscation(h) {
		return fmt.Errorf("%w: 禁止使用非常规数字 IP 表示法", ErrBlockedAddress)
	}
	return nil
}

func isNumericIPv4Obfuscation(h string) bool {
	if _, err := strconv.ParseUint(h, 0, 64); err == nil {
		return true
	}
	parts := strings.Split(h, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		if _, err := strconv.ParseUint(part, 0, 32); err != nil {
			return false
		}
	}
	return true
}

// DialControl returns a net.Dialer.Control hook that validates the resolved peer IP right before connect(2),
// defeating DNS rebinding attacks.
func (p *Policy) DialControl() func(network, address string, c syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("%w: 无法解析目标地址", ErrBlockedAddress)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("%w: 无法解析目标 IP", ErrBlockedAddress)
		}
		return p.CheckIP(addr)
	}
}

// NewDialer constructs a net.Dialer protected by this policy's DialControl.
func (p *Policy) NewDialer(timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control:   p.DialControl(),
	}
}

// NewHTTPClient constructs an *http.Client that enforces outbound IP controls and blocks 3xx redirects.
func (p *Policy) NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialTimeout := timeout
	if dialTimeout > 10*time.Second {
		dialTimeout = 10 * time.Second
	}
	dialer := p.NewDialer(dialTimeout)
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrRedirectBlocked
		},
	}
}

// SanitizeError maps low-level network/integration failures into safe, abstract messages
// suitable for returning to admin API clients without leaking internal response bodies or banners.
func SanitizeError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrBlockedAddress) {
		return "目标地址被出站安全策略拦截（默认禁止环回、云元数据及未放行的内网地址）。"
	}
	if errors.Is(err, ErrRedirectBlocked) {
		return "目标服务返回了重定向响应，出于安全策略已拒绝自动跟随。"
	}
	var statusErr *UpstreamStatusError
	if errors.As(err, &statusErr) {
		return fmt.Sprintf("目标服务返回异常状态码 HTTP %d，请检查地址或凭据配置。", statusErr.StatusCode)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "连接目标服务超时，请检查网络可达性与端口配置。"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "连接目标服务超时，请检查网络可达性与端口配置。"
	}
	return "连通性检查失败，请检查配置参数或查看服务端日志。"
}
