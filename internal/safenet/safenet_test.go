package safenet

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestPolicyBlocksLoopbackPrivateAndMetadata(t *testing.T) {
	p := DefaultPolicy()
	blocked := []string{
		"127.0.0.1",
		"127.0.1.5",
		"::1",
		"::ffff:127.0.0.1",
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"100.100.100.200",
		"fd00:ec2::254",
		"fe80::1",
		"10.0.0.5",
		"172.16.0.1",
		"192.168.1.10",
		"100.64.0.1",
		"fc00::1",
		"0.0.0.0",
		"224.0.0.1",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if err := p.CheckIP(addr); !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("CheckIP(%s) = %v, want ErrBlockedAddress", raw, err)
		}
	}

	allowed := []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if err := p.CheckIP(addr); err != nil {
			t.Fatalf("CheckIP(%s) unexpected error: %v", raw, err)
		}
	}
}

func TestPolicyAllowlistPermitsPrivateButNeverMetadata(t *testing.T) {
	p := NewPolicy(ParseCIDRList("172.16.0.0/12, 192.168.1.10, 169.254.169.254/32"))

	if err := p.CheckIP(netip.MustParseAddr("172.18.0.5")); err != nil {
		t.Fatalf("allowlisted private CIDR should be permitted: %v", err)
	}
	if err := p.CheckIP(netip.MustParseAddr("192.168.1.10")); err != nil {
		t.Fatalf("allowlisted single private IP should be permitted: %v", err)
	}
	if err := p.CheckIP(netip.MustParseAddr("10.0.0.1")); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("non-allowlisted private IP should stay blocked: %v", err)
	}
	// Cloud metadata MUST remain blocked even if accidentally listed in allowlist.
	if err := p.CheckIP(netip.MustParseAddr("169.254.169.254")); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("cloud metadata IP must always be blocked: %v", err)
	}
}

func TestValidateHostRejectsLocalhostAndNumericObfuscation(t *testing.T) {
	p := DefaultPolicy()
	badHosts := []string{
		"",
		"localhost",
		"LOCALHOST.",
		"sub.localhost",
		"metadata.google.internal",
		"127.0.0.1",
		"169.254.169.254",
		"10.1.2.3",
		"2130706433",     // decimal 127.0.0.1
		"0x7f000001",     // hex 127.0.0.1
		"0177.0.0.1",     // octal 127.0.0.1
		"127.1",          // shorthand IPv4
	}
	for _, h := range badHosts {
		if err := p.ValidateHost(h); !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("ValidateHost(%q) = %v, want ErrBlockedAddress", h, err)
		}
	}
	for _, h := range []string{"s3.amazonaws.com", "smtp.qq.com", "1.1.1.1"} {
		if err := p.ValidateHost(h); err != nil {
			t.Fatalf("ValidateHost(%q) unexpected error: %v", h, err)
		}
	}
}

func TestHTTPClientBlocksLoopbackDialAndRedirects(t *testing.T) {
	// 1. Default policy's DialControl blocks loopback/metadata/private right before connect(2).
	ctrl := DefaultPolicy().DialControl()
	for _, target := range []string{"127.0.0.1:80", "[::1]:443", "169.254.169.254:80", "10.0.0.1:9000"} {
		if err := ctrl("tcp", target, nil); !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("DialControl(%q) = %v, want ErrBlockedAddress", target, err)
		}
	}
	if err := ctrl("tcp", "1.1.1.1:443", nil); err != nil {
		t.Fatalf("DialControl(1.1.1.1:443) unexpected error: %v", err)
	}

	// 2. Default policy HTTPClient rejects dialing loopback via DialControl.
	strictClient := DefaultPolicy().NewHTTPClient(3 * time.Second)
	if _, err := strictClient.Get("http://127.0.0.1:1/test"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("strictClient.Get(loopback) = %v, want ErrBlockedAddress", err)
	}

	// 3. NewHTTPClient strictly rejects 3xx redirects via CheckRedirect without following.
	followed := false
	c := DefaultPolicy().NewHTTPClient(3 * time.Second)
	c.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "169.254.169.254" {
			followed = true
		}
		h := make(http.Header)
		h.Set("Location", "http://169.254.169.254/latest/meta-data/")
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     h,
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    r,
		}, nil
	})
	_, err := c.Get("https://s3.example.com/probe")
	if !errors.Is(err, ErrRedirectBlocked) || followed {
		t.Fatalf("c.Get(redirect) = %v (followed=%v), want ErrRedirectBlocked", err, followed)
	}
}

func TestSanitizeErrorHidesRawInternals(t *testing.T) {
	if msg := SanitizeError(ErrBlockedAddress); !strings.Contains(msg, "安全策略") {
		t.Fatalf("unexpected blocked msg: %q", msg)
	}
	if msg := SanitizeError(ErrRedirectBlocked); !strings.Contains(msg, "重定向") {
		t.Fatalf("unexpected redirect msg: %q", msg)
	}
	if msg := SanitizeError(&UpstreamStatusError{Service: "GateCHA", StatusCode: 403}); !strings.Contains(msg, "HTTP 403") {
		t.Fatalf("unexpected status msg: %q", msg)
	}
	if msg := SanitizeError(context.DeadlineExceeded); !strings.Contains(msg, "超时") {
		t.Fatalf("unexpected timeout msg: %q", msg)
	}
	secretErr := errors.New("internal secret banner: root:password@10.0.0.5")
	if msg := SanitizeError(secretErr); strings.Contains(msg, "secret") || strings.Contains(msg, "10.0.0.5") {
		t.Fatalf("SanitizeError leaked raw error: %q", msg)
	}
}
