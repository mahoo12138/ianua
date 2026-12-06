package captcha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"ianua/internal/safenet"
)

const (
	ErrUnfinished  = "人机验证未完成，请刷新页面重试。"
	ErrFailed      = "人机验证未通过，请刷新页面重试。"
	ErrUnavailable = "验证服务暂时不可用，请稍后重试。"
)

var (
	ErrCaptchaUnfinished  = errors.New(ErrUnfinished)
	ErrCaptchaFailed      = errors.New(ErrFailed)
	ErrCaptchaUnavailable = errors.New(ErrUnavailable)
)

// Verifier performs fail-closed GateCHA (ALTCHA PoW) verification.
type Verifier struct {
	mu          sync.RWMutex
	APIKey      string
	PublicURL   string
	InternalURL string
	HTTPClient  *http.Client
}

func New(apiKey, publicURL, internalURL string) *Verifier {
	return &Verifier{
		APIKey:      strings.TrimSpace(apiKey),
		PublicURL:   strings.TrimRight(strings.TrimSpace(publicURL), "/"),
		InternalURL: strings.TrimRight(strings.TrimSpace(internalURL), "/"),
		HTTPClient:  safenet.DefaultPolicy().NewHTTPClient(15 * time.Second),
	}
}

func (v *Verifier) Configure(apiKey, publicURL, internalURL string) {
	if v == nil {
		return
	}
	v.mu.Lock()
	v.APIKey = strings.TrimSpace(apiKey)
	v.PublicURL = strings.TrimRight(strings.TrimSpace(publicURL), "/")
	v.InternalURL = strings.TrimRight(strings.TrimSpace(internalURL), "/")
	v.mu.Unlock()
}

func (v *Verifier) snapshot() (apiKey, publicURL, internalURL string, hc *http.Client) {
	if v == nil {
		return "", "", "", nil
	}
	v.mu.RLock()
	apiKey = v.APIKey
	publicURL = v.PublicURL
	internalURL = v.InternalURL
	hc = v.HTTPClient
	v.mu.RUnlock()
	return apiKey, publicURL, internalURL, hc
}

func (v *Verifier) GetPublicURL() string {
	_, publicURL, _, _ := v.snapshot()
	return publicURL
}

func (v *Verifier) endpointBase() (apiKey, baseURL string, hc *http.Client) {
	apiKey, publicURL, internalURL, hc := v.snapshot()
	baseURL = internalURL
	if baseURL == "" {
		baseURL = publicURL
	}
	return apiKey, baseURL, hc
}

func (v *Verifier) Enabled() bool {
	apiKey, baseURL, _ := v.endpointBase()
	return v != nil && apiKey != "" && baseURL != ""
}

// FetchChallenge retrieves an ALTCHA PoW challenge from GateCHA server-side so
// GATECHA_API_KEY is never exposed to browsers or HTML templates.
func (v *Verifier) FetchChallenge(ctx context.Context) ([]byte, error) {
	apiKey, baseURL, hc := v.endpointBase()
	if apiKey == "" || baseURL == "" {
		return nil, errors.New("GateCHA 未配置完整（需要 API Key 与服务地址）")
	}
	u := baseURL + "/api/v1/challenge?apiKey=" + url.QueryEscape(apiKey)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if hc == nil {
		hc = safenet.DefaultPolicy().NewHTTPClient(15 * time.Second)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连接 GateCHA 失败: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode != http.StatusOK {
		log.Printf("captcha: GateCHA 挑战请求异常 status=%d body=%s", resp.StatusCode, truncate(string(b), 120))
		return nil, &safenet.UpstreamStatusError{Service: "GateCHA", StatusCode: resp.StatusCode}
	}
	var payload map[string]any
	if err := json.Unmarshal(b, &payload); err != nil {
		return nil, errors.New("GateCHA 响应格式无效")
	}
	if _, ok := payload["challenge"]; !ok {
		return nil, errors.New("GateCHA 响应缺少 challenge 字段")
	}
	return b, nil
}

// TestConnection checks GateCHA reachability and API key validity against InternalURL.
func (v *Verifier) TestConnection(ctx context.Context) error {
	_, err := v.FetchChallenge(ctx)
	return err
}

// Verify checks the ALTCHA payload against GateCHA's verify endpoint.
// Fails closed when payload is empty, verification fails, or GateCHA is unreachable.
func (v *Verifier) Verify(payload string) error {
	apiKey, baseURL, hc := v.endpointBase()
	if apiKey == "" || baseURL == "" {
		return nil
	}
	if strings.TrimSpace(payload) == "" {
		return ErrCaptchaUnfinished
	}
	body, err := json.Marshal(map[string]string{"payload": payload})
	if err != nil {
		return ErrCaptchaUnavailable
	}
	u := baseURL + "/api/v1/verify?apiKey=" + url.QueryEscape(apiKey)
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return ErrCaptchaUnavailable
	}
	req.Header.Set("Content-Type", "application/json")

	if hc == nil {
		hc = safenet.DefaultPolicy().NewHTTPClient(15 * time.Second)
	}
	resp, err := hc.Do(req)
	if err != nil {
		log.Printf("captcha: GateCHA 不可达: %v", err)
		return ErrCaptchaUnavailable
	}
	defer resp.Body.Close()

	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	var r struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		log.Printf("captcha: GateCHA 响应异常: %s", truncate(string(b), 120))
		return ErrCaptchaUnavailable
	}
	if !r.OK {
		return ErrCaptchaFailed
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
