package captcha

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	ErrUnfinished  = "人机验证未完成，请刷新页面重试。"
	ErrFailed      = "人机验证未通过，请刷新页面重试。"
	ErrUnavailable = "验证服务暂时不可用，请稍后重试。"
)

// Verifier performs fail-closed GateCHA (ALTCHA PoW) verification.
type Verifier struct {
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
		HTTPClient: &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (v *Verifier) Enabled() bool {
	return v != nil && v.APIKey != "" && v.PublicURL != "" && v.InternalURL != ""
}

func (v *Verifier) ChallengeURL() string {
	if !v.Enabled() {
		return ""
	}
	return v.PublicURL + "/api/v1/challenge?apiKey=" + url.QueryEscape(v.APIKey)
}

// Verify checks the ALTCHA payload against GateCHA's verify endpoint.
// Fails closed when payload is empty, verification fails, or GateCHA is unreachable.
func (v *Verifier) Verify(payload string) error {
	if !v.Enabled() {
		return nil
	}
	if strings.TrimSpace(payload) == "" {
		return errors.New(ErrUnfinished)
	}
	body, err := json.Marshal(map[string]string{"payload": payload})
	if err != nil {
		return errors.New(ErrUnavailable)
	}
	u := v.InternalURL + "/api/v1/verify?apiKey=" + url.QueryEscape(v.APIKey)
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return errors.New(ErrUnavailable)
	}
	req.Header.Set("Content-Type", "application/json")

	hc := v.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		log.Printf("captcha: GateCHA 不可达: %v", err)
		return errors.New(ErrUnavailable)
	}
	defer resp.Body.Close()

	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	var r struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		log.Printf("captcha: GateCHA 响应异常: %s", truncate(string(b), 120))
		return errors.New(ErrUnavailable)
	}
	if !r.OK {
		return errors.New(ErrFailed)
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
