package captcha

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestVerifierDisabled(t *testing.T) {
	v := New("", "", "")
	if v.Enabled() {
		t.Fatal("should be disabled when config empty")
	}
	if err := v.Verify(""); err != nil {
		t.Fatalf("disabled verifier should allow empty payload, got %v", err)
	}
}

func TestVerifierFlows(t *testing.T) {
	var seen []string
	var okResp bool
	var errResp error

	v := New("gk_test", "https://cap.example.com", "http://gatecha.internal")
	v.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Query().Get("apiKey") != "gk_test" {
				t.Fatalf("missing apiKey in url: %s", r.URL.String())
			}
			if r.URL.Path == "/api/v1/challenge" {
				if errResp != nil {
					return nil, errResp
				}
				b := `{"algorithm":"SHA-256","challenge":"c123","maxnumber":10000,"salt":"s1","signature":"sig"}`
				return &http.Response{
					StatusCode: 200,
					Body:       io.NopCloser(strings.NewReader(b)),
					Header:     make(http.Header),
				}, nil
			}
			if r.URL.Path != "/api/v1/verify" {
				t.Fatalf("unexpected url: %s", r.URL.String())
			}
			var body struct {
				Payload string `json:"payload"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			seen = append(seen, body.Payload)
			if errResp != nil {
				return nil, errResp
			}
			respBody, _ := json.Marshal(map[string]any{"ok": okResp})
			return &http.Response{
				StatusCode: 200,
				Body:       io.NopCloser(strings.NewReader(string(respBody))),
				Header:     make(http.Header),
			}, nil
		}),
	}

	if !v.Enabled() {
		t.Fatal("should be enabled")
	}
	chBytes, err := v.FetchChallenge(context.Background())
	if err != nil || !strings.Contains(string(chBytes), `"challenge":"c123"`) || strings.Contains(string(chBytes), "gk_test") {
		t.Fatalf("FetchChallenge = %q, err=%v", string(chBytes), err)
	}

	// Empty payload -> rejected without calling upstream
	if err := v.Verify(""); err == nil || err.Error() != ErrUnfinished {
		t.Fatalf("empty payload got %v", err)
	}
	if len(seen) != 0 {
		t.Fatalf("empty payload should not call GateCHA")
	}

	// Rejected solution
	okResp = false
	if err := v.Verify("bad-pow"); err == nil || err.Error() != ErrFailed {
		t.Fatalf("bad pow got %v", err)
	}

	// Network failure -> fail closed
	errResp = errors.New("connection refused")
	if err := v.Verify("good-pow"); err == nil || err.Error() != ErrUnavailable {
		t.Fatalf("network error got %v", err)
	}

	// Valid solution
	errResp = nil
	okResp = true
	if err := v.Verify("good-pow"); err != nil {
		t.Fatalf("valid pow should succeed, got %v", err)
	}
	if len(seen) != 3 || seen[2] != "good-pow" {
		t.Fatalf("unexpected seen payloads: %v", seen)
	}
}
