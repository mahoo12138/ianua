package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// ---------- 数据结构：只声明用得到的字段 ----------

type Msg struct {
	ID   int    `json:"id"`
	Text string `json:"text"`
	Type string `json:"type"`
}

type Text struct {
	ID   int    `json:"id"`
	Text string `json:"text"`
	Type string `json:"type"`
}

type Node struct {
	Type       string         `json:"type"`
	Group      string         `json:"group"`
	Attributes map[string]any `json:"attributes"`
	Messages   []Msg          `json:"messages"`
	Meta       struct {
		Label *Text `json:"label"`
	} `json:"meta"`
}

type UI struct {
	Action   string `json:"action"`
	Method   string `json:"method"`
	Nodes    []Node `json:"nodes"`
	Messages []Msg  `json:"messages"`
}

type Identity struct {
	ID     string         `json:"id"`
	Traits map[string]any `json:"traits"`
}

type Session struct {
	ID        string    `json:"id"`
	Active    bool      `json:"active"`
	Identity  *Identity `json:"identity"`
	ExpiresAt string    `json:"expires_at"`
}

type Flow struct {
	ID       string     `json:"id"`
	Type     string     `json:"type"`
	UI       UI         `json:"ui"`
	State    string     `json:"state"`
	Session  *Session   `json:"session"`
	Identity *Identity  `json:"identity"`
	Error    *KratosErr `json:"error"`
}

type KratosErr struct {
	ID      string `json:"id"`
	Code    int    `json:"code"`
	Status  string `json:"status"`
	Message string `json:"message"`
	Reason  string `json:"reason"`
}

// ---------- HTTP 基础设施 ----------

type apiResp struct {
	code int
	body []byte
	hdr  http.Header
}

func call(method, rawURL, cookie string, payload any) (*apiResp, error) {
	var rdr io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, rawURL, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	r, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	return &apiResp{code: r.StatusCode, body: b, hdr: r.Header}, nil
}

func (r *apiResp) decode(v any) error {
	if len(r.body) == 0 {
		return nil
	}
	if err := json.Unmarshal(r.body, v); err != nil {
		return fmt.Errorf("decode: %w (body=%s)", err, truncate(string(r.body), 200))
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// kratosErrFrom 把 Kratos 的错误响应体拼成人类可读的 error
func kratosErrFrom(r *apiResp) error {
	var e struct {
		Error *KratosErr `json:"error"`
	}
	_ = json.Unmarshal(r.body, &e)
	if e.Error != nil && e.Error.Message != "" {
		if e.Error.Reason != "" {
			return fmt.Errorf("%s（%s）", e.Error.Message, e.Error.Reason)
		}
		return fmt.Errorf("%s", e.Error.Message)
	}
	return fmt.Errorf("kratos 返回 %d: %s", r.code, truncate(string(r.body), 160))
}

// ---------- Kratos API ----------

func kp(p string) string { return kratosURL + p }

// whoami：有有效 session 返回它，否则 nil
func whoami(cookie string) *Session {
	r, err := call("GET", kp("/sessions/whoami"), cookie, nil)
	if err != nil || r.code != 200 {
		return nil
	}
	var s Session
	if r.decode(&s) != nil || !s.Active {
		return nil
	}
	return &s
}

// forwardCookies 把 Kratos 下发的 Set-Cookie 原样转给浏览器。
// 关键：Kratos 的 CSRF 是 double-submit cookie 校验，flow 内嵌 csrf_token 的同时
// 会下发 csrf_token_<hash> cookie；由服务端代取 flow 时必须把它透传给浏览器，
// 否则表单提交必然 security_csrf_violation(403)。
func forwardCookies(w http.ResponseWriter, r *apiResp) {
	for _, c := range r.hdr.Values("Set-Cookie") {
		w.Header().Add("Set-Cookie", c)
	}
}

// startFlow 开一个新的浏览器 flow。
// 带 Accept: application/json 时 Kratos 直接返回 flow 对象（200）；
// 老版本或强制跳转时退回解析 Location 里的 flow id。
func startFlow(w http.ResponseWriter, kind, cookie, returnTo string) (*Flow, error) {
	u := kp("/self-service/" + kind + "/browser")
	if returnTo != "" {
		u += "?return_to=" + url.QueryEscape(returnTo)
	}
	r, err := call("GET", u, cookie, nil)
	if err != nil {
		return nil, err
	}
	forwardCookies(w, r)
	if r.code == 200 {
		var f Flow
		if err := r.decode(&f); err != nil {
			return nil, err
		}
		return &f, nil
	}
	if r.code >= 300 && r.code < 400 {
		loc := r.hdr.Get("Location")
		pu, err := url.Parse(loc)
		if err != nil {
			return nil, err
		}
		id := pu.Query().Get("flow")
		if id == "" {
			return nil, fmt.Errorf("重定向里没有 flow 参数: %s", loc)
		}
		return getFlow(w, kind, id, cookie)
	}
	return nil, kratosErrFrom(r)
}

func getFlow(w http.ResponseWriter, kind, id, cookie string) (*Flow, error) {
	r, err := call("GET", kp("/self-service/"+kind+"/flows?id="+url.QueryEscape(id)), cookie, nil)
	if err != nil {
		return nil, err
	}
	forwardCookies(w, r)
	if r.code != 200 {
		return nil, kratosErrFrom(r)
	}
	var f Flow
	if err := r.decode(&f); err != nil {
		return nil, err
	}
	return &f, nil
}

func getError(id string) *KratosErr {
	r, err := call("GET", kp("/self-service/errors?id="+url.QueryEscape(id)), "", nil)
	if err != nil || r.code != 200 {
		return nil
	}
	var e KratosErr
	if r.decode(&e) != nil {
		return nil
	}
	return &e
}

// kratosLogoutURL 取一次性登出地址（GET 它即清 session cookie）
func kratosLogoutURL(cookie, returnTo string) string {
	u := kp("/self-service/logout/browser")
	if returnTo != "" {
		u += "?return_to=" + url.QueryEscape(returnTo)
	}
	r, err := call("GET", u, cookie, nil)
	if err != nil || r.code != 200 {
		return ""
	}
	var v struct {
		LogoutURL string `json:"logout_url"`
	}
	if r.decode(&v) != nil {
		return ""
	}
	return v.LogoutURL
}

// ---------- OIDC claims ----------

// claimsOf 把 Kratos identity traits 摊平成 OIDC claims
func claimsOf(id *Identity) map[string]any {
	c := map[string]any{}
	if id == nil {
		return c
	}
	c["sub"] = id.ID
	for k, v := range id.Traits {
		c[k] = v
	}
	if e, ok := id.Traits["email"].(string); ok && e != "" {
		c["email"] = e
		c["email_verified"] = true
		if _, has := c["preferred_username"]; !has {
			c["preferred_username"] = e
		}
	}
	// name 在 schema 里是对象 {first,last}，OIDC 需要扁平字符串
	if nm, ok := id.Traits["name"].(map[string]any); ok {
		first, _ := nm["first"].(string)
		last, _ := nm["last"].(string)
		full := strings.TrimSpace(first + " " + last)
		if full != "" {
			c["name"] = full
		}
		if first != "" {
			c["given_name"] = first
		}
		if last != "" {
			c["family_name"] = last
		}
	} else if s, ok := id.Traits["name"].(string); ok && s != "" {
		c["name"] = s
	}
	return c
}

// nameOf 从 traits 里取展示名（姓名优先，退化到邮箱）
func nameOf(traits map[string]any) string {
	if traits == nil {
		return ""
	}
	if nm, ok := traits["name"].(map[string]any); ok {
		first, _ := nm["first"].(string)
		last, _ := nm["last"].(string)
		if s := strings.TrimSpace(first + " " + last); s != "" {
			return s
		}
	}
	if e, ok := traits["email"].(string); ok {
		return e
	}
	return ""
}
