package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"mime"
	"net"
	"net/smtp"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"ianua/internal/safenet"
	"ianua/internal/store"
)

// EmailRenderer renders an email template into subject and plain-text body.
type EmailRenderer interface {
	RenderEmail(name string, data any) (subject, body string, err error)
}

// Mailer sends transactional emails over SMTP/SMTPS and logs every attempt to SQLite.
type Mailer struct {
	mu       sync.RWMutex
	SMTPURI  string
	FromAddr string
	SiteName string
	Store    *store.Store
	Renderer EmailRenderer
	DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)
}

func New(smtpURI, fromAddr, siteName string, st *store.Store, renderer EmailRenderer) *Mailer {
	d := safenet.DefaultPolicy().NewDialer(10 * time.Second)
	return &Mailer{
		SMTPURI:  strings.TrimSpace(smtpURI),
		FromAddr: strings.TrimSpace(fromAddr),
		SiteName: siteName,
		Store:    st,
		Renderer: renderer,
		DialFunc: d.DialContext,
	}
}

func (m *Mailer) Configure(smtpURI, fromAddr, siteName string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.SMTPURI = strings.TrimSpace(smtpURI)
	m.FromAddr = strings.TrimSpace(fromAddr)
	if strings.TrimSpace(siteName) != "" {
		m.SiteName = strings.TrimSpace(siteName)
	}
	m.mu.Unlock()
}

func (m *Mailer) snapshot() (smtpURI, fromAddr, siteName string) {
	if m == nil {
		return "", "", ""
	}
	m.mu.RLock()
	smtpURI = m.SMTPURI
	fromAddr = m.FromAddr
	siteName = m.SiteName
	m.mu.RUnlock()
	return smtpURI, fromAddr, siteName
}

func (m *Mailer) Enabled() bool {
	uri, _, _ := m.snapshot()
	return m != nil && uri != ""
}

// SendCode renders templateType (e.g. "recovery_code", "verification_code") and delivers it to recipient.
func (m *Mailer) SendCode(ctx context.Context, templateType, recipient, code string, ttlMinutes int) error {
	uri, from, site := m.snapshot()
	data := map[string]any{
		"SiteName":   site,
		"Recipient":  recipient,
		"Code":       code,
		"TTLMinutes": ttlMinutes,
	}
	subject, body, err := m.Renderer.RenderEmail(templateType+".txt", data)
	if err != nil {
		m.record(ctx, recipient, templateType, templateType, "failed", err.Error())
		return err
	}
	if subject == "" {
		subject = site + " 验证码"
	}

	if uri == "" {
		err := errors.New("SMTP 未配置")
		log.Printf("mail: 跳过发送 %s 至 %s（%v）", templateType, recipient, err)
		m.record(ctx, recipient, templateType, subject, "failed", err.Error())
		return err
	}

	if err := m.deliverWith(ctx, uri, from, site, recipient, subject, body); err != nil {
		log.Printf("mail: 发送 %s 至 %s 失败: %v", templateType, recipient, err)
		m.record(ctx, recipient, templateType, subject, "failed", err.Error())
		return err
	}
	m.record(ctx, recipient, templateType, subject, "sent", "")
	return nil
}

// SendLoginCode delivers both an OTP code and a magic link URL for passwordless email sign-in.
func (m *Mailer) SendLoginCode(ctx context.Context, recipient, code, magicURL string, ttlMinutes int) error {
	uri, from, site := m.snapshot()
	data := map[string]any{
		"SiteName":   site,
		"Recipient":  recipient,
		"Code":       code,
		"MagicURL":   magicURL,
		"TTLMinutes": ttlMinutes,
	}
	subject, body, err := m.Renderer.RenderEmail("login_code.txt", data)
	if err != nil {
		m.record(ctx, recipient, "login_code", "login_code", "failed", err.Error())
		return err
	}
	if subject == "" {
		subject = site + " 登录验证码与直达链接"
	}
	if uri == "" {
		err := errors.New("SMTP 未配置")
		log.Printf("mail: 跳过发送 login_code 至 %s（%v）", recipient, err)
		m.record(ctx, recipient, "login_code", subject, "failed", err.Error())
		return err
	}
	if err := m.deliverWith(ctx, uri, from, site, recipient, subject, body); err != nil {
		log.Printf("mail: 发送 login_code 至 %s 失败: %v", recipient, err)
		m.record(ctx, recipient, "login_code", subject, "failed", err.Error())
		return err
	}
	m.record(ctx, recipient, "login_code", subject, "sent", "")
	return nil
}

// SendTest delivers a diagnostic test email to verify SMTP connectivity and credentials.
func (m *Mailer) SendTest(ctx context.Context, recipient string) error {
	uri, from, site := m.snapshot()
	if site == "" {
		site = "ianua"
	}
	subject := site + " SMTP 连通性测试"
	body := fmt.Sprintf("这是一封来自 %s 的 SMTP 连通性测试邮件（发送时间：%s）。",
		site, time.Now().UTC().Format(time.RFC3339))
	if uri == "" {
		err := errors.New("SMTP 未配置")
		m.record(ctx, recipient, "test", subject, "failed", err.Error())
		return err
	}
	if err := m.deliverWith(ctx, uri, from, site, recipient, subject, body); err != nil {
		m.record(ctx, recipient, "test", subject, "failed", err.Error())
		return err
	}
	m.record(ctx, recipient, "test", subject, "sent", "")
	return nil
}

func (m *Mailer) record(ctx context.Context, recipient, templateType, subject, status, errMsg string) {
	if m.Store == nil {
		return
	}
	_ = m.Store.InsertMailLog(ctx, &store.MailLog{
		ID:           uuid.NewString(),
		Recipient:    recipient,
		TemplateType: templateType,
		Subject:      subject,
		Status:       status,
		ErrorMsg:     errMsg,
	})
}

func (m *Mailer) deliverWith(ctx context.Context, smtpURI, fromCfg, siteName, to, subject, body string) error {
	u, err := url.Parse(smtpURI)
	if err != nil {
		return fmt.Errorf("解析 SMTP URI 失败: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "smtp" && scheme != "smtps" {
		return fmt.Errorf("不支持的 SMTP 协议: %q", u.Scheme)
	}

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if scheme == "smtps" {
			port = "465"
		} else {
			port = "587"
		}
	}
	addr := net.JoinHostPort(host, port)

	q := u.Query()
	disableSTARTTLS := parseBool(q.Get("disable_starttls"))
	skipVerify := parseBool(q.Get("skip_ssl_verify"))
	tlsCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: skipVerify,
		MinVersion:         tls.VersionTLS12,
	}

	dial := m.DialFunc
	if dial == nil {
		d := safenet.DefaultPolicy().NewDialer(10 * time.Second)
		dial = d.DialContext
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("连接 SMTP %s 失败: %w", addr, err)
	}
	if scheme == "smtps" {
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return fmt.Errorf("SMTPS 握手失败: %w", err)
		}
		conn = tlsConn
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("初始化 SMTP 客户端失败: %w", err)
	}
	defer client.Close()

	if scheme == "smtp" && !disableSTARTTLS {
		ok, _ := client.Extension("STARTTLS")
		if !ok {
			return errors.New("SMTP 服务器不支持 STARTTLS（已拒绝明文降级；如确需明文内网中继请显式配置 disable_starttls=true）")
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("STARTTLS 失败: %w", err)
		}
	}

	if u.User != nil {
		user := u.User.Username()
		pass, _ := u.User.Password()
		var auth smtp.Auth
		if scheme == "smtp" && disableSTARTTLS {
			// Local relays such as Mailpit in private Docker networks may accept AUTH PLAIN without TLS.
			auth = plainAuthAllowInsecure{username: user, password: pass}
		} else {
			auth = smtp.PlainAuth("", user, pass, host)
		}
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP 认证失败: %w", err)
		}
	}

	fromAddr := fromCfg
	if fromAddr == "" && u.User != nil && strings.Contains(u.User.Username(), "@") {
		fromAddr = u.User.Username()
	}
	if fromAddr == "" {
		fromAddr = "no-reply@localhost"
	}

	if err := client.Mail(fromAddr); err != nil {
		return fmt.Errorf("MAIL FROM 失败: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("RCPT TO 失败: %w", err)
	}
	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("DATA 失败: %w", err)
	}

	msg := buildMessage(siteName, fromAddr, to, subject, body)
	if _, err := wc.Write([]byte(msg)); err != nil {
		_ = wc.Close()
		return fmt.Errorf("写入邮件正文失败: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("结束 DATA 失败: %w", err)
	}
	_ = client.Quit()
	return nil
}

func buildMessage(fromName, fromAddr, to, subject, body string) string {
	safeFrom := sanitizeHeader(fromAddr)
	safeTo := sanitizeHeader(to)
	safeSubject := mime.QEncoding.Encode("UTF-8", sanitizeHeader(subject))
	fromHeader := safeFrom
	if safeName := sanitizeHeader(fromName); safeName != "" {
		fromHeader = mime.QEncoding.Encode("UTF-8", safeName) + " <" + safeFrom + ">"
	}
	normBody := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")

	var b strings.Builder
	b.WriteString("From: " + fromHeader + "\r\n")
	b.WriteString("To: " + safeTo + "\r\n")
	b.WriteString("Subject: " + safeSubject + "\r\n")
	b.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	b.WriteString("\r\n")
	b.WriteString(normBody)
	if !strings.HasSuffix(normBody, "\r\n") {
		b.WriteString("\r\n")
	}
	return b.String()
}

func sanitizeHeader(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(s))
}

func parseBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

type plainAuthAllowInsecure struct {
	username, password string
}

func (a plainAuthAllowInsecure) Start(server *smtp.ServerInfo) (string, []byte, error) {
	resp := []byte("\x00" + a.username + "\x00" + a.password)
	return "PLAIN", resp, nil
}

func (a plainAuthAllowInsecure) Next(fromServer []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected SMTP AUTH challenge")
	}
	return nil, nil
}
