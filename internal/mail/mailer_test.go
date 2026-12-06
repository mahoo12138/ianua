package mail

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"ianua/internal/store"
)

type stubRenderer struct{}

func (stubRenderer) RenderEmail(name string, data any) (string, string, error) {
	m := data.(map[string]any)
	return fmt.Sprintf("%s 密码重置验证码", m["SiteName"]),
		fmt.Sprintf("您的验证码是：%s（%d 分钟内有效）", m["Code"], m["TTLMinutes"]),
		nil
}

func TestMailerSendViaInMemoryPipe(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "mail.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var captured strings.Builder
	serverReady := make(chan struct{})
	m := New("smtp://testuser:secret@smtp.local:1025/?disable_starttls=true", "noreply@example.com", "ianua", st, stubRenderer{})
	m.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "smtp.local:1025" {
			t.Errorf("unexpected addr %q", addr)
		}
		clientConn, serverConn := net.Pipe()
		go func() {
			defer serverConn.Close()
			defer close(serverReady)
			w := bufio.NewWriter(serverConn)
			r := bufio.NewReader(serverConn)
			writeLine := func(s string) {
				_, _ = w.WriteString(s + "\r\n")
				_ = w.Flush()
			}
			writeLine("220 smtp.local ESMTP")
			inData := false
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if inData {
					if line == ".\r\n" {
						inData = false
						writeLine("250 2.0.0 Ok")
						continue
					}
					captured.WriteString(line)
					continue
				}
				upper := strings.ToUpper(strings.TrimSpace(line))
				switch {
				case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
					writeLine("250-smtp.local")
					writeLine("250 AUTH PLAIN")
				case strings.HasPrefix(upper, "AUTH PLAIN"):
					writeLine("235 2.7.0 Authentication successful")
				case strings.HasPrefix(upper, "MAIL FROM:"):
					writeLine("250 2.1.0 Ok")
				case strings.HasPrefix(upper, "RCPT TO:"):
					writeLine("250 2.1.5 Ok")
				case upper == "DATA":
					inData = true
					writeLine("354 End data with <CR><LF>.<CR><LF>")
				case upper == "QUIT":
					writeLine("221 2.0.0 Bye")
					return
				default:
					writeLine("250 Ok")
				}
			}
		}()
		return clientConn, nil
	}

	if err := m.SendCode(ctx, "recovery_code", "alice@example.com", "123456", 15); err != nil {
		t.Fatalf("SendCode: %v", err)
	}
	<-serverReady

	raw := captured.String()
	if !strings.Contains(raw, "To: alice@example.com") || !strings.Contains(raw, "123456") {
		t.Fatalf("unexpected captured mail:\n%s", raw)
	}
	logs, err := st.ListMailLogs(ctx, 10)
	if err != nil || len(logs) != 1 {
		t.Fatalf("ListMailLogs = (%v, %v)", logs, err)
	}
	if logs[0].Status != "sent" || logs[0].Recipient != "alice@example.com" {
		t.Fatalf("unexpected mail log: %+v", logs[0])
	}
}

func TestMailerDisabledLogsFailure(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "mail.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	m := New("", "", "ianua", st, stubRenderer{})
	if err := m.SendCode(ctx, "recovery_code", "bob@example.com", "654321", 15); err == nil {
		t.Fatal("expected error when SMTP_URI is empty")
	}
	logs, err := st.ListMailLogs(ctx, 10)
	if err != nil || len(logs) != 1 || logs[0].Status != "failed" {
		t.Fatalf("expected failed mail log, got %+v, err=%v", logs, err)
	}
}

// TestSecurityItem13SMTPRejectsSTARTTLSDowngrade verifies that smtp:// without disable_starttls=true
// fails closed when the server does not advertise STARTTLS (preventing MITM plaintext downgrade).
func TestSecurityItem13SMTPRejectsSTARTTLSDowngrade(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "mail_downgrade.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	m := New("smtp://testuser:secret@smtp.example.com:587/", "noreply@example.com", "ianua", st, stubRenderer{})
	m.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		clientConn, serverConn := net.Pipe()
		go func() {
			defer serverConn.Close()
			w := bufio.NewWriter(serverConn)
			r := bufio.NewReader(serverConn)
			writeLine := func(s string) {
				_, _ = w.WriteString(s + "\r\n")
				_ = w.Flush()
			}
			writeLine("220 smtp.example.com ESMTP")
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				upper := strings.ToUpper(strings.TrimSpace(line))
				switch {
				case strings.HasPrefix(upper, "EHLO"):
					// Simulate STARTTLS stripping: omit STARTTLS from EHLO capabilities.
					writeLine("250-smtp.example.com")
					writeLine("250 AUTH PLAIN")
				case upper == "QUIT":
					writeLine("221 Bye")
					return
				default:
					writeLine("250 Ok")
				}
			}
		}()
		return clientConn, nil
	}

	err = m.SendCode(ctx, "recovery_code", "alice@example.com", "999888", 15)
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("expected fail-closed STARTTLS downgrade error, got %v", err)
	}
	logs, err := st.ListMailLogs(ctx, 10)
	if err != nil || len(logs) != 1 || logs[0].Status != "failed" {
		t.Fatalf("expected failed mail log after STARTTLS downgrade rejection, got %+v, err=%v", logs, err)
	}
}
