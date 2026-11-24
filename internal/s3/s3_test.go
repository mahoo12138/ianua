package s3

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type recordedCall struct {
	method, path, ctype, auth, amzDate string
	body                               []byte
}

func TestS3PutDeleteAndSigV4(t *testing.T) {
	var calls []recordedCall
	c := New("http://s3.local", "avatars-test", "us-east-1", "AKIDEXAMPLE", "secret-key", "")
	c.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var b []byte
			if r.Body != nil {
				b, _ = io.ReadAll(r.Body)
			}
			calls = append(calls, recordedCall{
				method:  r.Method,
				path:    r.URL.Path,
				ctype:   r.Header.Get("Content-Type"),
				auth:    r.Header.Get("Authorization"),
				amzDate: r.Header.Get("x-amz-date"),
				body:    b,
			})
			return &http.Response{
				StatusCode: 200,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	png := append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, bytes.Repeat([]byte{1}, 32)...)
	key := AvatarObjectKey("id-1", png, ".png")
	if err := c.Put(key, png, "image/png"); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("expected 1 PUT, got %d", len(calls))
	}
	put := calls[0]
	if put.method != "PUT" || put.path != "/avatars-test/"+key || put.ctype != "image/png" {
		t.Fatalf("unexpected PUT call: %+v", put)
	}
	if !strings.HasPrefix(put.auth, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") ||
		!strings.Contains(put.auth, "/us-east-1/s3/aws4_request") {
		t.Fatalf("invalid SigV4 auth header: %q", put.auth)
	}

	// Guarded cleanup: foreign & other-user URLs must not delete
	c.RemoveOldAvatar("id-1", "https://other.example.com/a.png", "")
	c.RemoveOldAvatar("id-1", "http://s3.local/avatars-test/avatars/id-9/x.png", "")
	if len(calls) != 1 {
		t.Fatalf("guard should prevent deleting non-owned avatars, calls=%d", len(calls))
	}

	// Owned old avatar -> should delete
	c.RemoveOldAvatar("id-1", "http://s3.local/avatars-test/avatars/id-1/old.png", c.AvatarPublicURL(key))
	if len(calls) != 2 || calls[1].method != "DELETE" || calls[1].path != "/avatars-test/avatars/id-1/old.png" {
		t.Fatalf("expected DELETE for old avatar, calls=%+v", calls)
	}
}

func TestAvatarKeyFromURL(t *testing.T) {
	c := New("http://s3.local", "bkt", "us-east-1", "k", "s", "")
	if k := c.AvatarKeyFromURL("http://s3.local/bkt/avatars/id-1/x.png"); k != "avatars/id-1/x.png" {
		t.Errorf("endpoint prefix mismatch: %q", k)
	}
	c.PublicBase = "https://cdn.example.com"
	if k := c.AvatarKeyFromURL("https://cdn.example.com/avatars/id-1/x.png"); k != "avatars/id-1/x.png" {
		t.Errorf("public base prefix mismatch: %q", k)
	}
	if k := c.AvatarKeyFromURL("http://s3.local/bkt/other/id-1/x.png"); k != "" {
		t.Errorf("non-avatars path should not match: %q", k)
	}
	c.AccessKey = ""
	if k := c.AvatarKeyFromURL("http://s3.local/bkt/avatars/id-1/x.png"); k != "" {
		t.Errorf("disabled S3 should not match: %q", k)
	}
}

type nopFile struct{ *bytes.Reader }

func (nopFile) Close() error { return nil }

func TestReadAvatarImage(t *testing.T) {
	// Text disguised as PNG
	_, _, _, msg := ReadAvatarImage(nopFile{bytes.NewReader([]byte("hello world not image"))})
	if msg == "" {
		t.Fatal("expected error for non-image bytes")
	}
	// Oversized
	big := append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, bytes.Repeat([]byte{0}, MaxAvatarBytes+10)...)
	_, _, _, msg = ReadAvatarImage(nopFile{bytes.NewReader(big)})
	if msg == "" {
		t.Fatal("expected error for >2MB avatar")
	}
	// Valid PNG
	png := append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, bytes.Repeat([]byte{0}, 16)...)
	data, ctype, ext, msg := ReadAvatarImage(nopFile{bytes.NewReader(png)})
	if msg != "" || ctype != "image/png" || ext != ".png" || !bytes.Equal(data, png) {
		t.Fatalf("valid PNG failed: msg=%q ctype=%q ext=%q len=%d", msg, ctype, ext, len(data))
	}
}
