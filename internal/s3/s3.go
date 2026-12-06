package s3

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"ianua/internal/safenet"
)

const (
	MaxAvatarBytes  = 2 << 20
	MaxFormBytes    = 3 << 20
	avatarKeyPrefix = "avatars/"
)

var avatarTypes = map[string]string{
	"image/jpeg": ".jpg",
	"image/png":  ".png",
	"image/webp": ".webp",
	"image/gif":  ".gif",
}

// Client implements S3-compatible PutObject / DeleteObject using AWS SigV4 (pure Go stdlib).
type Client struct {
	mu         sync.RWMutex
	Endpoint   string
	Bucket     string
	Region     string
	AccessKey  string
	SecretKey  string
	PublicBase string
	HTTPClient *http.Client
}

func New(endpoint, bucket, region, accessKey, secretKey, publicBase string) *Client {
	if region == "" {
		region = "us-east-1"
	}
	return &Client{
		Endpoint:   strings.TrimRight(strings.TrimSpace(endpoint), "/"),
		Bucket:     strings.TrimSpace(bucket),
		Region:     strings.TrimSpace(region),
		AccessKey:  strings.TrimSpace(accessKey),
		SecretKey:  strings.TrimSpace(secretKey),
		PublicBase: strings.TrimRight(strings.TrimSpace(publicBase), "/"),
		HTTPClient: safenet.DefaultPolicy().NewHTTPClient(30 * time.Second),
	}
}

type clientSnapshot struct {
	endpoint, bucket, region, accessKey, secretKey, publicBase string
	httpClient                                                 *http.Client
}

func (s clientSnapshot) enabled() bool {
	return s.endpoint != "" && s.bucket != "" && s.accessKey != "" && s.secretKey != ""
}

func (s clientSnapshot) publicBaseURL() string {
	if s.publicBase != "" {
		return s.publicBase
	}
	return s.endpoint + "/" + s.bucket
}

func (c *Client) Configure(endpoint, bucket, region, accessKey, secretKey, publicBase string) {
	if c == nil {
		return
	}
	if strings.TrimSpace(region) == "" {
		region = "us-east-1"
	}
	c.mu.Lock()
	c.Endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	c.Bucket = strings.TrimSpace(bucket)
	c.Region = strings.TrimSpace(region)
	c.AccessKey = strings.TrimSpace(accessKey)
	c.SecretKey = strings.TrimSpace(secretKey)
	c.PublicBase = strings.TrimRight(strings.TrimSpace(publicBase), "/")
	c.mu.Unlock()
}

func (c *Client) snapshot() clientSnapshot {
	if c == nil {
		return clientSnapshot{}
	}
	c.mu.RLock()
	snap := clientSnapshot{
		endpoint:   c.Endpoint,
		bucket:     c.Bucket,
		region:     c.Region,
		accessKey:  c.AccessKey,
		secretKey:  c.SecretKey,
		publicBase: c.PublicBase,
		httpClient: c.HTTPClient,
	}
	c.mu.RUnlock()
	if snap.region == "" {
		snap.region = "us-east-1"
	}
	return snap
}

func (c *Client) Enabled() bool {
	return c != nil && c.snapshot().enabled()
}

func (c *Client) PublicBaseURL() string {
	return c.snapshot().publicBaseURL()
}

func (c *Client) Put(key string, body []byte, contentType string) error {
	return c.do(context.Background(), http.MethodPut, key, body, contentType)
}

func (c *Client) Delete(key string) error {
	return c.do(context.Background(), http.MethodDelete, key, nil, "")
}

// TestConnection verifies S3 credentials and write/delete permissions using a tiny ephemeral probe object.
func (c *Client) TestConnection(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	probeKey := fmt.Sprintf("%s_probe/ping-%d.txt", avatarKeyPrefix, time.Now().UTC().UnixNano())
	if err := c.do(ctx, http.MethodPut, probeKey, []byte("ianua-s3-probe"), "text/plain; charset=utf-8"); err != nil {
		return err
	}
	return c.do(ctx, http.MethodDelete, probeKey, nil, "")
}

func (c *Client) do(ctx context.Context, method, key string, body []byte, contentType string) error {
	snap := c.snapshot()
	if !snap.enabled() {
		return fmt.Errorf("S3 未配置（S3_ENDPOINT/S3_BUCKET/密钥）")
	}
	target, err := url.Parse(snap.endpoint + "/" + escapePath(snap.bucket) + "/" + escapePath(key))
	if err != nil {
		return err
	}

	payloadHash := sha256.Sum256(body)
	hashHex := hex.EncodeToString(payloadHash[:])
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	canonicalHeaders := "host:" + target.Host + "\n" +
		"x-amz-content-sha256:" + hashHex + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"

	canonicalRequest := strings.Join([]string{
		method,
		target.EscapedPath(),
		"",
		canonicalHeaders,
		signedHeaders,
		hashHex,
	}, "\n")

	scope := dateStamp + "/" + snap.region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])

	sig := hex.EncodeToString(hmacSHA256(signingKey(snap.secretKey, dateStamp, snap.region), []byte(stringToSign)))
	req, err := http.NewRequestWithContext(ctx, method, target.String(), nil)
	if err != nil {
		return err
	}
	if body != nil {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("x-amz-content-sha256", hashHex)
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+snap.accessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+sig)

	hc := snap.httpClient
	if hc == nil {
		hc = safenet.DefaultPolicy().NewHTTPClient(30 * time.Second)
	}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return &safenet.UpstreamStatusError{Service: "S3", StatusCode: res.StatusCode}
	}
	return nil
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func signingKey(secretKey, dateStamp, region string) []byte {
	k := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	k = hmacSHA256(k, []byte(region))
	k = hmacSHA256(k, []byte("s3"))
	return hmacSHA256(k, []byte("aws4_request"))
}

func escapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// ---------- Avatar helpers ----------

// ReadAvatarImage reads and validates an uploaded multipart image file by content sniffing.
func ReadAvatarImage(file multipart.File) (data []byte, ctype, ext, errMsg string) {
	data, err := io.ReadAll(io.LimitReader(file, MaxAvatarBytes+1))
	if err != nil {
		return nil, "", "", "头像上传失败，请重试。"
	}
	if len(data) == 0 {
		return nil, "", "", "请选择头像图片文件。"
	}
	if len(data) > MaxAvatarBytes {
		return nil, "", "", "头像图片不能超过 2MB。"
	}
	ctype = http.DetectContentType(data)
	e, ok := avatarTypes[ctype]
	if !ok {
		return nil, "", "", "仅支持 jpg / png / webp / gif 图片。"
	}
	return data, ctype, e, ""
}

// AvatarObjectKey returns a content-addressed S3 key for a user's avatar.
func AvatarObjectKey(userID string, data []byte, ext string) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%s%s/%x%s", avatarKeyPrefix, userID, sum[:8], ext)
}

func (c *Client) AvatarPublicURL(key string) string {
	return c.PublicBaseURL() + "/" + key
}

// AvatarKeyFromURL extracts the S3 object key if raw belongs to this bucket's avatars/ prefix.
func (c *Client) AvatarKeyFromURL(raw string) string {
	snap := c.snapshot()
	if raw == "" || !snap.enabled() {
		return ""
	}
	for _, base := range []string{snap.publicBaseURL(), snap.endpoint + "/" + snap.bucket} {
		if p := base + "/"; strings.HasPrefix(raw, p) {
			key := strings.TrimPrefix(raw, p)
			if strings.HasPrefix(key, avatarKeyPrefix) {
				return key
			}
		}
	}
	return ""
}

// RemoveOldAvatar deletes an old avatar object only if it belongs to this site and ownerID.
func (c *Client) RemoveOldAvatar(ownerID, oldURL, newURL string) {
	if oldURL == "" || oldURL == newURL {
		return
	}
	key := c.AvatarKeyFromURL(oldURL)
	if key == "" || !strings.HasPrefix(key, avatarKeyPrefix+ownerID+"/") {
		return
	}
	if err := c.Delete(key); err != nil {
		log.Printf("avatar cleanup %s: %v", key, err)
	}
}
