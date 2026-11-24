package s3

import (
	"bytes"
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
	"time"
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
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *Client) Enabled() bool {
	return c != nil && c.Endpoint != "" && c.Bucket != "" && c.AccessKey != "" && c.SecretKey != ""
}

func (c *Client) PublicBaseURL() string {
	if c.PublicBase != "" {
		return c.PublicBase
	}
	return c.Endpoint + "/" + c.Bucket
}

func (c *Client) Put(key string, body []byte, contentType string) error {
	return c.do(http.MethodPut, key, body, contentType)
}

func (c *Client) Delete(key string) error {
	return c.do(http.MethodDelete, key, nil, "")
}

func (c *Client) do(method, key string, body []byte, contentType string) error {
	if !c.Enabled() {
		return fmt.Errorf("S3 未配置（S3_ENDPOINT/S3_BUCKET/密钥）")
	}
	target, err := url.Parse(c.Endpoint + "/" + escapePath(c.Bucket) + "/" + escapePath(key))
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

	scope := dateStamp + "/" + c.Region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])

	sig := hex.EncodeToString(hmacSHA256(c.signingKey(dateStamp), []byte(stringToSign)))
	req, err := http.NewRequest(method, target.String(), nil)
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
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.AccessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+sig)

	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("S3 %s %s 返回 %d", method, key, res.StatusCode)
	}
	return nil
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func (c *Client) signingKey(dateStamp string) []byte {
	k := hmacSHA256([]byte("AWS4"+c.SecretKey), []byte(dateStamp))
	k = hmacSHA256(k, []byte(c.Region))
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
	if raw == "" || !c.Enabled() {
		return ""
	}
	for _, base := range []string{c.PublicBaseURL(), c.Endpoint + "/" + c.Bucket} {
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
