package crypto

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	argonTime            uint32 = 2
	argonMemory          uint32 = 64 * 1024 // 64 MiB
	argonThreads         uint8  = 1
	argonKeyLen          uint32 = 32
	argonSaltLen                = 16
	maxArgonMemoryKiB    uint32 = 256 * 1024 // 256 MiB sanity upper bound
	maxArgonTime         uint32 = 20
	maxArgonThreads      uint8  = 8
	maxArgonHashBytes           = 128
	defaultArgonMaxConc         = 2
	defaultArgonWait            = 5 * time.Second
)

// ErrArgon2Busy is returned when the Argon2id concurrency semaphore cannot be acquired in time.
var ErrArgon2Busy = errors.New("认证服务当前较繁忙，请稍后重试。")

var (
	argonCfgMu       sync.RWMutex
	argonSem         = make(chan struct{}, defaultArgonMaxConc)
	argonWaitTimeout = defaultArgonWait
	dummyHash        string
)

// SetArgon2Concurrency updates the maximum number of concurrent Argon2id operations (clamped to [1, 32]).
func SetArgon2Concurrency(limit int) {
	if limit < 1 {
		limit = 1
	}
	if limit > 32 {
		limit = 32
	}
	argonCfgMu.Lock()
	argonSem = make(chan struct{}, limit)
	argonCfgMu.Unlock()
}

// SetArgon2WaitTimeout updates the maximum wait duration for acquiring an Argon2id concurrency slot.
func SetArgon2WaitTimeout(d time.Duration) {
	if d <= 0 {
		d = defaultArgonWait
	}
	argonCfgMu.Lock()
	argonWaitTimeout = d
	argonCfgMu.Unlock()
}

func acquireArgon2Slot(ctx context.Context) (func(), error) {
	argonCfgMu.RLock()
	sem := argonSem
	wait := argonWaitTimeout
	argonCfgMu.RUnlock()

	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	default:
	}

	if ctx == nil {
		ctx = context.Background()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()

	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ErrArgon2Busy
	case <-timer.C:
		return nil, ErrArgon2Busy
	}
}

func init() {
	h, err := HashPassword("ianua-dummy-password-for-timing-equalization")
	if err != nil {
		panic(err)
	}
	dummyHash = h
}

// HashPassword hashes a plaintext secret using Argon2id and encodes it as a standard PHC string.
func HashPassword(password string) (string, error) {
	return HashPasswordContext(context.Background(), password)
}

// HashPasswordContext hashes a plaintext secret using Argon2id bounded by the concurrency semaphore.
func HashPasswordContext(ctx context.Context, password string) (string, error) {
	release, err := acquireArgon2Slot(ctx)
	if err != nil {
		return "", err
	}
	defer release()

	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64Salt, b64Hash), nil
}

// VerifyPassword verifies a plaintext secret against a PHC-encoded Argon2id hash.
func VerifyPassword(password, encoded string) bool {
	ok, err := VerifyPasswordContext(context.Background(), password, encoded)
	return err == nil && ok
}

// VerifyPasswordContext verifies a plaintext secret against a PHC-encoded Argon2id hash
// bounded by the concurrency semaphore, returning ErrArgon2Busy under overload.
func VerifyPasswordContext(ctx context.Context, password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, nil
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, nil
	}
	var mem, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
		return false, nil
	}
	if mem == 0 || mem > maxArgonMemoryKiB || t == 0 || t > maxArgonTime || p == 0 || p > maxArgonThreads {
		return false, nil
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false, nil
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 || len(expected) > maxArgonHashBytes {
		return false, nil
	}
	release, err := acquireArgon2Slot(ctx)
	if err != nil {
		return false, err
	}
	defer release()

	actual := argon2.IDKey([]byte(password), salt, t, mem, p, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

// DummyVerifyPassword performs a real Argon2id computation to equalize timing when a user does not exist.
func DummyVerifyPassword(password string) {
	_ = DummyVerifyPasswordContext(context.Background(), password)
}

// DummyVerifyPasswordContext performs a concurrency-bounded Argon2id computation for timing equalization.
func DummyVerifyPasswordContext(ctx context.Context, password string) error {
	_, err := VerifyPasswordContext(ctx, password, dummyHash)
	return err
}

// Encrypt encrypts plaintext using XChaCha20-Poly1305 with a random 24-byte nonce prepended.
func Encrypt(key [32]byte, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plaintext, nil), nil
}

// Decrypt decrypts XChaCha20-Poly1305 ciphertext produced by Encrypt.
func Decrypt(key [32]byte, ciphertext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("ciphertext too short")
	}
	return aead.Open(nil, ciphertext[:ns], ciphertext[ns:], nil)
}

// DeriveKey derives a 32-byte domain-separated subkey from master via HKDF-SHA256.
func DeriveKey(master []byte, info string) [32]byte {
	r := hkdf.New(sha256.New, master, []byte("ianua-hkdf-salt-v1"), []byte(info))
	var out [32]byte
	if _, err := io.ReadFull(r, out[:]); err != nil {
		panic(err)
	}
	return out
}

// RandomBytes returns n cryptographically random bytes.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// RandomHex returns n random bytes hex-encoded (length 2*n).
func RandomHex(n int) (string, error) {
	b, err := RandomBytes(n)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// RandomBase64URL returns n random bytes encoded with unpadded URL-safe Base64.
func RandomBase64URL(n int) (string, error) {
	b, err := RandomBytes(n)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// RandomDigits returns a zero-padded cryptographically random numeric string of length n.
func RandomDigits(n int) (string, error) {
	if n <= 0 {
		return "", errors.New("digit length must be positive")
	}
	var b strings.Builder
	b.Grow(n)
	ten := big.NewInt(10)
	for i := 0; i < n; i++ {
		v, err := rand.Int(rand.Reader, ten)
		if err != nil {
			return "", err
		}
		b.WriteString(strconv.FormatInt(v.Int64(), 10))
	}
	return b.String(), nil
}

// SHA256Hex returns the lowercase hex SHA-256 digest of s.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// SignPayload creates an HMAC-SHA256 signed, URL-safe token around arbitrary data.
func SignPayload(secret [32]byte, data []byte) string {
	mac := hmac.New(sha256.New, secret[:])
	mac.Write(data)
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(data) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// VerifyPayload verifies and decodes a token produced by SignPayload.
func VerifyPayload(secret [32]byte, token string) ([]byte, bool) {
	dot := strings.IndexByte(token, '.')
	if dot <= 0 || dot == len(token)-1 {
		return nil, false
	}
	data, err := base64.RawURLEncoding.DecodeString(token[:dot])
	if err != nil {
		return nil, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(token[dot+1:])
	if err != nil {
		return nil, false
	}
	mac := hmac.New(sha256.New, secret[:])
	mac.Write(data)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, false
	}
	return data, true
}
