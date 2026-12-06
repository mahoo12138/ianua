package crypto

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHashAndVerifyPassword(t *testing.T) {
	pw := "correct-horse-battery-staple-42"
	hash, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected hash format: %s", hash)
	}
	if !VerifyPassword(pw, hash) {
		t.Fatal("VerifyPassword should succeed for matching password")
	}
	if VerifyPassword("wrong-password", hash) {
		t.Fatal("VerifyPassword should fail for wrong password")
	}
	if VerifyPassword(pw, "not-a-valid-hash") {
		t.Fatal("VerifyPassword should reject malformed hash")
	}
	// Should not panic
	DummyVerifyPassword("anything")
}

func TestEncryptDecrypt(t *testing.T) {
	key := DeriveKey([]byte("0123456789abcdef0123456789abcdef"), "test-aead")
	plain := []byte("super secret TOTP seed & private key")

	ct, err := Encrypt(key, plain)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(ct, plain) {
		t.Fatal("ciphertext must differ from plaintext")
	}

	got, err := Decrypt(key, ct)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("got %q, want %q", got, plain)
	}

	// Tampering should fail
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := Decrypt(key, tampered); err == nil {
		t.Fatal("Decrypt should fail on tampered ciphertext")
	}

	// Wrong key should fail
	otherKey := DeriveKey([]byte("0123456789abcdef0123456789abcdef"), "other-aead")
	if _, err := Decrypt(otherKey, ct); err == nil {
		t.Fatal("Decrypt should fail with wrong key")
	}
}

func TestSignAndVerifyPayload(t *testing.T) {
	key := DeriveKey([]byte("master-key-material-32-bytes-long!"), "cookie")
	data := []byte(`{"u":"123","to":"https://app.example.com/"}`)
	tok := SignPayload(key, data)

	got, ok := VerifyPayload(key, tok)
	if !ok || !bytes.Equal(got, data) {
		t.Fatalf("VerifyPayload failed: ok=%v got=%q", ok, got)
	}
	if _, ok := VerifyPayload(key, tok+"x"); ok {
		t.Fatal("VerifyPayload must reject modified token")
	}
}

func TestRandomHelpers(t *testing.T) {
	d, err := RandomDigits(6)
	if err != nil || len(d) != 6 {
		t.Fatalf("RandomDigits(6) = %q, %v", d, err)
	}
	for _, ch := range d {
		if ch < '0' || ch > '9' {
			t.Fatalf("non-digit %q in %q", ch, d)
		}
	}
	h, err := RandomHex(16)
	if err != nil || len(h) != 32 {
		t.Fatalf("RandomHex(16) = %q, %v", h, err)
	}
}

func TestArgon2ConcurrencyLimitAndTimeout(t *testing.T) {
	t.Cleanup(func() {
		SetArgon2Concurrency(defaultArgonMaxConc)
		SetArgon2WaitTimeout(defaultArgonWait)
	})
	SetArgon2Concurrency(1)
	SetArgon2WaitTimeout(30 * time.Millisecond)

	// Occupy the single Argon2id slot directly.
	release, err := acquireArgon2Slot(context.Background())
	if err != nil {
		t.Fatalf("acquire first slot: %v", err)
	}
	defer release()

	// Concurrent HashPasswordContext / VerifyPasswordContext / DummyVerifyPasswordContext must fail fast with ErrArgon2Busy.
	if _, err := HashPasswordContext(context.Background(), "secret123"); !errors.Is(err, ErrArgon2Busy) {
		t.Fatalf("HashPasswordContext while saturated = %v, want ErrArgon2Busy", err)
	}
	if _, err := VerifyPasswordContext(context.Background(), "secret123", dummyHash); !errors.Is(err, ErrArgon2Busy) {
		t.Fatalf("VerifyPasswordContext while saturated = %v, want ErrArgon2Busy", err)
	}
	if err := DummyVerifyPasswordContext(context.Background(), "secret123"); !errors.Is(err, ErrArgon2Busy) {
		t.Fatalf("DummyVerifyPasswordContext while saturated = %v, want ErrArgon2Busy", err)
	}

	// Excessively huge memory parameter in encoded hash must be rejected before acquiring slot.
	bogus := "$argon2id$v=19$m=99999999,t=2,p=1$c2FsdA$aGFzaA"
	if ok, err := VerifyPasswordContext(context.Background(), "pw", bogus); ok || err != nil {
		t.Fatalf("bogus high-mem hash = (%v, %v), want (false, nil)", ok, err)
	}
}
