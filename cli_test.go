package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	icrypto "ianua/internal/crypto"
	"ianua/internal/store"
)

func TestCLIBackupResetOwnerAndResetPassword(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ianua.db")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	hash1, _ := icrypto.HashPassword("OwnerPass123")
	hash2, _ := icrypto.HashPassword("BobPass123")
	if err := st.CreateUser(ctx, &store.User{ID: "u-owner", Email: "owner@example.com", Name: "Owner", PasswordHash: hash1, State: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(ctx, &store.User{ID: "u-bob", Email: "bob@example.com", Name: "Bob", PasswordHash: hash2, State: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetOwner(ctx, "u-owner", "first_user"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, &store.Session{
		ID: "sess-bob", UserID: "u-bob", TokenHash: "th-bob",
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// 1. backup
	backupPath := filepath.Join(dir, "out", "snapshot.db")
	var out, errOut bytes.Buffer
	if code := runCLI([]string{"backup", "-db", dbPath, "-out", backupPath}, &out, &errOut); code != 0 {
		t.Fatalf("cli backup exited %d: stderr=%s", code, errOut.String())
	}
	bSt, err := store.Open(backupPath)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	if _, err := bSt.GetUserByEmail(ctx, "bob@example.com"); err != nil {
		t.Fatalf("backup missing bob: %v", err)
	}
	_ = bSt.Close()

	// 2. reset-owner
	out.Reset()
	errOut.Reset()
	if code := runCLI([]string{"reset-owner", "-db", dbPath, "-email", "bob@example.com"}, &out, &errOut); code != 0 {
		t.Fatalf("cli reset-owner exited %d: stderr=%s", code, errOut.String())
	}
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	ownerID, okOwner, err := st2.GetSetting(ctx, store.SettingOwnerID)
	if err != nil || !okOwner || ownerID != "u-bob" {
		t.Fatalf("owner = (%q, %v, %v), want u-bob", ownerID, okOwner, err)
	}
	_ = st2.Close()

	// 3. reset-password
	out.Reset()
	errOut.Reset()
	if code := runCLI([]string{"reset-password", "-db", dbPath, "-email", "bob@example.com", "-password", "NewCliSecret123"}, &out, &errOut); code != 0 {
		t.Fatalf("cli reset-password exited %d: stderr=%s", code, errOut.String())
	}
	st3, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	bob, _ := st3.GetUserByEmail(ctx, "bob@example.com")
	ok := icrypto.VerifyPassword("NewCliSecret123", bob.PasswordHash)
	if !ok {
		t.Fatal("password not updated by reset-password CLI")
	}
	if _, err := st3.GetSessionByTokenHash(ctx, "th-bob"); err != store.ErrNotFound {
		t.Fatalf("bob session should be revoked after reset-password, got %v", err)
	}

	// Unknown command returns 2
	out.Reset()
	errOut.Reset()
	if code := runCLI([]string{"bogus"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "bogus") {
		t.Fatalf("unknown command = (%d, %q)", code, errOut.String())
	}
}
