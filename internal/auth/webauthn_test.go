package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
)

type softAuthenticator struct {
	rpID           string
	origin         string
	credID         []byte
	privKey        *ecdsa.PrivateKey
	signCount      uint32
	backupEligible bool
	backupState    bool
	userHandle     []byte
}

func newSoftAuthenticator(t *testing.T, rpID, origin string, backupEligible, backupState bool) *softAuthenticator {
	t.Helper()
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cid := make([]byte, 16)
	if _, err := rand.Read(cid); err != nil {
		t.Fatal(err)
	}
	return &softAuthenticator{
		rpID:           rpID,
		origin:         origin,
		credID:         cid,
		privKey:        pk,
		backupEligible: backupEligible,
		backupState:    backupState,
	}
}

func (a *softAuthenticator) create(t *testing.T, opts *protocol.CredentialCreation, uv bool) *protocol.ParsedCredentialCreationData {
	t.Helper()
	x := make([]byte, 32)
	y := make([]byte, 32)
	a.privKey.PublicKey.X.FillBytes(x)
	a.privKey.PublicKey.Y.FillBytes(y)

	cosePub, err := cbor.Marshal(map[int]any{
		1:  2,
		3:  -7,
		-1: 1,
		-2: x,
		-3: y,
	})
	if err != nil {
		t.Fatal(err)
	}

	flags := byte(0x01 | 0x40) // UP + AT
	if uv {
		flags |= 0x04
	}
	if a.backupEligible {
		flags |= 0x08
	}
	if a.backupState {
		flags |= 0x10
	}

	rpHash := sha256.Sum256([]byte(a.rpID))
	aaguid := make([]byte, 16)

	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	_ = binary.Write(&authData, binary.BigEndian, a.signCount)
	authData.Write(aaguid)
	_ = binary.Write(&authData, binary.BigEndian, uint16(len(a.credID)))
	authData.Write(a.credID)
	authData.Write(cosePub)

	attObj, err := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}

	clientData, _ := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   opts.Response.Challenge.String(),
		"origin":      a.origin,
		"crossOrigin": false,
	})

	payload, _ := json.Marshal(map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(a.credID),
		"rawId": base64.RawURLEncoding.EncodeToString(a.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"transports":        []string{"internal"},
		},
	})
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("ParseCredentialCreationResponseBody: %v", err)
	}
	return parsed
}

func (a *softAuthenticator) assert(t *testing.T, opts *protocol.CredentialAssertion, uv bool, nextSignCount uint32) *protocol.ParsedCredentialAssertionData {
	t.Helper()
	a.signCount = nextSignCount

	flags := byte(0x01) // UP
	if uv {
		flags |= 0x04
	}
	if a.backupEligible {
		flags |= 0x08
	}
	if a.backupState {
		flags |= 0x10
	}

	rpHash := sha256.Sum256([]byte(a.rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	_ = binary.Write(&authData, binary.BigEndian, a.signCount)

	clientData, _ := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   opts.Response.Challenge.String(),
		"origin":      a.origin,
		"crossOrigin": false,
	})
	cHash := sha256.Sum256(clientData)

	sigInput := append(append([]byte(nil), authData.Bytes()...), cHash[:]...)
	digest := sha256.Sum256(sigInput)
	sig, err := ecdsa.SignASN1(rand.Reader, a.privKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	resp := map[string]any{
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData.Bytes()),
		"signature":         base64.RawURLEncoding.EncodeToString(sig),
	}
	if len(a.userHandle) > 0 {
		resp["userHandle"] = base64.RawURLEncoding.EncodeToString(a.userHandle)
	}
	payload, _ := json.Marshal(map[string]any{
		"id":       base64.RawURLEncoding.EncodeToString(a.credID),
		"rawId":    base64.RawURLEncoding.EncodeToString(a.credID),
		"type":     "public-key",
		"response": resp,
	})
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("ParseCredentialRequestResponseBody: %v", err)
	}
	return parsed
}

func TestPasskeyAndWebAuthnMFACeremoniesAndCloneDetection(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)
	now := time.Now().UTC()
	svc.NowFn = func() time.Time { return now }

	res, err := svc.Register(ctx, "wa@example.com", "WA User", "StrongPass123", "10.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}

	// Privileged check enforced on WebAuthn registration.
	staleSess := *res.Session
	staleSess.ReauthenticatedAt = now.Add(-PrivilegedWindow - time.Second)
	if _, _, err := svc.BeginWebAuthnRegister(ctx, &staleSess, res.User, WebAuthnKindPasskey); !errors.Is(err, ErrPrivilegedRequired) {
		t.Fatalf("expected ErrPrivilegedRequired, got %v", err)
	}

	// 1. Register Passkey (signCount starts at 1, BE/BS=true, userHandle = user.ID).
	pkAuth := newSoftAuthenticator(t, "id.example.com", "https://id.example.com", true, true)
	pkAuth.signCount = 1
	pkAuth.userHandle = []byte(res.User.ID)

	regChID, regOpts, err := svc.BeginWebAuthnRegister(ctx, res.Session, res.User, WebAuthnKindPasskey)
	if err != nil {
		t.Fatalf("BeginWebAuthnRegister passkey: %v", err)
	}
	parsedCreate := pkAuth.create(t, regOpts, true)
	pkRow, err := svc.FinishWebAuthnRegister(ctx, res.Session, res.User, WebAuthnKindPasskey, regChID, "MacBook", parsedCreate)
	if err != nil {
		t.Fatalf("FinishWebAuthnRegister passkey: %v", err)
	}
	if pkRow.Kind != WebAuthnKindPasskey || pkRow.Name != "MacBook" {
		t.Fatalf("unexpected passkey row: %+v", pkRow)
	}
	// Challenge replay must fail.
	if _, err := svc.FinishWebAuthnRegister(ctx, res.Session, res.User, WebAuthnKindPasskey, regChID, "Dup", parsedCreate); !errors.Is(err, ErrWebAuthnChallengeInvalid) {
		t.Fatalf("expected ErrWebAuthnChallengeInvalid on replay, got %v", err)
	}
	// Passkey alone must NOT trigger 2FA prompt on password login.
	if svc.HasMFA(ctx, res.User.ID) {
		t.Fatal("passkey registration must not mark password+2FA HasMFA true")
	}

	// 2. Discoverable Passkey passwordless login increments signCount and mints aal2 / ["hwk","user"].
	loginChID, loginOpts, err := svc.BeginPasskeyLogin(ctx, "10.0.0.1")
	if err != nil {
		t.Fatalf("BeginPasskeyLogin: %v", err)
	}
	pkLoginRes, err := svc.FinishPasskeyLogin(ctx, loginChID, "10.0.0.1", "ua", pkAuth.assert(t, loginOpts, true, 2))
	if err != nil {
		t.Fatalf("FinishPasskeyLogin: %v", err)
	}
	if pkLoginRes.Session.AAL != "aal2" || len(pkLoginRes.Session.AMR) != 2 || pkLoginRes.Session.AMR[0] != "hwk" || pkLoginRes.Session.AMR[1] != "user" {
		t.Fatalf("unexpected passkey session AAL/AMR: %+v", pkLoginRes.Session)
	}

	// Clone detection: stale signCount (2 <= 2) rejects login with ErrWebAuthnCloned and sets clone_warning=true.
	cloneChID, cloneOpts, err := svc.BeginPasskeyLogin(ctx, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FinishPasskeyLogin(ctx, cloneChID, "10.0.0.1", "ua", pkAuth.assert(t, cloneOpts, true, 2)); !errors.Is(err, ErrWebAuthnCloned) {
		t.Fatalf("expected ErrWebAuthnCloned on stale counter, got %v", err)
	}
	storedPK, err := svc.Store.GetWebAuthnCredentialByCredID(ctx, pkAuth.credID)
	if err != nil || !storedPK.CloneWarning {
		t.Fatalf("expected clone_warning=true persisted, got %+v, %v", storedPK, err)
	}

	// 3. Register WebAuthn Security Key ("webauthn") for 2FA.
	skAuth := newSoftAuthenticator(t, "id.example.com", "https://id.example.com", false, false)
	skAuth.signCount = 10
	skChID, skOpts, err := svc.BeginWebAuthnRegister(ctx, res.Session, res.User, WebAuthnKindSecurityKey)
	if err != nil {
		t.Fatalf("BeginWebAuthnRegister webauthn: %v", err)
	}
	skRow, err := svc.FinishWebAuthnRegister(ctx, res.Session, res.User, WebAuthnKindSecurityKey, skChID, "YubiKey", skAuth.create(t, skOpts, false))
	if err != nil {
		t.Fatalf("FinishWebAuthnRegister webauthn: %v", err)
	}
	if !svc.HasMFA(ctx, res.User.ID) {
		t.Fatal("HasMFA must be true when security key is registered")
	}

	// Security Key CANNOT be used for passwordless passkey login.
	skAsPK := *skAuth
	skAsPK.userHandle = []byte(res.User.ID)
	badPKChID, badPKOpts, err := svc.BeginPasskeyLogin(ctx, "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FinishPasskeyLogin(ctx, badPKChID, "10.0.0.2", "ua", skAsPK.assert(t, badPKOpts, true, 11)); !errors.Is(err, ErrWebAuthnInvalid) {
		t.Fatalf("security key must not satisfy passwordless passkey login, got %v", err)
	}

	// 4. Password login triggers MFA -> Security Key completes with aal2 & amr=["pwd","hwk"].
	pwdRes, err := svc.LoginPasswordFor(ctx, "wa@example.com", "StrongPass123", "10.0.0.3", "ua", "", "oidc-req")
	if err != nil || !pwdRes.MFARequired {
		t.Fatalf("expected MFARequired, got %+v, %v", pwdRes, err)
	}
	mfaChID, mfaOpts, err := svc.BeginMFAWebAuthn(ctx, pwdRes.RawMFAToken, "10.0.0.3")
	if err != nil {
		t.Fatalf("BeginMFAWebAuthn: %v", err)
	}
	mfaDone, err := svc.CompleteMFAWebAuthn(ctx, pwdRes.RawMFAToken, mfaChID, "10.0.0.3", "ua", skAuth.assert(t, mfaOpts, false, 11))
	if err != nil {
		t.Fatalf("CompleteMFAWebAuthn: %v", err)
	}
	if mfaDone.Session.AAL != "aal2" || len(mfaDone.Session.AMR) != 2 || mfaDone.Session.AMR[0] != "pwd" || mfaDone.Session.AMR[1] != "hwk" {
		t.Fatalf("unexpected MFA WebAuthn session: %+v", mfaDone.Session)
	}

	// Clone check on MFA key (signCount stays at 11 <= 11).
	pwdRes2, _ := svc.LoginPasswordFor(ctx, "wa@example.com", "StrongPass123", "10.0.0.3", "ua", "", "")
	mfaChID2, mfaOpts2, _ := svc.BeginMFAWebAuthn(ctx, pwdRes2.RawMFAToken, "10.0.0.3")
	if _, err := svc.CompleteMFAWebAuthn(ctx, pwdRes2.RawMFAToken, mfaChID2, "10.0.0.3", "ua", skAuth.assert(t, mfaOpts2, false, 11)); !errors.Is(err, ErrWebAuthnCloned) {
		t.Fatalf("expected ErrWebAuthnCloned on MFA security key, got %v", err)
	}
	if err := svc.AdminResetMFA(ctx, res.User.ID); err != nil {
		t.Fatal(err)
	}
	if svc.HasMFA(ctx, res.User.ID) {
		t.Fatal("AdminResetMFA should delete 2FA security keys")
	}
	if err := svc.Store.DeleteWebAuthnCredential(ctx, res.User.ID, skRow.ID); err == nil {
		t.Fatal("security key should already be deleted by AdminResetMFA")
	}
}
