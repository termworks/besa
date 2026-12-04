package agevault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/termworks/besa/src/pkg/tpm"
)

type testTPM struct {
	key []byte
}

func newTestTPM(t *testing.T) *testTPM {
	t.Helper()
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return &testTPM{key: k}
}

func (m *testTPM) Available() error { return nil }
func (m *testTPM) Seal(secret []byte) ([]byte, error) {
	blk, _ := aes.NewCipher(m.key)
	gcm, _ := cipher.NewGCM(blk)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return append(nonce, gcm.Seal(nil, nonce, secret, nil)...), nil
}
func (m *testTPM) Unseal(blob []byte) ([]byte, error) {
	blk, _ := aes.NewCipher(m.key)
	gcm, _ := cipher.NewGCM(blk)
	return gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], nil)
}

func TestPQMultiRecipientAndPolicySignedIdentities(t *testing.T) {
	t.Cleanup(tpm.SetProvider(newTestTPM(t)))
	dir := t.TempDir()

	l0, l1, err := EnsureMachineIdentities(dir, "core", nil)
	if err != nil {
		t.Fatalf("EnsureMachineIdentities: %v", err)
	}
	if !strings.HasPrefix(l0.Recipient, "age1pq1") || !strings.HasPrefix(l1.Recipient, "age1pq1") {
		t.Fatalf("expected PQ age1pq1 recipients, got l0=%q l1=%q", l0.Recipient, l1.Recipient)
	}
	if l0.PolicySigned || !l1.PolicySigned {
		t.Fatalf("expected l0 PolicySigned=false, l1 PolicySigned=true")
	}

	// Simulate external YubiKey PQ identity
	ykID, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ykRec := ykID.Recipient().String()

	// Audit PQ
	if ok, classical := AuditPostQuantum([]string{l0.Recipient, l1.Recipient, ykRec}); !ok || len(classical) != 0 {
		t.Fatalf("expected 100%% PQ, got ok=%v classical=%v", ok, classical)
	}
	x25519ID, _ := age.GenerateX25519Identity()
	if ok, classical := AuditPostQuantum([]string{l0.Recipient, x25519ID.Recipient().String()}); ok || len(classical) != 1 {
		t.Fatalf("expected classical warning, got ok=%v classical=%v", ok, classical)
	}

	// Encrypt outer payload to [L0, YubiKey]
	outerPlain := []byte(`{"hello":"besa"}`)
	ct, err := Encrypt(outerPlain, []string{l0.Recipient, ykRec})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !IsAgeFile(ct) {
		t.Fatal("ciphertext missing age v1 header")
	}

	// Decrypt with L0 TPM (no signer needed)
	l0ID, err := l0.Unseal(tpm.UnsealAuth{})
	if err != nil {
		t.Fatalf("l0.Unseal: %v", err)
	}
	decL0, err := Decrypt(ct, l0ID)
	if err != nil || !bytes.Equal(decL0, outerPlain) {
		t.Fatalf("Decrypt with L0 = (%q, %v)", decL0, err)
	}

	// Decrypt with YubiKey (new PC / offline recovery)
	decYK, err := Decrypt(ct, ykID)
	if err != nil || !bytes.Equal(decYK, outerPlain) {
		t.Fatalf("Decrypt with YubiKey = (%q, %v)", decYK, err)
	}

	// L1 PolicySigned identity must fail without valid signer
	if _, err := l1.Unseal(tpm.UnsealAuth{}); err == nil {
		t.Fatal("expected L1 unseal without signer to fail")
	}
	wrongSigner, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := l1.Unseal(tpm.UnsealAuth{Signer: wrongSigner}); err == nil {
		t.Fatal("expected L1 unseal with wrong signer to fail")
	}

	// Valid Polkit signer unseals L1 and decrypts L1-only ciphertext
	signer, err := LoadPolkitSigner(dir)
	if err != nil {
		t.Fatalf("LoadPolkitSigner: %v", err)
	}
	l1ID, err := l1.Unseal(tpm.UnsealAuth{Signer: signer})
	if err != nil {
		t.Fatalf("l1.Unseal: %v", err)
	}
	l1CT, err := Encrypt([]byte("level-1-secret"), []string{l1.Recipient, ykRec})
	if err != nil {
		t.Fatal(err)
	}
	// L0 TPM must NOT be able to decrypt L1 ciphertext
	if _, err := Decrypt(l1CT, l0ID); err == nil {
		t.Fatal("L0 TPM decrypted L1 ciphertext!")
	}
	decL1, err := Decrypt(l1CT, l1ID)
	if err != nil || string(decL1) != "level-1-secret" {
		t.Fatalf("Decrypt L1 = (%q, %v)", decL1, err)
	}

	// ParseIdentitiesFile round-trip
	idPath := filepath.Join(dir, "id.txt")
	if err := writePrivateFileAtomic(idPath, []byte("# comment\n"+ykID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseIdentitiesFile(idPath)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("ParseIdentitiesFile = (%d, %v)", len(parsed), err)
	}
	if dec, err := Decrypt(l1CT, parsed...); err != nil || string(dec) != "level-1-secret" {
		t.Fatalf("Decrypt via parsed file = (%q, %v)", dec, err)
	}
}

func TestDefaultIdentityPath(t *testing.T) {
	t.Setenv("BESA_AGE_IDENTITY", "/custom/id.txt")
	if got := DefaultIdentityPath(); got != "/custom/id.txt" {
		t.Fatalf("env override = %q", got)
	}

	t.Setenv("BESA_AGE_IDENTITY", "")
	t.Setenv("XDG_DATA_HOME", "/tmp/xdg-data")
	if got := DefaultIdentityPath(); got != "/tmp/xdg-data/besa/identity.txt" {
		t.Fatalf("XDG_DATA_HOME = %q", got)
	}

	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("HOME", "/tmp/testhome")
	if got := DefaultIdentityPath(); got != "/tmp/testhome/.local/share/besa/identity.txt" {
		t.Fatalf("HOME fallback = %q", got)
	}
}
