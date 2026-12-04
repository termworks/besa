package tpm

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

type memTPM struct {
	key []byte
}

func newMemTPM(t *testing.T) *memTPM {
	t.Helper()
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return &memTPM{key: k}
}

func (m *memTPM) Available() error { return nil }

func (m *memTPM) Seal(secret []byte) ([]byte, error) {
	blk, _ := aes.NewCipher(m.key)
	gcm, _ := cipher.NewGCM(blk)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return append(nonce, gcm.Seal(nil, nonce, secret, nil)...), nil
}

func (m *memTPM) Unseal(blob []byte) ([]byte, error) {
	blk, _ := aes.NewCipher(m.key)
	gcm, _ := cipher.NewGCM(blk)
	return gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], nil)
}

func TestPolicySignedSealAndUnseal(t *testing.T) {
	t.Cleanup(SetProvider(newMemTPM(t)))

	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongSigner, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	secret := make([]byte, 32)
	_, _ = rand.Read(secret)

	blob, err := SealWithPolicy(secret, SealPolicy{
		SignerPub: &signer.PublicKey,
		PCRs:      []int{7},
	})
	if err != nil {
		t.Fatalf("SealWithPolicy: %v", err)
	}

	if _, err := UnsealWithPolicy(blob, UnsealAuth{}); err == nil {
		t.Fatal("expected unseal without signer to fail")
	}
	if _, err := UnsealWithPolicy(blob, UnsealAuth{Signer: wrongSigner}); err == nil {
		t.Fatal("expected unseal with wrong signer to fail")
	}

	got, err := UnsealWithPolicy(blob, UnsealAuth{Signer: signer})
	if err != nil {
		t.Fatalf("UnsealWithPolicy with valid signer: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("unsealed secret mismatch")
	}
}
