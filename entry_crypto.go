package main

// Per-entry security levels (0=TPM, 1=TPM+PAM, 2=TPM+PAM+entry passphrase) and level-2 sealing.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
)

const (
	levelTPMOnly      uint8 = 0
	levelTPMPAM       uint8 = 1
	levelTPMPAMPhrase uint8 = 2

	entrySecretMagic = "SLE1"
	entryHeaderLen   = 4 + saltLen + nonceLen
)

var errBadEntryPassphrase = errors.New("wrong entry passphrase, or level-2 record is corrupt")

func parseSecurityLevel(raw string) (uint8, error) {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 2 {
		return 0, fmt.Errorf("invalid --level %q (want 0, 1, or 2)", raw)
	}
	return uint8(n), nil
}

func entryAAD(kind vaultKind, entryID string) []byte {
	return []byte("secy-entry/v1/" + string(kind) + "/" + entryID + "/level2")
}

func passkeyEntryIdentity(id []byte) string {
	return hex.EncodeToString(id)
}

func sealEntrySecret(kind vaultKind, entryID string, passphrase, secret []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("entry passphrase must not be empty for level 2")
	}
	if len(secret) == 0 {
		return nil, errors.New("secret must not be empty")
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(sha256.New, string(passphrase), salt, kdfIterations, 32)
	if err != nil {
		return nil, err
	}
	defer zero(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	hdr := make([]byte, 0, entryHeaderLen)
	hdr = append(hdr, entrySecretMagic...)
	hdr = append(hdr, salt...)
	hdr = append(hdr, nonce...)

	aad := append(append([]byte{}, hdr...), entryAAD(kind, entryID)...)
	ct := gcm.Seal(nil, nonce, secret, aad)
	return append(hdr, ct...), nil
}

func unsealEntrySecret(kind vaultKind, entryID string, passphrase, blob []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("entry passphrase required for level-2 record")
	}
	if len(blob) < entryHeaderLen || string(blob[0:4]) != entrySecretMagic {
		return nil, errBadEntryPassphrase
	}
	salt := blob[4 : 4+saltLen]
	nonce := blob[4+saltLen : entryHeaderLen]
	ct := blob[entryHeaderLen:]

	key, err := pbkdf2.Key(sha256.New, string(passphrase), salt, kdfIterations, 32)
	if err != nil {
		return nil, err
	}
	defer zero(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := append(append([]byte{}, blob[:entryHeaderLen]...), entryAAD(kind, entryID)...)
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errBadEntryPassphrase
	}
	return plain, nil
}
