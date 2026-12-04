package vault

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

	"github.com/termworks/besa/src/pkg/harden"
)

const (
	LevelTPMOnly      uint8 = 0
	LevelTPMPAM       uint8 = 1
	LevelTPMPAMPhrase uint8 = 2
	LevelYubiKey      uint8 = 3

	entrySecretMagic = "SLE1"
	entryHeaderLen   = 4 + saltLen + nonceLen
)

var ErrBadEntryPassphrase = errors.New("wrong entry passphrase, or level-2 record is corrupt")

// ParseSecurityLevel parses a 0, 1, 2, or 3 entry security level string.
func ParseSecurityLevel(raw string) (uint8, error) {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > int(LevelYubiKey) {
		return 0, fmt.Errorf("invalid --level %q (want 0, 1, 2, or 3)", raw)
	}
	return uint8(n), nil
}

func entryAAD(kind Kind, entryID string) []byte {
	return []byte("besa-entry/v1/" + string(kind) + "/" + entryID + "/level2")
}

func legacyEntryAAD(kind Kind, entryID string) []byte {
	return []byte("secy-entry/v1/" + string(kind) + "/" + entryID + "/level2")
}

// PasskeyEntryIdentity returns the hex identity bound into level-2 AAD.
func PasskeyEntryIdentity(id []byte) string {
	return hex.EncodeToString(id)
}

// SealEntrySecret encrypts a level-2 entry secret with PBKDF2-HMAC-SHA256 and AES-256-GCM.
func SealEntrySecret(kind Kind, entryID string, passphrase, secret []byte) ([]byte, error) {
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
	defer harden.Zero(key)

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

// UnsealEntrySecret decrypts a level-2 entry secret bound to kind and entryID.
func UnsealEntrySecret(kind Kind, entryID string, passphrase, blob []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("entry passphrase required for level-2 record")
	}
	if len(blob) < entryHeaderLen || string(blob[0:4]) != entrySecretMagic {
		return nil, ErrBadEntryPassphrase
	}
	salt := blob[4 : 4+saltLen]
	nonce := blob[4+saltLen : entryHeaderLen]
	ct := blob[entryHeaderLen:]

	key, err := pbkdf2.Key(sha256.New, string(passphrase), salt, kdfIterations, 32)
	if err != nil {
		return nil, err
	}
	defer harden.Zero(key)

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
		legacyAAD := append(append([]byte{}, blob[:entryHeaderLen]...), legacyEntryAAD(kind, entryID)...)
		plain, err = gcm.Open(nil, nonce, ct, legacyAAD)
		if err != nil {
			return nil, ErrBadEntryPassphrase
		}
	}
	return plain, nil
}
