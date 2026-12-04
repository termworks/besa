package vault

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	maxCredIDBytes = 1024
	maxUserIDBytes = 64
)

type passkeyExportEnvelope struct {
	Format  string           `json:"format"`
	Version int              `json:"version"`
	Kind    string           `json:"kind"`
	Record  StoredCredential `json:"record"`
}

// PasskeyMetadata is a secret-free projection used for listing.
type PasskeyMetadata struct {
	ID          string    `json:"id"`
	RPID        string    `json:"rp_id"`
	RPName      string    `json:"rp_name,omitempty"`
	UserID      []byte    `json:"user_id"`
	UserName    string    `json:"user_name,omitempty"`
	UserDisplay string    `json:"user_display,omitempty"`
	Level       uint8     `json:"level"`
	SignCount   uint32    `json:"sign_count"`
	CreatedAt   time.Time `json:"created_at"`
}

// ToPasskeyMetadata projects a passkey credential without its private key.
func ToPasskeyMetadata(c StoredCredential) PasskeyMetadata {
	return PasskeyMetadata{
		ID:          hex.EncodeToString(c.ID),
		RPID:        c.RPID,
		RPName:      c.RPName,
		UserID:      append([]byte(nil), c.UserID...),
		UserName:    c.UserName,
		UserDisplay: c.UserDisplay,
		Level:       c.Level,
		SignCount:   c.SignCount,
		CreatedAt:   c.CreatedAt,
	}
}

// ValidatePasskeyRecord validates passkey fields, level constraints, and P-256 key consistency.
func ValidatePasskeyRecord(c StoredCredential) error {
	if len(c.ID) == 0 {
		return errors.New("passkey credential id must not be empty")
	}
	if len(c.ID) > maxCredIDBytes {
		return fmt.Errorf("passkey credential id exceeds maximum length of %d bytes", maxCredIDBytes)
	}
	if err := ValidateTextField("rp_id", c.RPID, MaxNameBytes, false); err != nil {
		return err
	}
	if !IsPlausibleRPID(c.RPID) {
		return fmt.Errorf("invalid relying party id %q", c.RPID)
	}
	if err := ValidateTextField("rp_name", c.RPName, MaxFieldBytes, true); err != nil {
		return err
	}
	if len(c.UserID) == 0 {
		return errors.New("passkey user_id must not be empty")
	}
	if len(c.UserID) > maxUserIDBytes {
		return fmt.Errorf("passkey user_id exceeds maximum length of %d bytes", maxUserIDBytes)
	}
	if err := ValidateTextField("user_name", c.UserName, MaxFieldBytes, true); err != nil {
		return err
	}
	if err := ValidateTextField("user_display", c.UserDisplay, MaxFieldBytes, true); err != nil {
		return err
	}
	if c.Level > LevelTPMPAMPhrase {
		return fmt.Errorf("invalid security level %d (want 0, 1, or 2)", c.Level)
	}
	if c.Level == LevelTPMPAMPhrase && len(c.LockedSecret) > 0 {
		if len(c.PrivateKey) > 0 {
			return errors.New("level-2 stored passkey must not carry plaintext private_key")
		}
	} else {
		if len(c.PrivateKey) == 0 {
			return errors.New("passkey private_key must not be empty")
		}
		priv, err := parsePrivateKey(c.PrivateKey)
		if err != nil {
			return fmt.Errorf("invalid passkey private_key: %w", err)
		}
		if err := verifyECDSAP256Consistency(priv); err != nil {
			return fmt.Errorf("invalid passkey private_key: %w", err)
		}
	}
	if c.CreatedAt.IsZero() {
		return errors.New("passkey created_at must not be zero")
	}
	return nil
}

func verifyECDSAP256Consistency(priv *ecdsa.PrivateKey) error {
	if priv.Curve != elliptic.P256() {
		return errors.New("key curve must be P-256")
	}
	ecdhKey, err := priv.ECDH()
	if err != nil {
		return err
	}
	pubFromECDH := ecdhKey.PublicKey().Bytes()
	if len(pubFromECDH) != 65 || pubFromECDH[0] != 0x04 {
		return errors.New("unexpected uncompressed public key encoding")
	}
	if priv.PublicKey.X == nil || priv.PublicKey.Y == nil {
		return errors.New("missing public key coordinates")
	}
	wantX := priv.PublicKey.X.FillBytes(make([]byte, 32))
	wantY := priv.PublicKey.Y.FillBytes(make([]byte, 32))
	if !bytes.Equal(pubFromECDH[1:33], wantX) || !bytes.Equal(pubFromECDH[33:65], wantY) {
		return errors.New("public key coordinates do not match private scalar")
	}
	return nil
}

// MarshalPasskeyExport encodes an unlocked passkey credential into export JSON.
func MarshalPasskeyExport(c StoredCredential) ([]byte, error) {
	if len(c.PrivateKey) == 0 {
		return nil, errors.New("cannot export passkey record without unlocked private_key")
	}
	clean := cloneCredential(c)
	clean.LockedSecret = nil
	if err := ValidatePasskeyRecord(clean); err != nil {
		return nil, err
	}
	env := passkeyExportEnvelope{
		Format:  recordExportFormat,
		Version: recordExportVersion,
		Kind:    string(KindPasskey),
		Record:  clean,
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// UnmarshalPasskeyExport decodes and validates a passkey export JSON envelope.
func UnmarshalPasskeyExport(raw []byte) (StoredCredential, error) {
	if len(raw) == 0 {
		return StoredCredential{}, errors.New("passkey import input is empty")
	}
	if len(raw) > MaxRecordFileBytes {
		return StoredCredential{}, fmt.Errorf("passkey import exceeds maximum size of %d bytes", MaxRecordFileBytes)
	}
	var env passkeyExportEnvelope
	if err := DecodeStrictJSON(raw, &env); err != nil {
		return StoredCredential{}, fmt.Errorf("invalid passkey record JSON: %w", err)
	}
	if env.Format != recordExportFormat {
		return StoredCredential{}, fmt.Errorf("unexpected record format %q (want %q)", env.Format, recordExportFormat)
	}
	if env.Version != recordExportVersion {
		return StoredCredential{}, fmt.Errorf("unsupported record version %d", env.Version)
	}
	if env.Kind != string(KindPasskey) {
		return StoredCredential{}, fmt.Errorf("record kind is %q, expected %q", env.Kind, KindPasskey)
	}
	if err := ValidatePasskeyRecord(env.Record); err != nil {
		return StoredCredential{}, err
	}
	return env.Record, nil
}

// ImportPasskey validates and stores a full credential record with conflict checks.
func (v *Vault) ImportPasskey(cred StoredCredential, replace bool) error {
	if err := ValidatePasskeyRecord(cred); err != nil {
		return err
	}
	return v.WithExclusiveTx(func() error {
		if v.kind != KindPasskey {
			return errors.New("not a passkey vault")
		}
		var conflicts []int
		for i, c := range v.contents.Credentials {
			sameID := bytes.Equal(c.ID, cred.ID)
			sameAccount := c.RPID == cred.RPID && bytes.Equal(c.UserID, cred.UserID)
			if sameID || sameAccount {
				conflicts = append(conflicts, i)
			}
		}
		if len(conflicts) > 1 {
			return errors.New("imported passkey conflicts with multiple distinct existing records; refusing to overwrite")
		}
		if len(conflicts) == 1 {
			if !replace {
				return fmt.Errorf("passkey for %s (%s) already exists (use --replace to overwrite)",
					cred.RPID, CredIDPrefix(cred.ID))
			}
			v.contents.Credentials[conflicts[0]] = cloneCredential(cred)
			return v.saveLocked()
		}
		v.contents.Credentials = append(v.contents.Credentials, cloneCredential(cred))
		return v.saveLocked()
	})
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// MatchPasskeys selects credentials by exact hex ID, hex prefix, or RP ID.
func MatchPasskeys(creds []StoredCredential, selector string) []StoredCredential {
	needle := strings.ToLower(strings.TrimSpace(selector))
	if needle == "" {
		return nil
	}
	hexSel := isHexString(needle)

	if hexSel {
		for _, c := range creds {
			if hex.EncodeToString(c.ID) == needle {
				return []StoredCredential{cloneCredential(c)}
			}
		}
	}

	var out []StoredCredential
	for _, c := range creds {
		idHex := hex.EncodeToString(c.ID)
		if strings.ToLower(c.RPID) == needle || (hexSel && strings.HasPrefix(idHex, needle)) {
			out = append(out, cloneCredential(c))
		}
	}
	return out
}
