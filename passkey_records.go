package main

// Passkey record export/import, strict validation, metadata views, and selectors.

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
	Record  storedCredential `json:"record"`
}

// passkeyMetadata is a secret-free projection used for listing.
type passkeyMetadata struct {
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

func toPasskeyMetadata(c storedCredential) passkeyMetadata {
	return passkeyMetadata{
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

func validatePasskeyRecord(c storedCredential) error {
	if len(c.ID) == 0 {
		return errors.New("passkey credential id must not be empty")
	}
	if len(c.ID) > maxCredIDBytes {
		return fmt.Errorf("passkey credential id exceeds maximum length of %d bytes", maxCredIDBytes)
	}
	if err := validateTextField("rp_id", c.RPID, maxNameBytes, false); err != nil {
		return err
	}
	if !isPlausibleRPID(c.RPID) {
		return fmt.Errorf("invalid relying party id %q", c.RPID)
	}
	if err := validateTextField("rp_name", c.RPName, maxFieldBytes, true); err != nil {
		return err
	}
	if len(c.UserID) == 0 {
		return errors.New("passkey user_id must not be empty")
	}
	if len(c.UserID) > maxUserIDBytes {
		return fmt.Errorf("passkey user_id exceeds maximum length of %d bytes", maxUserIDBytes)
	}
	if err := validateTextField("user_name", c.UserName, maxFieldBytes, true); err != nil {
		return err
	}
	if err := validateTextField("user_display", c.UserDisplay, maxFieldBytes, true); err != nil {
		return err
	}
	if c.Level > levelTPMPAMPhrase {
		return fmt.Errorf("invalid security level %d (want 0, 1, or 2)", c.Level)
	}
	if c.Level == levelTPMPAMPhrase && len(c.LockedSecret) > 0 {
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

func marshalPasskeyExport(c storedCredential) ([]byte, error) {
	if len(c.PrivateKey) == 0 {
		return nil, errors.New("cannot export passkey record without unlocked private_key")
	}
	clean := cloneCredential(c)
	clean.LockedSecret = nil
	if err := validatePasskeyRecord(clean); err != nil {
		return nil, err
	}
	env := passkeyExportEnvelope{
		Format:  recordExportFormat,
		Version: recordExportVersion,
		Kind:    string(kindPasskey),
		Record:  clean,
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func unmarshalPasskeyExport(raw []byte) (storedCredential, error) {
	if len(raw) == 0 {
		return storedCredential{}, errors.New("passkey import input is empty")
	}
	if len(raw) > maxRecordFileBytes {
		return storedCredential{}, fmt.Errorf("passkey import exceeds maximum size of %d bytes", maxRecordFileBytes)
	}
	var env passkeyExportEnvelope
	if err := decodeStrictJSON(raw, &env); err != nil {
		return storedCredential{}, fmt.Errorf("invalid passkey record JSON: %w", err)
	}
	if env.Format != recordExportFormat {
		return storedCredential{}, fmt.Errorf("unexpected record format %q (want %q)", env.Format, recordExportFormat)
	}
	if env.Version != recordExportVersion {
		return storedCredential{}, fmt.Errorf("unsupported record version %d", env.Version)
	}
	if env.Kind != string(kindPasskey) {
		return storedCredential{}, fmt.Errorf("record kind is %q, expected %q", env.Kind, kindPasskey)
	}
	if err := validatePasskeyRecord(env.Record); err != nil {
		return storedCredential{}, err
	}
	return env.Record, nil
}

// importPasskey validates and stores a full credential record with explicit conflict rules.
func (v *vault) importPasskey(cred storedCredential, replace bool) error {
	if err := validatePasskeyRecord(cred); err != nil {
		return err
	}
	return v.withExclusiveTx(func() error {
		if v.kind != kindPasskey {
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
					cred.RPID, credIDPrefix(cred.ID))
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

// matchPasskeys selects credentials by exact hex ID, unambiguous hex ID prefix, or RP ID.
func matchPasskeys(creds []storedCredential, selector string) []storedCredential {
	needle := strings.ToLower(strings.TrimSpace(selector))
	if needle == "" {
		return nil
	}
	hexSel := isHexString(needle)

	// Prefer exact credential ID match when selector is a full hex ID.
	if hexSel {
		for _, c := range creds {
			if hex.EncodeToString(c.ID) == needle {
				return []storedCredential{cloneCredential(c)}
			}
		}
	}

	var out []storedCredential
	for _, c := range creds {
		idHex := hex.EncodeToString(c.ID)
		if strings.ToLower(c.RPID) == needle || (hexSel && strings.HasPrefix(idHex, needle)) {
			out = append(out, cloneCredential(c))
		}
	}
	return out
}
