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
	Group       string    `json:"group,omitempty"`
	RPID        string    `json:"rp_id"`
	RPName      string    `json:"rp_name,omitempty"`
	UserID      []byte    `json:"user_id"`
	UserName    string    `json:"user_name,omitempty"`
	UserDisplay string    `json:"user_display,omitempty"`
	Level       uint8     `json:"level"`
	SignCount   uint32    `json:"sign_count"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
}

// ToPasskeyMetadata projects a passkey credential without its private key.
func ToPasskeyMetadata(c StoredCredential) PasskeyMetadata {
	return PasskeyMetadata{
		ID:          hex.EncodeToString(c.ID),
		Group:       c.Group,
		RPID:        c.RPID,
		RPName:      c.RPName,
		UserID:      append([]byte(nil), c.UserID...),
		UserName:    c.UserName,
		UserDisplay: c.UserDisplay,
		Level:       c.Level,
		SignCount:   c.SignCount,
		CreatedAt:   c.CreatedAt,
		UpdatedAt:   c.UpdatedAt,
	}
}

// PasskeyDisplayPath returns the hierarchical display path for a passkey.
func PasskeyDisplayPath(c StoredCredential) string {
	account := c.UserName
	if account == "" {
		account = c.UserDisplay
	}
	if account == "" {
		account = CredIDPrefix(c.ID)
	}
	if c.Group != "" {
		return c.Group + "/" + c.RPID + "/" + account
	}
	return c.RPID + "/" + account
}

// ValidatePasskeyRecord validates passkey fields, level constraints, and P-256 key consistency.
func ValidatePasskeyRecord(c StoredCredential) error {
	if len(c.ID) == 0 {
		return errors.New("passkey credential id must not be empty")
	}
	if len(c.ID) > maxCredIDBytes {
		return fmt.Errorf("passkey credential id exceeds maximum length of %d bytes", maxCredIDBytes)
	}
	if c.Group != "" {
		norm, err := NormalizePrefix(c.Group)
		if err != nil {
			return fmt.Errorf("invalid passkey group %q: %w", c.Group, err)
		}
		if norm != c.Group {
			return fmt.Errorf("passkey group %q must be normalized as %q", c.Group, norm)
		}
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
	if c.Level > LevelYubiKey {
		return fmt.Errorf("invalid security level %d (want 0, 1, 2, or 3)", c.Level)
	}
	if len(c.RecoverySecret) > 0 && c.Level != LevelTPMPAMPhrase {
		return fmt.Errorf("level-%d stored passkey must not carry recovery_secret", c.Level)
	}
	if len(c.LockedSecret) > 0 {
		if c.Level == LevelTPMOnly {
			return errors.New("level-0 stored passkey must not carry locked_secret")
		}
		if len(c.PrivateKey) > 0 {
			return fmt.Errorf("level-%d stored passkey must not carry plaintext private_key", c.Level)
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
	clean.RecoverySecret = nil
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
	if env.Format != recordExportFormat && env.Format != legacyRecordExportFormat {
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
			oldID := hex.EncodeToString(v.contents.Credentials[conflicts[0]].ID)
			newID := hex.EncodeToString(cred.ID)
			if oldID != newID {
				v.contents.Tombstones = upsertTombstone(v.contents.Tombstones, oldID, time.Now().UTC())
			}
			v.contents.Credentials[conflicts[0]] = cloneCredential(cred)
			v.contents.Tombstones = clearTombstone(v.contents.Tombstones, newID)
			return v.saveLocked()
		}
		v.contents.Credentials = append(v.contents.Credentials, cloneCredential(cred))
		v.contents.Tombstones = clearTombstone(v.contents.Tombstones, hex.EncodeToString(cred.ID))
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

// UpdatePasskey mutates one matching passkey credential in place under lock.
func (v *Vault) UpdatePasskey(id []byte, fn func(*StoredCredential) error) (StoredCredential, error) {
	var updated StoredCredential
	err := v.WithExclusiveTx(func() error {
		if v.kind != KindPasskey {
			return errors.New("not a passkey vault")
		}
		idx := -1
		for i := range v.contents.Credentials {
			if bytes.Equal(v.contents.Credentials[i].ID, id) {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("passkey %s not found", CredIDPrefix(id))
		}
		cand := cloneCredential(v.contents.Credentials[idx])
		if err := fn(&cand); err != nil {
			return err
		}
		cand.UpdatedAt = time.Now().UTC()
		if err := ValidatePasskeyRecord(cand); err != nil {
			return err
		}
		v.contents.Credentials[idx] = cand
		updated = cloneCredential(cand)
		return v.saveLocked()
	})
	return updated, err
}

// UpdatePasskeysBatch applies level/secret updates to multiple passkeys in one atomic save.
func (v *Vault) UpdatePasskeysBatch(updates map[string]StoredCredential) error {
	if len(updates) == 0 {
		return nil
	}
	return v.WithExclusiveTx(func() error {
		if v.kind != KindPasskey {
			return errors.New("not a passkey vault")
		}
		seen := make(map[string]bool, len(updates))
		next := make([]StoredCredential, len(v.contents.Credentials))
		for i, cur := range v.contents.Credentials {
			key := hex.EncodeToString(cur.ID)
			upd, ok := updates[key]
			if !ok {
				next[i] = cur
				continue
			}
			cand := cloneCredential(cur)
			cand.Level = upd.Level
			cand.PrivateKey = append([]byte(nil), upd.PrivateKey...)
			cand.LockedSecret = append([]byte(nil), upd.LockedSecret...)
			cand.RecoverySecret = append([]byte(nil), upd.RecoverySecret...)
			cand.UpdatedAt = time.Now().UTC()
			if err := ValidatePasskeyRecord(cand); err != nil {
				return fmt.Errorf("passkey %s: %w", CredIDPrefix(cur.ID), err)
			}
			next[i] = cand
			seen[key] = true
		}
		if len(seen) != len(updates) {
			return errors.New("one or more target passkeys were not found")
		}
		v.contents.Credentials = next
		return v.saveLocked()
	})
}

// MatchPasskeys selects credentials by hex ID, hex prefix, RP ID, or hierarchical path.
func MatchPasskeys(creds []StoredCredential, selector string) []StoredCredential {
	needle := strings.ToLower(strings.Trim(strings.TrimSpace(selector), "/"))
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
		dispPath := strings.ToLower(PasskeyDisplayPath(c))
		rpAccount := strings.ToLower(c.RPID + "/" + passkeyAccountLabel(c))
		if strings.ToLower(c.RPID) == needle ||
			dispPath == needle ||
			rpAccount == needle ||
			(hexSel && strings.HasPrefix(idHex, needle)) {
			out = append(out, cloneCredential(c))
		}
	}
	return out
}

func passkeyAccountLabel(c StoredCredential) string {
	if c.UserName != "" {
		return c.UserName
	}
	if c.UserDisplay != "" {
		return c.UserDisplay
	}
	return CredIDPrefix(c.ID)
}
