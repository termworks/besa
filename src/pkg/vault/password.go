package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	recordExportFormat       = "besa-record"
	legacyRecordExportFormat = "secy-record"
	recordExportVersion      = 1

	MaxRecordFileBytes = 1 << 20
	MaxNameBytes       = 256
	MaxFieldBytes      = 2048
	MaxPasswordBytes   = 65536
)

type passwordExportEnvelope struct {
	Format  string         `json:"format"`
	Version int            `json:"version"`
	Kind    string         `json:"kind"`
	Record  PasswordRecord `json:"record"`
}

// PasswordMetadata is a secret-free projection used for listing.
type PasswordMetadata struct {
	Name        string            `json:"name"`
	Username    string            `json:"username,omitempty"`
	URL         string            `json:"url,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Level       uint8             `json:"level"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// ToPasswordMetadata projects a password record without secret material.
func ToPasswordMetadata(r PasswordRecord) PasswordMetadata {
	var attrs map[string]string
	if len(r.Attributes) > 0 {
		attrs = make(map[string]string, len(r.Attributes))
		for k, v := range r.Attributes {
			attrs[k] = v
		}
	}
	return PasswordMetadata{
		Name:        r.Name,
		Username:    r.Username,
		URL:         r.URL,
		Attributes:  attrs,
		ContentType: r.ContentType,
		Level:       r.Level,
		CreatedAt:   r.CreatedAt,
		UpdatedAt:   r.UpdatedAt,
	}
}

// ValidateTextField checks UTF-8 validity, byte length, and forbids control runes.
func ValidateTextField(label, val string, maxLen int, allowEmpty bool) error {
	if !allowEmpty && val == "" {
		return fmt.Errorf("%s must not be empty", label)
	}
	if len(val) > maxLen {
		return fmt.Errorf("%s exceeds maximum length of %d bytes", label, maxLen)
	}
	if !utf8.ValidString(val) {
		return fmt.Errorf("%s is not valid UTF-8", label)
	}
	for _, r := range val {
		if r == 0 || unicode.IsControl(r) {
			return fmt.Errorf("%s must not contain control characters", label)
		}
	}
	return nil
}

// ValidatePasswordRecord checks fields, level constraints, and optional timestamps.
func ValidatePasswordRecord(r PasswordRecord, requireTimestamps bool) error {
	if err := ValidateTextField("password name", r.Name, MaxNameBytes, false); err != nil {
		return err
	}
	if err := ValidateTextField("username", r.Username, MaxFieldBytes, true); err != nil {
		return err
	}
	if err := ValidateTextField("url", r.URL, MaxFieldBytes, true); err != nil {
		return err
	}
	if err := ValidateTextField("content_type", r.ContentType, MaxNameBytes, true); err != nil {
		return err
	}
	if len(r.Attributes) > 64 {
		return fmt.Errorf("too many attributes (%d, max 64)", len(r.Attributes))
	}
	for k, v := range r.Attributes {
		if err := ValidateTextField("attribute key", k, MaxNameBytes, false); err != nil {
			return err
		}
		if err := ValidateTextField("attribute value", v, MaxFieldBytes, true); err != nil {
			return err
		}
	}
	if r.Level > LevelYubiKey {
		return fmt.Errorf("invalid security level %d (want 0, 1, 2, or 3)", r.Level)
	}
	if len(r.RecoverySecret) > 0 && r.Level != LevelTPMPAMPhrase {
		return fmt.Errorf("level-%d stored password must not carry recovery_secret", r.Level)
	}
	if len(r.LockedSecret) > 0 {
		if r.Level == LevelTPMOnly {
			return errors.New("level-0 stored password must not carry locked_secret")
		}
		if len(r.Password) > 0 {
			return fmt.Errorf("level-%d stored password must not carry plaintext password", r.Level)
		}
	} else {
		if len(r.Password) == 0 {
			return errors.New("password must not be empty")
		}
		if len(r.Password) > MaxPasswordBytes {
			return fmt.Errorf("password exceeds maximum length of %d bytes", MaxPasswordBytes)
		}
	}
	if requireTimestamps {
		if r.CreatedAt.IsZero() {
			return errors.New("password record created_at must not be zero")
		}
		if r.UpdatedAt.IsZero() {
			return errors.New("password record updated_at must not be zero")
		}
	}
	return nil
}

// MarshalPasswordExport encodes an unlocked password record into export JSON.
func MarshalPasswordExport(r PasswordRecord) ([]byte, error) {
	if len(r.Password) == 0 {
		return nil, errors.New("cannot export password record without unlocked password bytes")
	}
	clean := clonePasswordRecord(r)
	clean.LockedSecret = nil
	clean.RecoverySecret = nil
	if err := ValidatePasswordRecord(clean, false); err != nil {
		return nil, err
	}
	env := passwordExportEnvelope{
		Format:  recordExportFormat,
		Version: recordExportVersion,
		Kind:    string(KindPassword),
		Record:  clean,
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// UnmarshalPasswordExport decodes and validates a password export JSON envelope.
func UnmarshalPasswordExport(raw []byte) (PasswordRecord, error) {
	if len(raw) == 0 {
		return PasswordRecord{}, errors.New("password import input is empty")
	}
	if len(raw) > MaxRecordFileBytes {
		return PasswordRecord{}, fmt.Errorf("password import exceeds maximum size of %d bytes", MaxRecordFileBytes)
	}
	var env passwordExportEnvelope
	if err := DecodeStrictJSON(raw, &env); err != nil {
		return PasswordRecord{}, fmt.Errorf("invalid password record JSON: %w", err)
	}
	if env.Format != recordExportFormat && env.Format != legacyRecordExportFormat {
		return PasswordRecord{}, fmt.Errorf("unexpected record format %q (want %q)", env.Format, recordExportFormat)
	}
	if env.Version != recordExportVersion {
		return PasswordRecord{}, fmt.Errorf("unsupported record version %d", env.Version)
	}
	if env.Kind != string(KindPassword) {
		return PasswordRecord{}, fmt.Errorf("record kind is %q, expected %q", env.Kind, KindPassword)
	}
	if err := ValidatePasswordRecord(env.Record, false); err != nil {
		return PasswordRecord{}, err
	}
	now := time.Now().UTC()
	if env.Record.CreatedAt.IsZero() {
		env.Record.CreatedAt = now
	}
	if env.Record.UpdatedAt.IsZero() {
		env.Record.UpdatedAt = env.Record.CreatedAt
	}
	return env.Record, nil
}

// AddPassword inserts or replaces a password record under lock.
func (v *Vault) AddPassword(rec PasswordRecord, replace bool) error {
	if err := ValidatePasswordRecord(rec, false); err != nil {
		return err
	}
	now := time.Now().UTC()
	return v.WithExclusiveTx(func() error {
		if v.kind != KindPassword {
			return errors.New("not a password vault")
		}
		idx := -1
		for i, existing := range v.passwords.Entries {
			if existing.Name == rec.Name {
				idx = i
				break
			}
		}
		if idx >= 0 && !replace {
			return fmt.Errorf("password %q already exists (use --replace to overwrite)", rec.Name)
		}
		entry := clonePasswordRecord(rec)
		if idx >= 0 {
			if entry.CreatedAt.IsZero() {
				entry.CreatedAt = v.passwords.Entries[idx].CreatedAt
			}
			if entry.UpdatedAt.IsZero() {
				entry.UpdatedAt = now
			}
			v.passwords.Entries[idx] = entry
		} else {
			if entry.CreatedAt.IsZero() {
				entry.CreatedAt = now
			}
			if entry.UpdatedAt.IsZero() {
				entry.UpdatedAt = entry.CreatedAt
			}
			v.passwords.Entries = append(v.passwords.Entries, entry)
		}
		v.passwords.Tombstones = clearTombstone(v.passwords.Tombstones, entry.Name)
		return v.saveLocked()
	})
}

// ListPasswords returns cloned password records from disk under lock.
func (v *Vault) ListPasswords() ([]PasswordRecord, error) {
	var out []PasswordRecord
	err := v.WithExclusiveTx(func() error {
		if v.kind != KindPassword {
			return errors.New("not a password vault")
		}
		out = make([]PasswordRecord, len(v.passwords.Entries))
		for i, e := range v.passwords.Entries {
			out[i] = clonePasswordRecord(e)
		}
		return nil
	})
	return out, err
}

// GetPassword retrieves a cloned password record by exact name.
func (v *Vault) GetPassword(name string) (PasswordRecord, error) {
	if err := ValidateTextField("password name", name, MaxNameBytes, false); err != nil {
		return PasswordRecord{}, err
	}
	var found PasswordRecord
	err := v.WithExclusiveTx(func() error {
		if v.kind != KindPassword {
			return errors.New("not a password vault")
		}
		for _, e := range v.passwords.Entries {
			if e.Name == name {
				found = clonePasswordRecord(e)
				return nil
			}
		}
		return fmt.Errorf("password %q not found", name)
	})
	return found, err
}

// RemovePasswords removes password records matching pred and persists the vault.
func (v *Vault) RemovePasswords(pred func(PasswordRecord) bool) ([]PasswordRecord, error) {
	var gone []PasswordRecord
	err := v.WithExclusiveTx(func() error {
		if v.kind != KindPassword {
			return errors.New("not a password vault")
		}
		var kept []PasswordRecord
		for _, e := range v.passwords.Entries {
			if pred(e) {
				gone = append(gone, clonePasswordRecord(e))
			} else {
				kept = append(kept, e)
			}
		}
		if len(gone) == 0 {
			return nil
		}
		now := time.Now().UTC()
		for _, e := range gone {
			v.passwords.Tombstones = upsertTombstone(v.passwords.Tombstones, e.Name, now)
		}
		v.passwords.Entries = kept
		return v.saveLocked()
	})
	return gone, err
}

// UpdatePassword mutates one matching password record in place under lock.
func (v *Vault) UpdatePassword(name string, fn func(*PasswordRecord) error) (PasswordRecord, error) {
	var updated PasswordRecord
	err := v.WithExclusiveTx(func() error {
		if v.kind != KindPassword {
			return errors.New("not a password vault")
		}
		idx := -1
		for i := range v.passwords.Entries {
			if v.passwords.Entries[i].Name == name {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("password %q not found", name)
		}
		cand := clonePasswordRecord(v.passwords.Entries[idx])
		if err := fn(&cand); err != nil {
			return err
		}
		if cand.Name != name {
			for i, existing := range v.passwords.Entries {
				if i != idx && existing.Name == cand.Name {
					return fmt.Errorf("password %q already exists", cand.Name)
				}
			}
		}
		if err := ValidatePasswordRecord(cand, false); err != nil {
			return err
		}
		now := time.Now().UTC()
		cand.UpdatedAt = now
		if cand.Name != name {
			v.passwords.Tombstones = upsertTombstone(v.passwords.Tombstones, name, now)
			v.passwords.Tombstones = clearTombstone(v.passwords.Tombstones, cand.Name)
		}
		v.passwords.Entries[idx] = cand
		updated = clonePasswordRecord(cand)
		return v.saveLocked()
	})
	return updated, err
}

// UpdatePasswordsBatch applies level/secret updates to multiple password records in one atomic save.
func (v *Vault) UpdatePasswordsBatch(updates map[string]PasswordRecord) error {
	if len(updates) == 0 {
		return nil
	}
	return v.WithExclusiveTx(func() error {
		if v.kind != KindPassword {
			return errors.New("not a password vault")
		}
		now := time.Now().UTC()
		seen := make(map[string]bool, len(updates))
		next := make([]PasswordRecord, len(v.passwords.Entries))
		for i, cur := range v.passwords.Entries {
			upd, ok := updates[cur.Name]
			if !ok {
				next[i] = cur
				continue
			}
			cand := clonePasswordRecord(cur)
			cand.Level = upd.Level
			cand.Password = append([]byte(nil), upd.Password...)
			cand.LockedSecret = append([]byte(nil), upd.LockedSecret...)
			cand.RecoverySecret = append([]byte(nil), upd.RecoverySecret...)
			cand.UpdatedAt = now
			if err := ValidatePasswordRecord(cand, true); err != nil {
				return fmt.Errorf("password %q: %w", cur.Name, err)
			}
			next[i] = cand
			seen[cur.Name] = true
		}
		if len(seen) != len(updates) {
			return errors.New("one or more target passwords were not found")
		}
		v.passwords.Entries = next
		return v.saveLocked()
	})
}

// MovePasswordFolder renames all entries under srcPrefix/ to dstPrefix/ atomically.
func (v *Vault) MovePasswordFolder(srcPrefix, dstPrefix string, replace bool) (int, error) {
	if srcPrefix == "" || dstPrefix == "" {
		return 0, errors.New("source and destination prefixes must not be empty")
	}
	if srcPrefix == dstPrefix {
		return 0, errors.New("source and destination are identical")
	}
	if PathMatchesPrefix(dstPrefix, srcPrefix) {
		return 0, fmt.Errorf("cannot move folder %q inside itself (%q)", srcPrefix, dstPrefix)
	}
	moved := 0
	err := v.WithExclusiveTx(func() error {
		if v.kind != KindPassword {
			return errors.New("not a password vault")
		}
		type plan struct {
			idx     int
			newName string
		}
		var plans []plan
		plannedDst := map[string]bool{}
		for i, e := range v.passwords.Entries {
			if e.Name == srcPrefix || strings.HasPrefix(e.Name, srcPrefix+"/") {
				if e.Level == LevelTPMPAMPhrase {
					return fmt.Errorf("level-2 entry %q must be moved individually so its passphrase encryption can be re-bound", e.Name)
				}
				suffix := strings.TrimPrefix(e.Name, srcPrefix)
				dst := dstPrefix + suffix
				if err := ValidateTextField("password name", dst, MaxNameBytes, false); err != nil {
					return err
				}
				plans = append(plans, plan{idx: i, newName: dst})
				plannedDst[dst] = true
			}
		}
		if len(plans) == 0 {
			return fmt.Errorf("no password matches %q", srcPrefix)
		}

		movingIdx := map[int]bool{}
		for _, p := range plans {
			movingIdx[p.idx] = true
		}

		var dropIdx map[int]bool
		for i, e := range v.passwords.Entries {
			if movingIdx[i] {
				continue
			}
			if plannedDst[e.Name] {
				if !replace {
					return fmt.Errorf("destination password %q already exists (use --replace to overwrite)", e.Name)
				}
				if dropIdx == nil {
					dropIdx = map[int]bool{}
				}
				dropIdx[i] = true
			}
		}

		now := time.Now().UTC()
		for _, p := range plans {
			oldName := v.passwords.Entries[p.idx].Name
			v.passwords.Entries[p.idx].Name = p.newName
			v.passwords.Entries[p.idx].UpdatedAt = now
			if !plannedDst[oldName] {
				v.passwords.Tombstones = upsertTombstone(v.passwords.Tombstones, oldName, now)
			}
			v.passwords.Tombstones = clearTombstone(v.passwords.Tombstones, p.newName)
		}
		if len(dropIdx) > 0 {
			kept := make([]PasswordRecord, 0, len(v.passwords.Entries)-len(dropIdx))
			for i, e := range v.passwords.Entries {
				if !dropIdx[i] {
					kept = append(kept, e)
				}
			}
			v.passwords.Entries = kept
		}
		moved = len(plans)
		return v.saveLocked()
	})
	return moved, err
}
