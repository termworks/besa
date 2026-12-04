package main

// Password record validation, serialization, metadata projection, and vault operations.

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
	recordExportFormat  = "secy-record"
	recordExportVersion = 1

	maxRecordFileBytes = 1 << 20
	maxNameBytes       = 256
	maxFieldBytes      = 2048
	maxPasswordBytes   = 65536
)

type passwordExportEnvelope struct {
	Format  string         `json:"format"`
	Version int            `json:"version"`
	Kind    string         `json:"kind"`
	Record  passwordRecord `json:"record"`
}

// passwordMetadata is a secret-free projection used for listing.
type passwordMetadata struct {
	Name      string    `json:"name"`
	Username  string    `json:"username,omitempty"`
	URL       string    `json:"url,omitempty"`
	Level     uint8     `json:"level"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func toPasswordMetadata(r passwordRecord) passwordMetadata {
	return passwordMetadata{
		Name:      r.Name,
		Username:  r.Username,
		URL:       r.URL,
		Level:     r.Level,
		CreatedAt: r.CreatedAt,
		UpdatedAt: r.UpdatedAt,
	}
}

func validateTextField(label, val string, maxLen int, allowEmpty bool) error {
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

func validatePasswordRecord(r passwordRecord, requireTimestamps bool) error {
	if err := validateTextField("password name", r.Name, maxNameBytes, false); err != nil {
		return err
	}
	if err := validateTextField("username", r.Username, maxFieldBytes, true); err != nil {
		return err
	}
	if err := validateTextField("url", r.URL, maxFieldBytes, true); err != nil {
		return err
	}
	if r.Level > levelTPMPAMPhrase {
		return fmt.Errorf("invalid security level %d (want 0, 1, or 2)", r.Level)
	}
	if r.Level == levelTPMPAMPhrase && len(r.LockedSecret) > 0 {
		if len(r.Password) > 0 {
			return errors.New("level-2 stored password must not carry plaintext password")
		}
	} else {
		if len(r.Password) == 0 {
			return errors.New("password must not be empty")
		}
		if len(r.Password) > maxPasswordBytes {
			return fmt.Errorf("password exceeds maximum length of %d bytes", maxPasswordBytes)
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

func marshalPasswordExport(r passwordRecord) ([]byte, error) {
	if len(r.Password) == 0 {
		return nil, errors.New("cannot export password record without unlocked password bytes")
	}
	clean := clonePasswordRecord(r)
	clean.LockedSecret = nil
	if err := validatePasswordRecord(clean, false); err != nil {
		return nil, err
	}
	env := passwordExportEnvelope{
		Format:  recordExportFormat,
		Version: recordExportVersion,
		Kind:    string(kindPassword),
		Record:  clean,
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func unmarshalPasswordExport(raw []byte) (passwordRecord, error) {
	if len(raw) == 0 {
		return passwordRecord{}, errors.New("password import input is empty")
	}
	if len(raw) > maxRecordFileBytes {
		return passwordRecord{}, fmt.Errorf("password import exceeds maximum size of %d bytes", maxRecordFileBytes)
	}
	var env passwordExportEnvelope
	if err := decodeStrictJSON(raw, &env); err != nil {
		return passwordRecord{}, fmt.Errorf("invalid password record JSON: %w", err)
	}
	if env.Format != recordExportFormat {
		return passwordRecord{}, fmt.Errorf("unexpected record format %q (want %q)", env.Format, recordExportFormat)
	}
	if env.Version != recordExportVersion {
		return passwordRecord{}, fmt.Errorf("unsupported record version %d", env.Version)
	}
	if env.Kind != string(kindPassword) {
		return passwordRecord{}, fmt.Errorf("record kind is %q, expected %q", env.Kind, kindPassword)
	}
	if err := validatePasswordRecord(env.Record, false); err != nil {
		return passwordRecord{}, err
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

func (v *vault) addPassword(rec passwordRecord, replace bool) error {
	if err := validatePasswordRecord(rec, false); err != nil {
		return err
	}
	now := time.Now().UTC()
	return v.withExclusiveTx(func() error {
		if v.kind != kindPassword {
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
		return v.saveLocked()
	})
}

func (v *vault) listPasswords() ([]passwordRecord, error) {
	var out []passwordRecord
	err := v.withExclusiveTx(func() error {
		if v.kind != kindPassword {
			return errors.New("not a password vault")
		}
		out = make([]passwordRecord, len(v.passwords.Entries))
		for i, e := range v.passwords.Entries {
			out[i] = clonePasswordRecord(e)
		}
		return nil
	})
	return out, err
}

func (v *vault) getPassword(name string) (passwordRecord, error) {
	if err := validateTextField("password name", name, maxNameBytes, false); err != nil {
		return passwordRecord{}, err
	}
	var found passwordRecord
	err := v.withExclusiveTx(func() error {
		if v.kind != kindPassword {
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

func (v *vault) removePasswords(pred func(passwordRecord) bool) ([]passwordRecord, error) {
	var gone []passwordRecord
	err := v.withExclusiveTx(func() error {
		if v.kind != kindPassword {
			return errors.New("not a password vault")
		}
		var kept []passwordRecord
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
		v.passwords.Entries = kept
		return v.saveLocked()
	})
	return gone, err
}

// sanitizeTerminalText escapes control and bidi formatting runes so stored metadata cannot manipulate terminals.
func sanitizeTerminalText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
