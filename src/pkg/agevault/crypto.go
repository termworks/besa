package agevault

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
)

const ageHeaderPrefix = "age-encryption.org/v1\n"

// IsAgeFile reports whether data begins with the standard age-encryption.org/v1 header.
func IsAgeFile(data []byte) bool {
	return bytes.HasPrefix(data, []byte(ageHeaderPrefix))
}

// DefaultIdentityPath returns the default path for an external age/YubiKey identity file.
func DefaultIdentityPath() string {
	if env := strings.TrimSpace(os.Getenv("BESA_AGE_IDENTITY")); env != "" {
		return env
	}
	dir := os.Getenv("XDG_DATA_HOME")
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(dir, "besa", "identity.txt")
}

func defaultClientUI() *plugin.ClientUI {
	return plugin.NewTerminalUI(
		func(format string, v ...any) {
			fmt.Fprintf(os.Stderr, format+"\n", v...)
		},
		func(format string, v ...any) {
			fmt.Fprintf(os.Stderr, "warning: "+format+"\n", v...)
		},
	)
}

// ParseRecipient parses a native PQ, tag-PQ, X25519, SSH, or plugin age recipient.
func ParseRecipient(raw string) (age.Recipient, bool, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, false, errors.New("age recipient must not be empty")
	}
	switch {
	case strings.HasPrefix(s, "age1pq1"):
		r, err := age.ParseHybridRecipient(s)
		return r, true, err
	case strings.HasPrefix(s, "age1tagpq1"):
		r, err := tag.ParseHybridRecipient(s)
		return r, true, err
	case strings.HasPrefix(s, "age1tag1"):
		r, err := tag.ParseRecipient(s)
		return r, false, err
	case strings.HasPrefix(s, "ssh-"):
		r, err := agessh.ParseRecipient(s)
		return r, false, err
	case strings.HasPrefix(s, "age1"):
		if r, err := age.ParseX25519Recipient(s); err == nil {
			return r, false, nil
		}
		r, err := plugin.NewRecipient(s, defaultClientUI())
		if err != nil {
			return nil, false, fmt.Errorf("invalid age recipient %q: %w", s, err)
		}
		return r, false, nil
	default:
		return nil, false, fmt.Errorf("unsupported age recipient %q", s)
	}
}

// IsPostQuantumRecipient reports whether raw is a post-quantum hybrid recipient.
func IsPostQuantumRecipient(raw string) bool {
	s := strings.TrimSpace(raw)
	return strings.HasPrefix(s, "age1pq1") || strings.HasPrefix(s, "age1tagpq1")
}

// AuditPostQuantum checks whether every recipient in list is post-quantum.
func AuditPostQuantum(recipients []string) (allPQ bool, classical []string) {
	for _, r := range recipients {
		if !IsPostQuantumRecipient(r) {
			classical = append(classical, r)
		}
	}
	return len(classical) == 0 && len(recipients) > 0, classical
}

// ParseIdentitiesFile parses native, PQ, plugin (e.g. age-plugin-yubikey), and SSH identities.
func ParseIdentitiesFile(path string) ([]age.Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading age identity file %q: %w", path, err)
	}
	return ParseIdentitiesBytes(data)
}

// ParseIdentitiesBytes parses one or more identities from raw file contents.
func ParseIdentitiesBytes(data []byte) ([]age.Identity, error) {
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		id, err := agessh.ParseIdentity(data)
		if err != nil {
			return nil, fmt.Errorf("parsing SSH identity: %w", err)
		}
		return []age.Identity{id}, nil
	}

	var out []age.Identity
	ui := defaultClientUI()
	sc := bufio.NewScanner(bytes.NewReader(data))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "AGE-SECRET-KEY-PQ-1"):
			id, err := age.ParseHybridIdentity(line)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo, err)
			}
			out = append(out, id)
		case strings.HasPrefix(line, "AGE-SECRET-KEY-1"):
			id, err := age.ParseX25519Identity(line)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo, err)
			}
			out = append(out, id)
		case strings.HasPrefix(line, "AGE-PLUGIN-"):
			id, err := plugin.NewIdentity(line, ui)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo, err)
			}
			out = append(out, id)
		default:
			return nil, fmt.Errorf("line %d: unrecognized age identity", lineNo)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("no age identities found")
	}
	return out, nil
}

// Encrypt encrypts plaintext to all specified recipient strings in standard age v1 format.
func Encrypt(plaintext []byte, recipientStrings []string) ([]byte, error) {
	if len(recipientStrings) == 0 {
		return nil, errors.New("at least one age recipient is required")
	}
	seen := map[string]bool{}
	recs := make([]age.Recipient, 0, len(recipientStrings))
	for _, raw := range recipientStrings {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		r, _, err := ParseRecipient(s)
		if err != nil {
			return nil, err
		}
		recs = append(recs, r)
	}
	if len(recs) == 0 {
		return nil, errors.New("at least one valid age recipient is required")
	}

	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recs...)
	if err != nil {
		return nil, fmt.Errorf("starting age encryption: %w", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, fmt.Errorf("writing age ciphertext: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("finalizing age encryption: %w", err)
	}
	return buf.Bytes(), nil
}

// Decrypt decrypts standard age v1 ciphertext using any matching identity.
func Decrypt(ciphertext []byte, identities ...age.Identity) ([]byte, error) {
	if len(identities) == 0 {
		return nil, errors.New("no age identities available for decryption")
	}
	r, err := age.Decrypt(bytes.NewReader(ciphertext), identities...)
	if err != nil {
		return nil, err
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("reading age plaintext: %w", err)
	}
	return plain, nil
}
