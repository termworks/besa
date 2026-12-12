package vault

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"path"
	"strings"
	"unicode/utf8"
)

const (
	pwLower   = "abcdefghijklmnopqrstuvwxyz"
	pwUpper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	pwDigits  = "0123456789"
	pwSymbols = "!@#$%^&*()-_=+[]{}"
)

// NormalizePath strips leading/trailing slashes and validates hierarchical path segments.
func NormalizePath(raw string) (string, error) {
	trimmed := strings.Trim(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("path must not be empty")
	}
	if err := ValidateTextField("path", trimmed, MaxNameBytes, false); err != nil {
		return "", err
	}
	parts := strings.Split(trimmed, "/")
	for _, seg := range parts {
		if seg == "" {
			return "", fmt.Errorf("path %q must not contain empty segments", raw)
		}
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("path %q must not contain %q segments", raw, seg)
		}
	}
	return trimmed, nil
}

// NormalizePrefix normalizes an optional path prefix or group folder (empty or "/" returns "").
func NormalizePrefix(raw string) (string, error) {
	trimmed := strings.Trim(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", nil
	}
	return NormalizePath(trimmed)
}

// PathMatchesPrefix reports whether name equals prefix or lives under prefix/.
func PathMatchesPrefix(name, prefix string) bool {
	if prefix == "" {
		return true
	}
	return name == prefix || strings.HasPrefix(name, prefix+"/")
}

// HasGlob reports whether s contains glob wildcard characters.
func HasGlob(s string) bool {
	return strings.ContainsAny(s, "*?[")
}

// MatchPathGlob matches a slash-separated path against a glob pattern supporting *, ?, [...], and **.
func MatchPathGlob(pattern, name string) (bool, error) {
	pat := strings.Trim(strings.TrimSpace(pattern), "/")
	if pat == "" {
		return false, errors.New("glob pattern must not be empty")
	}
	pSegs := strings.Split(pat, "/")
	for _, s := range pSegs {
		if s != "**" {
			if _, err := path.Match(s, ""); err != nil {
				return false, fmt.Errorf("invalid glob pattern %q: %w", pattern, err)
			}
		}
	}
	nSegs := strings.Split(strings.Trim(name, "/"), "/")
	return matchSegments(pSegs, nSegs), nil
}

func matchSegments(pat, name []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			pat = pat[1:]
			if len(pat) == 0 {
				return true
			}
			for i := 0; i <= len(name); i++ {
				if matchSegments(pat, name[i:]) {
					return true
				}
			}
			return false
		}
		if len(name) == 0 {
			return false
		}
		ok, err := path.Match(pat[0], name[0])
		if err != nil || !ok {
			return false
		}
		pat = pat[1:]
		name = name[1:]
	}
	return len(name) == 0
}

// FirstLine returns the first line of body without trailing CR or LF.
func FirstLine(body []byte) []byte {
	idx := bytes.IndexByte(body, '\n')
	line := body
	if idx >= 0 {
		line = body[:idx]
	}
	return bytes.TrimSuffix(line, []byte{'\r'})
}

// ReplaceFirstLine replaces the first line of body while preserving subsequent lines verbatim.
func ReplaceFirstLine(body, newFirst []byte) []byte {
	idx := bytes.IndexByte(body, '\n')
	if idx < 0 {
		return append([]byte(nil), newFirst...)
	}
	rest := body[idx:]
	out := make([]byte, 0, len(newFirst)+len(rest))
	out = append(out, newFirst...)
	out = append(out, rest...)
	return out
}

func isDocumentHeaderKey(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// ParseDocumentFields parses key: value metadata lines from lines 2+ of a secret body.
func ParseDocumentFields(body []byte) map[string]string {
	idx := bytes.IndexByte(body, '\n')
	if idx < 0 || idx+1 >= len(body) {
		return nil
	}
	rest := body[idx+1:]
	fields := map[string]string{}
	for len(rest) > 0 {
		var rawLine []byte
		if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
			rawLine = rest[:nl]
			rest = rest[nl+1:]
		} else {
			rawLine = rest
			rest = nil
		}
		rawLine = bytes.TrimSuffix(rawLine, []byte{'\r'})
		colon := bytes.IndexByte(rawLine, ':')
		if colon <= 0 {
			continue
		}
		if colon+1 < len(rawLine) && rawLine[colon+1] != ' ' && rawLine[colon+1] != '\t' {
			continue
		}
		key := strings.TrimSpace(string(rawLine[:colon]))
		if !isDocumentHeaderKey(key) {
			continue
		}
		lk := strings.ToLower(key)
		if _, exists := fields[lk]; !exists {
			fields[lk] = strings.TrimSpace(string(rawLine[colon+1:]))
		}
	}
	if len(fields) == 0 {
		return nil
	}
	return fields
}

// ExtractDocumentField looks up a case-insensitive key: value field from lines 2+ of body.
func ExtractDocumentField(body []byte, key string) (string, bool) {
	fields := ParseDocumentFields(body)
	if len(fields) == 0 {
		return "", false
	}
	v, ok := fields[strings.ToLower(strings.TrimSpace(key))]
	return v, ok
}

// SyncMetadataFromBody copies username and url fields from lines 2+ into PasswordRecord metadata.
func SyncMetadataFromBody(rec *PasswordRecord) {
	if rec == nil || len(rec.Password) == 0 || !utf8.Valid(rec.Password) {
		return
	}
	fields := ParseDocumentFields(rec.Password)
	if len(fields) == 0 {
		return
	}
	for _, key := range []string{"username", "user", "login"} {
		if u, ok := fields[key]; ok && u != "" {
			if ValidateTextField("username", u, MaxFieldBytes, true) == nil {
				rec.Username = u
			}
			break
		}
	}
	if u, ok := fields["url"]; ok && u != "" {
		if ValidateTextField("url", u, MaxFieldBytes, true) == nil {
			rec.URL = u
		}
	}
}

// RenderRecordDocument returns the full secret body plus any struct username/url absent from lines 2+.
func RenderRecordDocument(rec PasswordRecord) []byte {
	var buf bytes.Buffer
	buf.Write(rec.Password)
	fields := ParseDocumentFields(rec.Password)
	needNewline := len(rec.Password) > 0 && rec.Password[len(rec.Password)-1] != '\n'
	appendField := func(k, v string) {
		if v == "" {
			return
		}
		if fields != nil {
			if _, ok := fields[k]; ok {
				return
			}
		}
		if needNewline {
			buf.WriteByte('\n')
			needNewline = false
		}
		buf.WriteString(k)
		buf.WriteString(": ")
		buf.WriteString(v)
		buf.WriteByte('\n')
	}
	appendField("username", rec.Username)
	appendField("url", rec.URL)
	return buf.Bytes()
}

// GeneratePassword generates a cryptographically random password of length in [8, 256].
func GeneratePassword(length int, symbols bool) ([]byte, error) {
	if length < 8 || length > 256 {
		return nil, fmt.Errorf("password length %d out of range (want 8..256)", length)
	}
	classes := []string{pwLower, pwUpper, pwDigits}
	if symbols {
		classes = append(classes, pwSymbols)
	}
	pool := strings.Join(classes, "")

	out := make([]byte, 0, length)
	for _, cls := range classes {
		c, err := randChar(cls)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	for len(out) < length {
		c, err := randChar(pool)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	for i := len(out) - 1; i > 0; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return nil, err
		}
		j := int(n.Int64())
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func randChar(alphabet string) (byte, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
	if err != nil {
		return 0, err
	}
	return alphabet[n.Int64()], nil
}
