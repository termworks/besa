package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

// fakeTPMProvider simulates machine-bound TPM sealing in memory for tests.
type fakeTPMProvider struct {
	mu      sync.Mutex
	key     []byte
	failErr error
	seals   int
}

func newFakeTPM(t *testing.T) *fakeTPMProvider {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return &fakeTPMProvider{key: k}
}

func (f *fakeTPMProvider) available() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failErr
}

func (f *fakeTPMProvider) seal(secret []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return nil, f.failErr
	}
	f.seals++
	block, err := aes.NewCipher(f.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, gcm.Seal(nil, nonce, secret, []byte("fake-tpm"))...), nil
}

func (f *fakeTPMProvider) unseal(blob []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return nil, f.failErr
	}
	block, err := aes.NewCipher(f.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize() {
		return nil, errors.New("fake TPM blob truncated")
	}
	nonce, ct := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, []byte("fake-tpm"))
}

func withFakeTPM(t *testing.T) *fakeTPMProvider {
	t.Helper()
	prev := activeTPM
	sim := newFakeTPM(t)
	activeTPM = sim
	t.Cleanup(func() { activeTPM = prev })
	return sim
}

type fakeBiometric struct {
	allow bool
	err   error
	calls int
}

func (f *fakeBiometric) verify(reason string) (bool, error) {
	f.calls++
	return f.allow, f.err
}

type scriptedPrompter struct {
	secrets []string
	lines   []string
	sIdx    int
	lIdx    int
}

func (p *scriptedPrompter) readSecret(prompt string, confirm bool, minLen int) ([]byte, error) {
	if p.sIdx >= len(p.secrets) {
		return nil, errors.New("unexpected secret prompt")
	}
	val := []byte(p.secrets[p.sIdx])
	p.sIdx++
	if len(val) < minLen {
		return nil, errors.New("input too short")
	}
	return val, nil
}

func (p *scriptedPrompter) readLinePrompt(prompt string) (string, error) {
	if p.lIdx >= len(p.lines) {
		return "", errors.New("unexpected confirmation prompt")
	}
	val := p.lines[p.lIdx]
	p.lIdx++
	return val, nil
}

type testHarness struct {
	svc    *credentialService
	stdout *bytes.Buffer
	stderr *bytes.Buffer
	auth   *fakeBiometric
	prompt *scriptedPrompter
	fds    map[int]string
}

func newTestHarness(allowAuth bool) *testHarness {
	h := &testHarness{
		stdout: &bytes.Buffer{},
		stderr: &bytes.Buffer{},
		auth:   &fakeBiometric{allow: allowAuth},
		prompt: &scriptedPrompter{},
		fds:    map[int]string{},
	}
	h.svc = &credentialService{
		stdin:      &bytes.Buffer{},
		stdout:     h.stdout,
		stderr:     h.stderr,
		prompter:   h.prompt,
		verifier:   h.auth,
		skipHarden: true,
		fdOpener: func(fd int) (io.ReadCloser, bool, error) {
			data, ok := h.fds[fd]
			if !ok {
				return nil, false, errors.New("fd not open")
			}
			return io.NopCloser(strings.NewReader(data)), true, nil
		},
	}
	return h
}

func (h *testHarness) run(args ...string) (int, string, string) {
	h.stdout.Reset()
	h.stderr.Reset()
	code := runCLI(args, h.svc)
	return code, h.stdout.String(), h.stderr.String()
}

func TestCommandSymmetryAcrossGroups(t *testing.T) {
	wantActions := []string{"init", "add", "list", "get", "delete", "rekey", "backup", "restore"}
	gotActions := credentialActionNames()
	if strings.Join(gotActions, ",") != strings.Join(wantActions, ",") {
		t.Fatalf("actions = %v, want %v", gotActions, wantActions)
	}
	wantAliases := []string{"export", "import"}
	gotAliases := credentialAliasNames()
	if strings.Join(gotAliases, ",") != strings.Join(wantAliases, ",") {
		t.Fatalf("aliases = %v, want %v", gotAliases, wantAliases)
	}

	h := newTestHarness(true)
	for _, group := range []string{"password", "passkey"} {
		code, stdout, stderr := h.run(group, "--help")
		if code != 0 || stdout != "" {
			t.Fatalf("%s --help: code=%d stdout=%q stderr=%q", group, code, stdout, stderr)
		}
		for _, act := range append(wantActions, wantAliases...) {
			if !strings.Contains(stderr, act) {
				t.Errorf("%s --help missing action %q", group, act)
			}
			c2, out2, err2 := h.run(group, act, "--help")
			if c2 != 0 || out2 != "" {
				t.Errorf("%s %s --help: code=%d stdout=%q stderr=%q", group, act, c2, out2, err2)
			}
		}
	}

	// Passkey get help must explicitly state that it exports secrets/private keys.
	_, _, help := h.run("passkey", "get", "--help")
	if !strings.Contains(strings.ToLower(help), "private key") {
		t.Errorf("passkey get --help should warn about exporting private key: %s", help)
	}
}

func TestParserRejectsInvalidAndConflictingFlags(t *testing.T) {
	cases := [][]string{
		{"password", "unknown-action"},
		{"passkey", "unknown-action"},
		{"password", "list", "--bogus"},
		{"passkey", "list", "--bogus"},
		{"password", "list", "extra-pos"},
		{"passkey", "list", "extra-pos"},
		{"password", "get", "name", "--json"},
		{"passkey", "get", "id", "--json"},
		{"password", "add", "--unlock", "tpm", "foo"},
		{"passkey", "add", "--username", "bob", "--input", "x.json"},
		{"password", "add", "--input", "x.json", "--username", "bob"},
		{"password", "add", "--input", "x.json", "extra-name"},
		{"password", "add", "--passphrase-fd", "3", "--password-fd", "3", "foo"},
		{"password", "add", "--passphrase-fd", "3", "--entry-passphrase-fd", "3", "foo"},
		{"password", "add", "--password-fd", "4", "--entry-passphrase-fd", "4", "foo"},
		{"password", "add", "--level", "3", "foo"},
		{"password", "add", "--level", "-1", "foo"},
		{"password", "add", "--level", "abc", "foo"},
		{"password", "list", "--level", "1"},
		{"password", "get", "--level", "1", "foo"},
		{"password", "add", "--input", "-", "--entry-passphrase-fd", "0"},
		{"password", "rekey", "--passphrase-fd", "3", "--new-passphrase-fd", "3", "passphrase"},
		{"passkey", "rekey", "--passphrase-fd", "3", "--new-passphrase-fd", "3", "passphrase"},
		{"password", "add", "--input", "-", "--passphrase-fd", "0"},
		{"passkey", "add", "--input", "-", "--passphrase-fd", "0"},
		{"passkey", "add"},
		{"password", "import"},
		{"passkey", "import"},
		{"password", "backup"},
		{"passkey", "backup"},
		{"password", "restore"},
		{"passkey", "restore"},
		{"password", "restore", "--input", "-"},
		{"-list", "-forget", "example.com"},
		{"-list", "-auto-approve"},
		{"-new-passphrase-fd", "3", "-list"},
	}

	h := newTestHarness(true)
	for _, args := range cases {
		code, stdout, _ := h.run(args...)
		if code == 0 {
			t.Errorf("expected failure for args %v, got exit 0", args)
		}
		if stdout != "" {
			t.Errorf("args %v wrote to stdout on error: %q", args, stdout)
		}
	}
}
