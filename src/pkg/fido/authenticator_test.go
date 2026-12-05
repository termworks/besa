package fido

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/termworks/besa/src/pkg/ui"
	"github.com/termworks/besa/src/pkg/vault"
)

type scriptedApprover struct {
	reply   string
	title   string
	choices []string
}

func (s *scriptedApprover) Confirm(title string, choices []string) (string, error) {
	s.title = title
	s.choices = append([]string(nil), choices...)
	return s.reply, nil
}

func testPrivateKey(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pkcs8
}

func testCred(t *testing.T, id, rp, name string, created time.Time) vault.StoredCredential {
	t.Helper()
	return vault.StoredCredential{
		ID:         []byte(id),
		RPID:       rp,
		UserID:     []byte("user-" + id),
		UserName:   name,
		PrivateKey: testPrivateKey(t),
		CreatedAt:  created,
	}
}

func testVaultWith(t *testing.T, creds ...vault.StoredCredential) *vault.Vault {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault.pkv")
	v, err := vault.Create(path, vault.ModePassphrase, []byte("test-passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.SetCredentials(creds); err != nil {
		t.Fatal(err)
	}
	return v
}

func encodeGetAssertion(t *testing.T, rpID string) []byte {
	t.Helper()
	body, err := MarshalCBOR(GetAssertionRequest{
		RPID:           rpID,
		ClientDataHash: bytes.Repeat([]byte{1}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func decodeAssertion(t *testing.T, raw []byte) GetAssertionResponse {
	t.Helper()
	if len(raw) < 1 || raw[0] != StatusOK {
		t.Fatalf("getAssertion status = 0x%02x, want OK; body=%x", raw[0], raw)
	}
	var resp GetAssertionResponse
	if err := UnmarshalCBOR(raw[1:], &resp); err != nil {
		t.Fatalf("decoding assertion: %v", err)
	}
	return resp
}

func TestAccountPickerRowsAreUniqueForDuplicateNames(t *testing.T) {
	a := vault.StoredCredential{ID: []byte("aaaaaaaaaaaaaaaa"), UserName: "alice"}
	b := vault.StoredCredential{ID: []byte("bbbbbbbbbbbbbbbb"), UserName: "alice"}
	p := newAccountPicker([]vault.StoredCredential{a, b})

	if p.items[0].name != "alice" || p.items[1].name != "alice" {
		t.Fatalf("names = %q, %q, want alice, alice", p.items[0].name, p.items[1].name)
	}
	if p.items[0].row == p.items[1].row || p.items[0].key == p.items[1].key {
		t.Fatalf("duplicate-name rows collapsed")
	}
	if p.items[0].label == p.items[1].label {
		t.Fatalf("colliding names kept the same visible label %q", p.items[0].label)
	}
	if !strings.Contains(p.items[0].label, vault.CredIDPrefix(a.ID)) {
		t.Errorf("label %q missing cred id prefix", p.items[0].label)
	}
	if !strings.Contains(p.items[1].label, vault.CredIDPrefix(b.ID)) {
		t.Errorf("label %q missing cred id prefix", p.items[1].label)
	}
	if want := "\t" + p.items[0].label + "\t" + p.items[0].subtext; p.items[0].row != want {
		t.Errorf("row = %q, want %q", p.items[0].row, want)
	}
}

func TestAccountPickerRowsAreUniqueWhenNamesAreMissing(t *testing.T) {
	a := vault.StoredCredential{ID: []byte("first-credential")}
	b := vault.StoredCredential{ID: []byte("second-credential")}
	p := newAccountPicker([]vault.StoredCredential{a, b})

	if p.items[0].name != "this account" || p.items[1].name != "this account" {
		t.Fatalf("fallback names = %q, %q", p.items[0].name, p.items[1].name)
	}
	if p.items[0].row == p.items[1].row || p.items[0].key == p.items[1].key {
		t.Fatal("nameless accounts produced identical picker rows")
	}
	if p.items[0].label == p.items[1].label {
		t.Fatal("nameless accounts kept the same visible label")
	}
}

func TestAccountPickerKeepsCleanLabelWhenNamesDiffer(t *testing.T) {
	p := newAccountPicker([]vault.StoredCredential{
		{ID: []byte("aaaaaaaaaaaaaaaa"), UserName: "alice"},
		{ID: []byte("bbbbbbbbbbbbbbbb"), UserName: "bob"},
	})
	if p.items[0].label != "alice" || p.items[1].label != "bob" {
		t.Fatalf("labels = %q, %q", p.items[0].label, p.items[1].label)
	}
}

func TestAccountPickerMatchSelectsByIndexAndCredID(t *testing.T) {
	first := vault.StoredCredential{ID: []byte("aaaaaaaaaaaaaaaa"), UserName: "alice"}
	second := vault.StoredCredential{ID: []byte("bbbbbbbbbbbbbbbb"), UserName: "alice"}
	p := newAccountPicker([]vault.StoredCredential{first, second})

	if i := p.match(p.items[1].key); i != 1 {
		t.Fatalf("picker key matched index %d, want 1", i)
	}
	if i := p.match(p.items[1].row); i != 1 {
		t.Fatalf("raw row matched index %d, want 1", i)
	}
	if i := p.match(p.items[0].key); i != 0 {
		t.Fatalf("first key matched index %d, want 0", i)
	}
	if i := p.match(vault.CredIDPrefix(second.ID)); i != 1 {
		t.Fatalf("credential-id prefix matched index %d, want 1", i)
	}
}

func TestAccountPickerMatchRejectsAmbiguousBareLabel(t *testing.T) {
	first := vault.StoredCredential{ID: []byte("aaaaaaaaaaaaaaaa"), UserName: "alice"}
	second := vault.StoredCredential{ID: []byte("bbbbbbbbbbbbbbbb"), UserName: "alice"}
	p := newAccountPicker([]vault.StoredCredential{first, second})

	if i := p.match("alice"); i != -1 {
		t.Fatalf("bare shared name matched %d", i)
	}
	if i := p.match(""); i != -1 {
		t.Fatalf("empty choice matched %d", i)
	}
	if i := p.match("this account"); i != -1 {
		t.Fatalf("unrelated label matched %d", i)
	}
}

func TestAccountPickerMatchAcceptsUniqueBareLabel(t *testing.T) {
	p := newAccountPicker([]vault.StoredCredential{
		{ID: []byte("aaaaaaaaaaaaaaaa"), UserName: "alice"},
		{ID: []byte("bbbbbbbbbbbbbbbb"), UserName: "bob"},
	})
	if i := p.match("bob"); i != 1 {
		t.Fatalf("unique label matched %d, want 1", i)
	}
	if i := p.match("alice"); i != 0 {
		t.Fatalf("unique label matched %d, want 0", i)
	}
}

func TestMenuSelectionKeepsSubtext(t *testing.T) {
	got := ui.MenuSelection([]byte("alice\te2f02eed7cb9df6b\n"))
	if got != "alice\te2f02eed7cb9df6b" {
		t.Fatalf("MenuSelection = %q", got)
	}
	if got := ui.MenuSelection([]byte("Create passkey\n")); got != "Create passkey" {
		t.Fatalf("plain selection = %q", got)
	}
}

func TestCredIDPrefixMatchesListColumn(t *testing.T) {
	id := []byte("abcdefghijklmnop")
	if got, want := vault.CredIDPrefix(id), "6162636465666768"; got != want {
		t.Fatalf("CredIDPrefix = %q, want %q", got, want)
	}
	if got := vault.CredIDPrefix([]byte("short")); got != "73686f7274" {
		t.Fatalf("short id prefix = %q", got)
	}
	if got := vault.CredIDPrefix(nil); got != "" {
		t.Fatalf("empty id prefix = %q", got)
	}
}

func TestSanitizePickerFieldDropsControlAndFormatRunes(t *testing.T) {
	cases := []struct{ in, want string }{
		{"ali\tce\n", "ali ce"},
		{"ali\x00ce", "alice"},
		{"\x1b[31malice", "[31malice"},
		{"alice\x7f\u0085", "alice"},
		{"\u202Eecila", "ecila"},
		{"al\u200Bice", "alice"},
		{"\u2066alice\u2069\uFEFF", "alice"},
		{"alice\u00a0\u00a0smith", "alice smith"},
		{"  alice  \r\n ", "alice"},
		{"Zoë 名前", "Zoë 名前"},
	}
	for _, c := range cases {
		if got := sanitizePickerField(c.in); got != c.want {
			t.Errorf("sanitizePickerField(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestAccountPickerSanitizesHostileNames(t *testing.T) {
	p := newAccountPicker([]vault.StoredCredential{
		{ID: []byte("aaaaaaaaaaaaaaaa"), UserName: "ali\x00ce"},
		{ID: []byte("bbbbbbbbbbbbbbbb"), UserName: "al\u200Bi\u202Ece"},
	})
	for _, it := range p.items {
		if strings.ContainsAny(it.row, "\x00\u200B\u202E\n") {
			t.Fatalf("row %q carries control or format runes", it.row)
		}
	}
	if p.items[0].label == p.items[1].label {
		t.Fatalf("lookalike names kept same label %q", p.items[0].label)
	}
}

func TestGetAssertionDuplicateNamesSelectsChosenCredential(t *testing.T) {
	older := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	first := testCred(t, "aaaaaaaaaaaaaaaa", "example.test", "alice", older)
	second := testCred(t, "bbbbbbbbbbbbbbbb", "example.test", "alice", newer)
	v := testVaultWith(t, first, second)

	want := newAccountPicker([]vault.StoredCredential{second, first}).items[1]
	ap := &scriptedApprover{reply: want.key}
	a := &Authenticator{Vault: v, Approver: ap, Logf: func(string, ...any) {}}

	resp := decodeAssertion(t, a.getAssertion(context.Background(), encodeGetAssertion(t, "example.test")))
	if !bytes.Equal(resp.Credential.ID, first.ID) {
		t.Fatalf("signed credential %x, want %x", resp.Credential.ID, first.ID)
	}
	if len(ap.choices) != 2 || ap.choices[0] == ap.choices[1] {
		t.Fatalf("picker choices = %#v", ap.choices)
	}
}

func TestGetAssertionDuplicateNamesBareLabelDenied(t *testing.T) {
	first := testCred(t, "aaaaaaaaaaaaaaaa", "example.test", "alice", time.Now().Add(-time.Hour))
	second := testCred(t, "bbbbbbbbbbbbbbbb", "example.test", "alice", time.Now())
	v := testVaultWith(t, first, second)
	ap := &scriptedApprover{reply: "alice"}
	a := &Authenticator{Vault: v, Approver: ap, Logf: func(string, ...any) {}}

	raw := a.getAssertion(context.Background(), encodeGetAssertion(t, "example.test"))
	if raw[0] != StatusOperationDenied {
		t.Fatalf("status = 0x%02x, want denied", raw[0])
	}
}

func TestGetAssertionSelectsByCredentialIDPrefix(t *testing.T) {
	older := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	first := testCred(t, "aaaaaaaaaaaaaaaa", "example.test", "alice", older)
	second := testCred(t, "bbbbbbbbbbbbbbbb", "example.test", "alice", newer)
	v := testVaultWith(t, first, second)
	ap := &scriptedApprover{reply: vault.CredIDPrefix(first.ID)}
	a := &Authenticator{Vault: v, Approver: ap, Logf: func(string, ...any) {}}

	resp := decodeAssertion(t, a.getAssertion(context.Background(), encodeGetAssertion(t, "example.test")))
	if !bytes.Equal(resp.Credential.ID, first.ID) {
		t.Fatalf("signed credential %x, want %x", resp.Credential.ID, first.ID)
	}
}

func TestGetAssertionAutoApprovePicksNewestWhenNamesCollide(t *testing.T) {
	older := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	first := testCred(t, "aaaaaaaaaaaaaaaa", "example.test", "alice", older)
	second := testCred(t, "bbbbbbbbbbbbbbbb", "example.test", "alice", newer)
	v := testVaultWith(t, first, second)
	a := &Authenticator{Vault: v, Approver: ui.AutoApprover{}, Logf: func(string, ...any) {}}

	resp := decodeAssertion(t, a.getAssertion(context.Background(), encodeGetAssertion(t, "example.test")))
	if !bytes.Equal(resp.Credential.ID, second.ID) {
		t.Fatalf("auto-approve signed %x, want %x", resp.Credential.ID, second.ID)
	}
}

func TestTruncateIsRuneSafe(t *testing.T) {
	cases := []struct {
		in   string
		n    int
		want string
	}{
		{"alice", 10, "alice"},
		{"alice", 5, "alice"},
		{"alice", 4, "ali\u2026"},
		{"ñññññ", 3, "ññ\u2026"},
		{"名前名前", 2, "名\u2026"},
		{"名前", 1, "名"},
		{"alice", 0, ""},
	}
	for _, c := range cases {
		got := ui.Truncate(c.in, c.n)
		if got != c.want {
			t.Errorf("Truncate(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
		if !utf8.ValidString(got) {
			t.Errorf("Truncate(%q, %d) produced invalid UTF-8 %q", c.in, c.n, got)
		}
	}
}

func TestAccountPickerTruncatesLongNamesKeepingPrefix(t *testing.T) {
	long := strings.Repeat("é", 200)
	a := vault.StoredCredential{ID: []byte("aaaaaaaaaaaaaaaa"), UserName: long}
	b := vault.StoredCredential{ID: []byte("bbbbbbbbbbbbbbbb"), UserName: long}
	p := newAccountPicker([]vault.StoredCredential{a, b})
	for i, c := range []vault.StoredCredential{a, b} {
		label := p.items[i].label
		if !strings.HasSuffix(label, " · "+vault.CredIDPrefix(c.ID)) {
			t.Errorf("label %q lost its id prefix", label)
		}
		if n := utf8.RuneCountInString(label); n > maxPickerNameRunes+3+16 {
			t.Errorf("label has %d runes", n)
		}
	}
}

func TestAccountPickerSubtextDoesNotRepeatID(t *testing.T) {
	created := time.Date(2026, 3, 4, 23, 30, 0, 0, time.UTC)
	date := created.Local().Format("2006-01-02")
	p := newAccountPicker([]vault.StoredCredential{
		{ID: []byte("aaaaaaaaaaaaaaaa"), UserName: "alice", CreatedAt: created},
		{ID: []byte("bbbbbbbbbbbbbbbb"), UserName: "alice", CreatedAt: created},
		{ID: []byte("cccccccccccccccc"), UserName: "bob", CreatedAt: created},
	})
	for i := 0; i < 2; i++ {
		it := p.items[i]
		if it.subtext != date {
			t.Errorf("colliding row subtext = %q, want %q", it.subtext, date)
		}
		if it.label != "alice · "+it.id {
			t.Errorf("colliding row label = %q", it.label)
		}
		if got := p.match(it.label + "\t" + it.subtext); got != i {
			t.Errorf("key for row %d matched %d", i, got)
		}
	}
	bob := p.items[2]
	if bob.label != "bob" || bob.subtext != bob.id+" · "+date {
		t.Errorf("unique row = %q / %q", bob.label, bob.subtext)
	}
}

func TestAccountPickerCountsCollisionsAfterTruncation(t *testing.T) {
	base := strings.Repeat("x", maxPickerNameRunes+5)
	p := newAccountPicker([]vault.StoredCredential{
		{ID: []byte("aaaaaaaaaaaaaaaa"), UserName: base + "1"},
		{ID: []byte("bbbbbbbbbbbbbbbb"), UserName: base + "2"},
	})
	if p.items[0].label == p.items[1].label {
		t.Fatalf("truncated lookalike names share label %q", p.items[0].label)
	}
}

func TestAccountPickerMatchesCollidingRowWithoutDate(t *testing.T) {
	p := newAccountPicker([]vault.StoredCredential{
		{ID: []byte("aaaaaaaaaaaaaaaa"), UserName: "alice"},
		{ID: []byte("bbbbbbbbbbbbbbbb"), UserName: "alice"},
	})
	if got := p.match(ui.MenuSelection([]byte(p.items[1].label + "\t\n"))); got != 1 {
		t.Fatalf("label with empty subtext matched %d, want 1", got)
	}
	if got := p.match(p.items[1].row); got != 1 {
		t.Fatalf("row matched %d, want 1", got)
	}
}

func TestGetAssertionLogNamesCredential(t *testing.T) {
	first := testCred(t, "aaaaaaaaaaaaaaaa", "example.test", "alice", time.Now().Add(-time.Hour))
	second := testCred(t, "bbbbbbbbbbbbbbbb", "example.test", "alice", time.Now())
	v := testVaultWith(t, first, second)
	want := newAccountPicker([]vault.StoredCredential{second, first}).items[1]
	var logs []string
	a := &Authenticator{
		Vault: v, Approver: &scriptedApprover{reply: want.key},
		Logf: func(f string, args ...any) { logs = append(logs, fmt.Sprintf(f, args...)) },
	}
	decodeAssertion(t, a.getAssertion(context.Background(), encodeGetAssertion(t, "example.test")))
	if len(logs) == 0 || !strings.Contains(logs[len(logs)-1], vault.CredIDPrefix(first.ID)) {
		t.Fatalf("final log line does not name the credential: %q", logs)
	}
}

func TestFIDO2SelectionProbePromptsAndNeverCreatesPasskey(t *testing.T) {
	v := testVaultWith(t)

	cases := []struct {
		name       string
		payload    []byte
		reply      string
		wantStatus byte
	}{
		{
			name: "firefox make.me.blink probe accepted",
			payload: func() []byte {
				body, _ := MarshalCBOR(makeCredentialRequest{
					ClientDataHash: bytes.Repeat([]byte{0}, 32),
					RP:             vault.RPEntity{ID: "make.me.blink", Name: "make.me.blink"},
					User:           vault.UserEntity{ID: []byte{0}, Name: "make.me.blink"},
				})
				return append([]byte{CtapMakeCredential}, body...)
			}(),
			reply:      "Use Besa",
			wantStatus: StatusUnsupportedAlgo,
		},
		{
			name: "ctap2 dummy empty pinUvAuthParam accepted",
			payload: func() []byte {
				empty := []byte{}
				body, _ := MarshalCBOR(makeCredentialRequest{
					ClientDataHash:   bytes.Repeat([]byte{0}, 32),
					RP:               vault.RPEntity{ID: ".dummy"},
					User:             vault.UserEntity{ID: []byte{0}, Name: "dummy"},
					PubKeyCredParams: []pubKeyCredParam{{Type: "public-key", Alg: algES256}},
					PinUvAuthParam:   &empty,
				})
				return append([]byte{CtapMakeCredential}, body...)
			}(),
			reply:      "Use Besa",
			wantStatus: StatusPinNotSet,
		},
		{
			name: "valid RP with empty pinUvAuthParam treated as selection probe",
			payload: func() []byte {
				empty := []byte{}
				body, _ := MarshalCBOR(makeCredentialRequest{
					ClientDataHash:   bytes.Repeat([]byte{2}, 32),
					RP:               vault.RPEntity{ID: "example.com"},
					User:             vault.UserEntity{ID: []byte{1}, Name: "alice"},
					PubKeyCredParams: []pubKeyCredParam{{Type: "public-key", Alg: algES256}},
					PinUvAuthParam:   &empty,
				})
				return append([]byte{CtapMakeCredential}, body...)
			}(),
			reply:      "Use Besa",
			wantStatus: StatusPinNotSet,
		},
		{
			name: "selection probe declined",
			payload: func() []byte {
				body, _ := MarshalCBOR(makeCredentialRequest{
					ClientDataHash: bytes.Repeat([]byte{0}, 32),
					RP:             vault.RPEntity{ID: "make.me.blink"},
					User:           vault.UserEntity{ID: []byte{0}, Name: "make.me.blink"},
				})
				return append([]byte{CtapMakeCredential}, body...)
			}(),
			reply:      "Cancel",
			wantStatus: StatusOperationDenied,
		},
		{
			name:       "ctapSelection accepted",
			payload:    []byte{CtapSelection},
			reply:      "Use Besa",
			wantStatus: StatusOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ap := &scriptedApprover{reply: tc.reply}
			a := &Authenticator{Vault: v, Approver: ap, Logf: func(string, ...any) {}}
			got := a.Handle(tc.payload)
			if len(got) != 1 || got[0] != tc.wantStatus {
				t.Fatalf("status = %x, want [%02x]", got, tc.wantStatus)
			}
			if ap.title != "Use Besa for this site?" {
				t.Fatalf("prompt title = %q, want Use Besa prompt", ap.title)
			}
			if len(ap.choices) < 1 || ap.choices[0] != "Use Besa" {
				t.Fatalf("prompt choices = %#v, want Use Besa first", ap.choices)
			}
			if creds := v.List(); len(creds) != 0 {
				t.Fatalf("selection probe created %d passkey(s)", len(creds))
			}
		})
	}
}

func TestGetAssertionSilentLookupSeparateFromSelection(t *testing.T) {
	l0 := testCred(t, "aaaaaaaaaaaaaaaa", "besa.example", "alice", time.Now())
	l1 := testCred(t, "bbbbbbbbbbbbbbbb", "protected.example", "bob", time.Now())
	l1.Level = vault.LevelTPMPAM
	v := testVaultWith(t, l0, l1)

	ap := &scriptedApprover{reply: "Sign in"}
	a := &Authenticator{Vault: v, Approver: ap, Logf: func(string, ...any) {}}

	encodeReq := func(rp string, up bool) []byte {
		body, err := MarshalCBOR(GetAssertionRequest{
			RPID:           rp,
			ClientDataHash: bytes.Repeat([]byte{3}, 32),
			Options:        map[string]bool{"up": up},
		})
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte{CtapGetAssertion}, body...)
	}

	// Missing credential (Cloudflare) returns NO_CREDENTIALS without prompting.
	for _, up := range []bool{false, true} {
		got := a.Handle(encodeReq("dash.cloudflare.com", up))
		if len(got) != 1 || got[0] != StatusNoCredentials {
			t.Fatalf("cloudflare up=%v: got %x, want NO_CREDENTIALS", up, got)
		}
		if ap.title != "" {
			t.Fatalf("cloudflare up=%v unexpectedly prompted: %q", up, ap.title)
		}
	}

	// Silent lookup (up=false) for L0 credential succeeds with UP=0 and no prompt or counter bump.
	got := a.Handle(encodeReq("besa.example", false))
	resp := decodeAssertion(t, got)
	if !bytes.Equal(resp.Credential.ID, l0.ID) {
		t.Fatalf("silent assertion credential = %x, want %x", resp.Credential.ID, l0.ID)
	}
	if resp.AuthData[32]&vault.FlagUserPresent != 0 {
		t.Fatalf("silent assertion set UP flag: 0x%02x", resp.AuthData[32])
	}
	if ap.title != "" {
		t.Fatalf("silent lookup unexpectedly prompted: %q", ap.title)
	}
	for _, c := range v.List() {
		if bytes.Equal(c.ID, l0.ID) && c.SignCount != 0 {
			t.Fatalf("silent lookup incremented SignCount to %d", c.SignCount)
		}
	}

	// Silent lookup (up=false) for protected L1 credential does not prompt or unlock.
	gotL1 := a.Handle(encodeReq("protected.example", false))
	if len(gotL1) != 1 || gotL1[0] != StatusUnsupportedOption {
		t.Fatalf("protected silent lookup = %x, want UNSUPPORTED_OPTION (0x2b)", gotL1)
	}
	if ap.title != "" {
		t.Fatalf("protected silent lookup unexpectedly prompted: %q", ap.title)
	}
}
