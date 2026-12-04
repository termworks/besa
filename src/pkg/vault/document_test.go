package vault

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizePathAndPrefix(t *testing.T) {
	good := map[string]string{
		"api/openai":       "api/openai",
		"/one/two/three":   "one/two/three",
		"/one/two/three/":  "one/two/three",
		"  /work/aws/prod": "work/aws/prod",
		"simple":           "simple",
	}
	for in, want := range good {
		got, err := NormalizePath(in)
		if err != nil {
			t.Errorf("NormalizePath(%q) unexpected error: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("NormalizePath(%q) = %q, want %q", in, got, want)
		}
	}

	bad := []string{"", "/", "///", "a//b", ".", "..", "a/./b", "a/../b", "bad\nname"}
	for _, in := range bad {
		if got, err := NormalizePath(in); err == nil {
			t.Errorf("NormalizePath(%q) = %q, want error", in, got)
		}
	}

	if got, err := NormalizePrefix(""); err != nil || got != "" {
		t.Fatalf("NormalizePrefix empty: got %q err %v", got, err)
	}
	if got, err := NormalizePrefix("/"); err != nil || got != "" {
		t.Fatalf("NormalizePrefix slash: got %q err %v", got, err)
	}
	if got, err := NormalizePrefix("/work/eng/"); err != nil || got != "work/eng" {
		t.Fatalf("NormalizePrefix nested: got %q err %v", got, err)
	}

	if !PathMatchesPrefix("work/aws/prod", "work") {
		t.Fatal("expected work/aws/prod to match prefix work")
	}
	if PathMatchesPrefix("workshop/foo", "work") {
		t.Fatal("workshop/foo must not match prefix work")
	}
}

func TestDocumentParsingAndManipulation(t *testing.T) {
	body := []byte("s3cr3t-line-1\nusername: alice\nURL: https://example.com/login\ntotp: JBSWY3DPEHPK3PXP\nhttps://not-a-header\nfreeform note\n")

	if got := string(FirstLine(body)); got != "s3cr3t-line-1" {
		t.Fatalf("FirstLine = %q", got)
	}
	if got := string(FirstLine([]byte("crlf-pass\r\nuser: bob"))); got != "crlf-pass" {
		t.Fatalf("FirstLine CRLF = %q", got)
	}

	fields := ParseDocumentFields(body)
	if fields["username"] != "alice" || fields["url"] != "https://example.com/login" || fields["totp"] != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("unexpected parsed fields: %#v", fields)
	}
	if _, ok := fields["https"]; ok {
		t.Fatalf("URL line should not be parsed as header: %#v", fields)
	}
	if v, ok := ExtractDocumentField(body, "USERNAME"); !ok || v != "alice" {
		t.Fatalf("ExtractDocumentField(USERNAME) = %q, %v", v, ok)
	}

	replaced := ReplaceFirstLine(body, []byte("new-secret"))
	if !bytes.HasPrefix(replaced, []byte("new-secret\nusername: alice\n")) {
		t.Fatalf("ReplaceFirstLine = %q", string(replaced))
	}

	rec := PasswordRecord{Name: "work/app", Password: body}
	SyncMetadataFromBody(&rec)
	if rec.Username != "alice" || rec.URL != "https://example.com/login" {
		t.Fatalf("SyncMetadataFromBody: username=%q url=%q", rec.Username, rec.URL)
	}

	single := PasswordRecord{Name: "bank/main", Username: "bob", URL: "https://bank.test", Password: []byte("pw123")}
	rendered := string(RenderRecordDocument(single))
	if !strings.Contains(rendered, "pw123\nusername: bob\nurl: https://bank.test\n") {
		t.Fatalf("RenderRecordDocument = %q", rendered)
	}
}

func TestGeneratePasswordClasses(t *testing.T) {
	if _, err := GeneratePassword(7, true); err == nil {
		t.Fatal("expected error for length < 8")
	}
	if _, err := GeneratePassword(257, true); err == nil {
		t.Fatal("expected error for length > 256")
	}
	pw, err := GeneratePassword(32, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(pw) != 32 {
		t.Fatalf("len = %d, want 32", len(pw))
	}
	if !strings.ContainsAny(string(pw), pwLower) ||
		!strings.ContainsAny(string(pw), pwUpper) ||
		!strings.ContainsAny(string(pw), pwDigits) ||
		!strings.ContainsAny(string(pw), pwSymbols) {
		t.Fatalf("generated password missing expected character classes: %q", string(pw))
	}

	noSym, err := GeneratePassword(24, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(string(noSym), pwSymbols) {
		t.Fatalf("no-symbols password contained symbols: %q", string(noSym))
	}
}

func TestMovePasswordFolderAndPasskeyGroup(t *testing.T) {
	dir := t.TempDir()
	pwPath := filepath.Join(dir, "vault.pkv.password")
	v, err := CreateTyped(pwPath, KindPassword, ModePassphrase, []byte("vault-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	for _, name := range []string{"work/aws/dev", "work/aws/prod", "personal/mail"} {
		if err := v.AddPassword(PasswordRecord{Name: name, Password: []byte("pw-" + name)}, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := v.MovePasswordFolder("work", "work/sub", false); err == nil {
		t.Fatal("expected error moving folder into itself")
	}
	n, err := v.MovePasswordFolder("work", "archive/work", false)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("moved = %d, want 2", n)
	}
	if _, err := v.GetPassword("archive/work/aws/prod"); err != nil {
		t.Fatalf("expected moved entry: %v", err)
	}
	if _, err := v.GetPassword("work/aws/prod"); err == nil {
		t.Fatal("old entry should be gone")
	}

	// Passkey group + path matching
	pkPath := filepath.Join(dir, "vault.pkv.passkey")
	pv, err := CreateTyped(pkPath, KindPasskey, ModePassphrase, []byte("vault-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	defer pv.Close()

	cred, _, err := pv.AddCredential(RPEntity{ID: "github.com"}, UserEntity{ID: []byte("u1"), Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pv.UpdatePasskey(cred.ID, func(c *StoredCredential) error {
		c.Group = "work/eng"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	creds := pv.List()
	if got := PasskeyDisplayPath(creds[0]); got != "work/eng/github.com/alice" {
		t.Fatalf("PasskeyDisplayPath = %q", got)
	}
	if m := MatchPasskeys(creds, "/work/eng/github.com/alice"); len(m) != 1 {
		t.Fatalf("MatchPasskeys by display path = %d, want 1", len(m))
	}
	if m := MatchPasskeys(creds, "github.com/alice"); len(m) != 1 {
		t.Fatalf("MatchPasskeys by rp/account = %d, want 1", len(m))
	}
}
