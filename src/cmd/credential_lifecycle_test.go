package cmd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/termworks/besa/src/pkg/auth"
	"github.com/termworks/besa/src/pkg/vault"
)

func TestParameterizedVaultLifecycle(t *testing.T) {
	for _, kind := range []vault.Kind{vault.KindPassword, vault.KindPasskey} {
		t.Run(string(kind), func(t *testing.T) {
			withFakeTPM(t)
			dir := t.TempDir()
			vaultPath := filepath.Join(dir, string(kind)+".pkv")

			h := newTestHarness(true)
			h.fds[3] = "initial-passphrase-123\n"

			if code, _, _ := h.run(string(kind), "list", "--vault", vaultPath, "--passphrase-fd", "3"); code == 0 {
				t.Fatal("list on missing vault succeeded")
			}
			if _, err := os.Stat(vaultPath); !os.IsNotExist(err) {
				t.Fatal("list on missing vault created a file")
			}

			if code, stdout, stderr := h.run(string(kind), "init", "--vault", vaultPath, "--unlock", "passphrase", "--passphrase-fd", "3"); code != 0 {
				t.Fatalf("init failed: %s", stderr)
			} else if stdout != "" {
				t.Fatalf("init wrote unexpected stdout: %q", stdout)
			}

			if code, _, _ := h.run(string(kind), "init", "--vault", vaultPath, "--unlock", "passphrase", "--passphrase-fd", "3"); code == 0 {
				t.Fatal("duplicate init should fail")
			}

			code, stdout, stderr := h.run(string(kind), "list", "--vault", vaultPath, "--json", "--passphrase-fd", "3")
			if code != 0 {
				t.Fatalf("list --json failed: %s", stderr)
			}
			if strings.TrimSpace(stdout) != "[]" {
				t.Fatalf("empty list --json = %q, want []", stdout)
			}

			other := vault.KindPasskey
			if kind == vault.KindPasskey {
				other = vault.KindPassword
			}
			if code, _, _ := h.run(string(other), "list", "--vault", vaultPath, "--passphrase-fd", "3"); code == 0 {
				t.Fatalf("opened %s vault as %s vault", kind, other)
			}
		})
	}
}

func TestPasswordCRUDExportImportAndValidation(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "passwords.pkv")

	h := newTestHarness(true)
	h.fds[3] = "vault-master-pass-1\n"
	if code, _, stderr := h.run("password", "init", "--vault", vaultPath, "--unlock", "passphrase", "--passphrase-fd", "3"); code != 0 {
		t.Fatalf("init: %s", stderr)
	}

	rawSecret := "  s3cr3t with   spaces  "
	h.fds[4] = rawSecret + "\n"
	if code, _, stderr := h.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3",
		"--password-fd", "4", "--username", "trim", "--url", "https://example.com", "example/personal"); code != 0 {
		t.Fatalf("add: %s", stderr)
	}

	h.fds[4] = "other-secret\n"
	if code, _, _ := h.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3",
		"--password-fd", "4", "example/personal"); code == 0 {
		t.Fatal("duplicate add without --replace succeeded")
	}

	code, stdout, stderr := h.run("password", "get", "--vault", vaultPath, "--passphrase-fd", "3", "example/personal")
	if code != 0 {
		t.Fatalf("get: %s", stderr)
	}
	if stdout != rawSecret {
		t.Fatalf("get stdout = %q, want exact %q", stdout, rawSecret)
	}

	code, listJSON, stderr := h.run("password", "list", "--vault", vaultPath, "--json", "--passphrase-fd", "3")
	if code != 0 {
		t.Fatalf("list --json: %s", stderr)
	}
	if strings.Contains(listJSON, rawSecret) || strings.Contains(listJSON, `"password"`) {
		t.Fatalf("list --json leaked secret: %s", listJSON)
	}

	exportPath := filepath.Join(dir, "pw-export.json")
	if code, _, stderr := h.run("password", "export", "--vault", vaultPath, "--passphrase-fd", "3",
		"--output", exportPath, "example/personal"); code != 0 {
		t.Fatalf("export: %s", stderr)
	}
	fi, err := os.Stat(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("export file mode = %o, want 0600", fi.Mode().Perm())
	}
	if code, _, _ := h.run("password", "export", "--vault", vaultPath, "--passphrase-fd", "3",
		"--output", exportPath, "example/personal"); code == 0 {
		t.Fatal("export overwrote existing output file")
	}

	h.fds[4] = "rotated-secret\n"
	if code, _, stderr := h.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3",
		"--password-fd", "4", "--replace", "--username", "newuser", "example/personal"); code != 0 {
		t.Fatalf("replace: %s", stderr)
	}
	code, stdout, _ = h.run("password", "get", "--vault", vaultPath, "--passphrase-fd", "3", "example/personal")
	if code != 0 || stdout != "rotated-secret" {
		t.Fatalf("after replace got (%d, %q)", code, stdout)
	}

	h.prompt.lines = []string{"wrong-name"}
	if code, _, _ := h.run("password", "delete", "--vault", vaultPath, "--passphrase-fd", "3", "example/personal"); code == 0 {
		t.Fatal("delete with wrong confirmation succeeded")
	}
	if code, _, stderr := h.run("password", "delete", "--vault", vaultPath, "--passphrase-fd", "3", "--yes", "example/personal"); code != 0 {
		t.Fatalf("delete --yes: %s", stderr)
	}

	if code, _, stderr := h.run("password", "import", "--vault", vaultPath, "--passphrase-fd", "3", "--input", exportPath); code != 0 {
		t.Fatalf("import: %s", stderr)
	}
	code, stdout, _ = h.run("password", "get", "--vault", vaultPath, "--passphrase-fd", "3", "example/personal")
	if code != 0 || stdout != rawSecret {
		t.Fatalf("after import got (%d, %q), want %q", code, stdout, rawSecret)
	}

	bigFD := strings.Repeat("A", 256*1024)
	h.fds[4] = bigFD + "\n"
	if code, _, stderr := h.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3",
		"--password-fd", "4", "services/hive/keep/large-fd-entry"); code != 0 {
		t.Fatalf("large password on fd should succeed: %s", stderr)
	}
	code, stdout, stderr = h.run("password", "get", "--vault", vaultPath, "--passphrase-fd", "3", "services/hive/keep/large-fd-entry")
	if code != 0 || stdout != bigFD {
		t.Fatalf("large fd get: code=%d len=%d want=%d stderr=%s", code, len(stdout), len(bigFD), stderr)
	}

	bigBlob := make([]byte, 512*1024)
	for i := range bigBlob {
		bigBlob[i] = byte(i % 251)
	}
	bigBlob = append(bigBlob, '\n')
	bigFile := filepath.Join(dir, "veco.age")
	if err := os.WriteFile(bigFile, bigBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := h.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3",
		"--file", bigFile, "services/hive/keep/veco.archive.full"); code != 0 {
		t.Fatalf("large binary --file should succeed: %s", stderr)
	}
	code, stdout, stderr = h.run("password", "get", "--full", "--vault", vaultPath, "--passphrase-fd", "3", "services/hive/keep/veco.archive.full")
	if code != 0 || stdout != string(bigBlob) {
		t.Fatalf("large --file get --full: code=%d len=%d want=%d stderr=%s", code, len(stdout), len(bigBlob), stderr)
	}

	code, stdout, stderr = h.run("password", "ls", "--flat", "--vault", vaultPath, "--passphrase-fd", "3")
	if code != 0 {
		t.Fatalf("pw ls --flat: %s", stderr)
	}
	if !strings.Contains(stdout, "services/hive/keep/veco.archive.full") || strings.Contains(stdout, "…") {
		t.Fatalf("pw ls --flat truncated long entry name:\n%s", stdout)
	}

	bigExport := filepath.Join(dir, "big.export.json")
	if code, _, stderr := h.run("password", "export", "--vault", vaultPath, "--passphrase-fd", "3",
		"--output", bigExport, "services/hive/keep/veco.archive.full"); code != 0 {
		t.Fatalf("large export: %s", stderr)
	}
	if code, _, stderr := h.run("password", "import", "--vault", vaultPath, "--passphrase-fd", "3",
		"--replace", "--input", bigExport); code != 0 {
		t.Fatalf("large import: %s", stderr)
	}
}

func TestPasskeyExportImportRoundTripAndSigning(t *testing.T) {
	dir := t.TempDir()
	srcVault := filepath.Join(dir, "src.pkv")
	dstVault := filepath.Join(dir, "dst.pkv")

	v, err := vault.Create(srcVault, vault.ModePassphrase, []byte("pass-one-123"))
	if err != nil {
		t.Fatal(err)
	}
	origCred, origPriv, err := v.AddCredential(
		vault.RPEntity{ID: "webauthn.test", Name: "WebAuthn Test"},
		vault.UserEntity{ID: []byte("uid-alice"), Name: "alice@example.test", DisplayName: "Alice"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.BumpSignCount(origCred.ID); err != nil {
		t.Fatal(err)
	}
	v.Close()

	h := newTestHarness(true)
	h.fds[3] = "pass-one-123\n"
	h.fds[4] = "pass-two-456\n"

	code, listJSON, stderr := h.run("passkey", "list", "--vault", srcVault, "--json", "--passphrase-fd", "3")
	if code != 0 {
		t.Fatalf("passkey list --json: %s", stderr)
	}
	if strings.Contains(listJSON, "private_key") {
		t.Fatalf("passkey list --json leaked private_key: %s", listJSON)
	}

	exportPath := filepath.Join(dir, "passkey.json")
	idHex := hex.EncodeToString(origCred.ID)
	if code, _, stderr := h.run("passkey", "get", "--vault", srcVault, "--passphrase-fd", "3",
		"--output", exportPath, idHex[:12]); code != 0 {
		t.Fatalf("passkey get: %s", stderr)
	}

	if code, _, stderr := h.run("passkey", "init", "--vault", dstVault, "--unlock", "passphrase", "--passphrase-fd", "4"); code != 0 {
		t.Fatalf("dst init: %s", stderr)
	}
	if code, _, stderr := h.run("passkey", "add", "--vault", dstVault, "--passphrase-fd", "4",
		"--input", exportPath); code != 0 {
		t.Fatalf("dst import: %s", stderr)
	}

	dst, err := vault.Open(dstVault, []byte("pass-two-456"))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()

	creds := dst.List()
	if len(creds) != 1 {
		t.Fatalf("dst count = %d, want 1", len(creds))
	}
	got := creds[0]
	if !bytes.Equal(got.ID, origCred.ID) || got.RPID != origCred.RPID || got.RPName != origCred.RPName ||
		!bytes.Equal(got.UserID, origCred.UserID) || got.UserName != origCred.UserName ||
		got.UserDisplay != origCred.UserDisplay || got.SignCount != 1 || !got.CreatedAt.Equal(origCred.CreatedAt) {
		t.Fatalf("imported credential mismatch")
	}

	challenge := bytes.Repeat([]byte{0x42}, 32)
	_, newCount, authData, sig, err := dst.SignAssertionTx(got.RPID, got.ID, nil, challenge)
	if err != nil {
		t.Fatalf("SignAssertionTx after import: %v", err)
	}
	if newCount != 2 {
		t.Fatalf("sign count = %d, want 2", newCount)
	}
	signed := append(append([]byte{}, authData...), challenge...)
	digest := sha256.Sum256(signed)
	if !ecdsa.VerifyASN1(&origPriv.PublicKey, digest[:], sig) {
		t.Fatal("assertion signed by imported key did not verify")
	}
}

func TestPasskeyImportRejectsMalformedAndMultiConflict(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "pk.pkv")
	h := newTestHarness(true)
	h.fds[3] = "master-pass-123\n"
	if code, _, stderr := h.run("passkey", "init", "--vault", vaultPath, "--unlock", "passphrase", "--passphrase-fd", "3"); code != 0 {
		t.Fatalf("init: %s", stderr)
	}

	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384Bytes, _ := x509.MarshalPKCS8PrivateKey(p384)
	validKey := testPrivateKey(t)

	badPayloads := []string{
		`{"format":"besa-record","version":99,"kind":"passkey","record":{}}`,
		`{"format":"wrong","version":1,"kind":"passkey","record":{}}`,
		`{"format":"besa-record","version":1,"kind":"password","record":{}}`,
		`{"format":"besa-record","version":1,"kind":"passkey","record":{"id":"AAAA","rp_id":".dummy","user_id":"AQ==","private_key":"` + b64(validKey) + `","created_at":"2026-01-01T00:00:00Z"}}`,
		`{"format":"besa-record","version":1,"kind":"passkey","record":{"id":"AAAA","rp_id":"example.com","user_id":"AQ==","private_key":"` + b64(p384Bytes) + `","created_at":"2026-01-01T00:00:00Z"}}`,
		`{"format":"besa-record","version":1,"kind":"passkey","record":{"id":"AAAA","rp_id":"example.com","user_id":"AQ==","private_key":"not-a-key","created_at":"2026-01-01T00:00:00Z"}}`,
		`{"format":"besa-record","version":1,"kind":"passkey","record":{"id":"AAAA","rp_id":"example.com","user_id":"AQ==","private_key":"` + b64(validKey) + `","created_at":"2026-01-01T00:00:00Z"}} trailing`,
		`{"format":"besa-record","version":1`,
	}

	beforeBytes, _ := os.ReadFile(vaultPath)
	for i, bad := range badPayloads {
		p := filepath.Join(dir, "bad.json")
		_ = os.WriteFile(p, []byte(bad), 0o600)
		if code, _, _ := h.run("passkey", "add", "--vault", vaultPath, "--passphrase-fd", "3", "--input", p); code == 0 {
			t.Errorf("case %d: malformed import succeeded", i)
		}
	}
	afterBytes, _ := os.ReadFile(vaultPath)
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatal("failed imports modified vault bytes")
	}

	v, err := vault.Open(vaultPath, []byte("master-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	credA := vault.StoredCredential{
		ID: bytes.Repeat([]byte{0x01}, 32), RPID: "dup.test", UserID: []byte("user-1"),
		UserName: "u1", PrivateKey: testPrivateKey(t), CreatedAt: time.Now().UTC(),
	}
	credB := vault.StoredCredential{
		ID: bytes.Repeat([]byte{0x02}, 32), RPID: "dup.test", UserID: []byte("user-2"),
		UserName: "u2", PrivateKey: testPrivateKey(t), CreatedAt: time.Now().UTC(),
	}
	if err := v.ImportPasskey(credA, false); err != nil {
		t.Fatal(err)
	}
	if err := v.ImportPasskey(credB, false); err != nil {
		t.Fatal(err)
	}
	v.Close()

	hybrid := vault.StoredCredential{
		ID: credA.ID, RPID: "dup.test", UserID: credB.UserID,
		UserName: "hybrid", PrivateKey: testPrivateKey(t), CreatedAt: time.Now().UTC(),
	}
	hybridRaw, err := vault.MarshalPasskeyExport(hybrid)
	if err != nil {
		t.Fatal(err)
	}
	hybridPath := filepath.Join(dir, "hybrid.json")
	_ = os.WriteFile(hybridPath, hybridRaw, 0o600)
	if code, _, _ := h.run("passkey", "add", "--vault", vaultPath, "--passphrase-fd", "3", "--replace", "--input", hybridPath); code == 0 {
		t.Fatal("multi-record conflict succeeded under --replace")
	}

	if code, _, _ := h.run("passkey", "get", "--vault", vaultPath, "--passphrase-fd", "3", "dup.test"); code == 0 {
		t.Fatal("ambiguous passkey get succeeded")
	}
	if code, _, _ := h.run("passkey", "delete", "--vault", vaultPath, "--passphrase-fd", "3", "--yes", "dup.test"); code == 0 {
		t.Fatal("multi-match passkey delete without --all succeeded")
	}
	if code, _, stderr := h.run("passkey", "delete", "--vault", vaultPath, "--passphrase-fd", "3", "--all", "--yes", "dup.test"); code != 0 {
		t.Fatalf("passkey delete --all --yes failed: %s", stderr)
	}
}

func TestLegacyPasswordPurposeCompatibility(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy-pw.pkv")
	payload := `{"purpose":"llavero-passwords/v1","entries":[{"name":"acct/a","username":"bob","password":"c2VjcmV0","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}]}`
	vaultBytes, _, _, _, err := vault.SealNewMaterial(vault.ModePassphrase, []byte("legacy-pass-123"), []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, vaultBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	h := newTestHarness(true)
	h.fds[3] = "legacy-pass-123\n"
	code, stdout, stderr := h.run("password", "get", "--vault", path, "--passphrase-fd", "3", "acct/a")
	if code != 0 || stdout != "secret" {
		t.Fatalf("legacy password vault get: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if code, _, _ := h.run("passkey", "list", "--vault", path, "--passphrase-fd", "3"); code == 0 {
		t.Fatal("legacy password vault opened as passkey vault")
	}
}

func TestRekeyAllTransitionsAndBackupRestore(t *testing.T) {
	sim := withFakeTPM(t)
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "rekey-pw.pkv")

	h := newTestHarness(true)
	h.fds[3] = "pass-alpha-123\n"
	h.fds[4] = "secret-value-xyz\n"

	if code, _, stderr := h.run("password", "init", "--vault", vaultPath, "--unlock", "passphrase", "--passphrase-fd", "3"); code != 0 {
		t.Fatalf("init: %s", stderr)
	}
	if code, _, stderr := h.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3", "--password-fd", "4", "svc/prod"); code != 0 {
		t.Fatalf("add: %s", stderr)
	}

	h.fds[5] = "pass-beta-456\n"
	bak1 := filepath.Join(dir, "bak1.backup")
	if code, _, stderr := h.run("password", "rekey", "--vault", vaultPath, "--passphrase-fd", "3", "--new-passphrase-fd", "5", "--backup", bak1, "passphrase"); code != 0 {
		t.Fatalf("same-mode rekey: %s", stderr)
	}
	if code, _, _ := h.run("password", "get", "--vault", vaultPath, "--passphrase-fd", "3", "svc/prod"); code == 0 {
		t.Fatal("old passphrase still opened vault after same-mode rekey")
	}
	if code, out, stderr := h.run("password", "get", "--vault", vaultPath, "--passphrase-fd", "5", "svc/prod"); code != 0 || out != "secret-value-xyz" {
		t.Fatalf("new passphrase failed: code=%d out=%q err=%s", code, out, stderr)
	}

	h.fds[6] = "pass-gamma-789\n"
	if code, _, stderr := h.run("password", "rekey", "--vault", vaultPath, "--passphrase-fd", "5", "--new-passphrase-fd", "6", "tpm+passphrase"); code != 0 {
		t.Fatalf("rekey to tpm+passphrase: %s", stderr)
	}
	if code, _, stderr := h.run("password", "rekey", "--vault", vaultPath, "--passphrase-fd", "6", "tpm"); code != 0 {
		t.Fatalf("rekey to tpm: %s", stderr)
	}
	sealsBefore := sim.seals
	if code, _, stderr := h.run("password", "rekey", "--vault", vaultPath, "tpm"); code != 0 {
		t.Fatalf("same-mode tpm rekey: %s", stderr)
	}
	if sim.seals <= sealsBefore {
		t.Fatal("same-mode tpm rekey did not seal a fresh TPM secret")
	}

	tpmBak := filepath.Join(dir, "tpm.backup")
	if code, _, stderr := h.run("password", "backup", "--vault", vaultPath, "--output", tpmBak); code != 0 {
		t.Fatalf("tpm backup: %s", stderr)
	}
	restoredPath := filepath.Join(dir, "restored.pkv")
	if code, _, stderr := h.run("password", "restore", "--vault", restoredPath, "--input", tpmBak); code != 0 {
		t.Fatalf("tpm restore: %s", stderr)
	}
	if code, out, stderr := h.run("password", "get", "--vault", restoredPath, "svc/prod"); code != 0 || out != "secret-value-xyz" {
		t.Fatalf("restored tpm vault get failed: code=%d out=%q err=%s", code, out, stderr)
	}

	wrongDst := filepath.Join(dir, "wrong-kind.pkv")
	if code, _, _ := h.run("passkey", "restore", "--vault", wrongDst, "--input", tpmBak); code == 0 {
		t.Fatal("restoring password backup via passkey group succeeded")
	}
	if _, err := os.Stat(wrongDst); !os.IsNotExist(err) {
		t.Fatal("failed wrong-kind restore created destination file")
	}

	if code, _, _ := h.run("password", "restore", "--vault", restoredPath, "--input", bak1, "--passphrase-fd", "3"); code == 0 {
		t.Fatal("restore overwrote existing vault without --replace")
	}
	replaceBak := filepath.Join(dir, "pre-replace.backup")
	if code, _, stderr := h.run("password", "restore", "--vault", restoredPath, "--input", bak1, "--passphrase-fd", "3", "--replace", "--backup", replaceBak); code != 0 {
		t.Fatalf("restore --replace: %s", stderr)
	}
	if _, err := os.Stat(replaceBak); err != nil {
		t.Fatalf("expected pre-replace backup at %s: %v", replaceBak, err)
	}
	if _, err := os.Stat(vault.TPMBlobPath(restoredPath)); !os.IsNotExist(err) {
		t.Fatal("stale .tpm blob survived restore to passphrase-only backup")
	}
	if code, out, stderr := h.run("password", "get", "--vault", restoredPath, "--passphrase-fd", "3", "svc/prod"); code != 0 || out != "secret-value-xyz" {
		t.Fatalf("restored passphrase vault get failed: code=%d out=%q err=%s", code, out, stderr)
	}
}

func TestAuthFailClosedBlocksProtectedOperations(t *testing.T) {
	withFakeTPM(t)
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "auth-pw.pkv")

	okH := newTestHarness(true)
	okH.fds[3] = "auth-pass-123\n"
	okH.fds[4] = "top-secret-l1\n"
	okH.fds[6] = "entry-secret-pass-99\n"
	if code, _, stderr := okH.run("password", "init", "--vault", vaultPath, "--unlock", "passphrase", "--passphrase-fd", "3"); code != 0 {
		t.Fatalf("init: %s", stderr)
	}
	if code, _, stderr := okH.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3", "--password-fd", "4", "--level", "0", "k0"); code != 0 {
		t.Fatalf("add l0: %s", stderr)
	}
	if code, _, stderr := okH.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3", "--password-fd", "4", "--level", "1", "k1"); code != 0 {
		t.Fatalf("add l1: %s", stderr)
	}
	if code, _, stderr := okH.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3", "--password-fd", "4", "--level", "2", "--entry-passphrase-fd", "6", "k2"); code != 0 {
		t.Fatalf("add l2: %s", stderr)
	}
	bakPath := filepath.Join(dir, "ok.backup")
	if code, _, stderr := okH.run("password", "backup", "--vault", vaultPath, "--passphrase-fd", "3", "--output", bakPath); code != 0 {
		t.Fatalf("backup: %s", stderr)
	}

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"no-match", nil},
		{"polkit-unavailable", auth.ErrPolkitUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			denyH := newTestHarness(false)
			denyH.auth.err = tc.err
			denyH.fds[3] = "auth-pass-123\n"
			denyH.fds[4] = "new-secret\n"
			denyH.fds[5] = "new-pass-456\n"
			denyH.fds[6] = "entry-secret-pass-99\n"

			if code, out, stderr := denyH.run("password", "get", "--vault", vaultPath, "--passphrase-fd", "3", "k0"); code != 0 || out != "top-secret-l1" {
				t.Fatalf("level-0 get should not require PAM: code=%d out=%q err=%s", code, out, stderr)
			}
			if code, _, stderr := denyH.run("password", "list", "--vault", vaultPath, "--passphrase-fd", "3"); code != 0 {
				t.Fatalf("list should not require PAM: %s", stderr)
			}
			if denyH.auth.calls != 0 {
				t.Fatalf("level-0/list invoked verifier %d times, want 0", denyH.auth.calls)
			}

			outFile := filepath.Join(dir, "denied-out-"+tc.name+".json")
			bakOut := filepath.Join(dir, "denied-bak-"+tc.name+".backup")
			restoreDst := filepath.Join(dir, "denied-restore-"+tc.name+".pkv")

			cmds := [][]string{
				{"password", "get", "--vault", vaultPath, "--passphrase-fd", "3", "--output", outFile, "k1"},
				{"password", "get", "--vault", vaultPath, "--passphrase-fd", "3", "--entry-passphrase-fd", "6", "--output", outFile, "k2"},
				{"password", "add", "--vault", vaultPath, "--passphrase-fd", "3", "--password-fd", "4", "--replace", "k1"},
				{"password", "delete", "--vault", vaultPath, "--passphrase-fd", "3", "--yes", "k1"},
				{"password", "delete", "--vault", vaultPath, "--passphrase-fd", "3", "--yes", "k2"},
				{"password", "rekey", "--vault", vaultPath, "--passphrase-fd", "3", "--new-passphrase-fd", "5", "passphrase"},
				{"password", "backup", "--vault", vaultPath, "--passphrase-fd", "3", "--output", bakOut},
				{"password", "restore", "--vault", restoreDst, "--passphrase-fd", "3", "--input", bakPath},
			}
			for _, cmd := range cmds {
				code, stdout, _ := denyH.run(cmd...)
				if code == 0 {
					t.Errorf("denied auth allowed %v", cmd)
				}
				if stdout != "" {
					t.Errorf("denied auth wrote stdout on %v: %q", cmd, stdout)
				}
			}
			for _, p := range []string{outFile, bakOut, restoreDst} {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Errorf("denied auth created file %s", p)
				}
			}
		})
	}
}

func TestPerEntrySecurityLevelsPasswordAndPasskey(t *testing.T) {
	withFakeTPM(t)
	dir := t.TempDir()
	pwVault := filepath.Join(dir, "levels-pw.pkv")
	pkVault := filepath.Join(dir, "levels-pk.pkv")

	h := newTestHarness(true)
	if code, _, stderr := h.run("password", "init", "--vault", pwVault); code != 0 {
		t.Fatalf("password init default tpm: %s", stderr)
	}
	if mode, err := vault.ReadHeader(pwVault); err != nil || mode != vault.ModeTPM {
		t.Fatalf("default init mode = (%v, %v), want tpm", mode, err)
	}

	h.fds[4] = "api-key-val\n"
	if code, _, stderr := h.run("password", "add", "--vault", pwVault, "--password-fd", "4", "api/l0"); code != 0 {
		t.Fatalf("add l0: %s", stderr)
	}
	h.fds[4] = "bank-pw-val\n"
	if code, _, stderr := h.run("password", "add", "--vault", pwVault, "--password-fd", "4", "--level", "1", "bank/l1"); code != 0 {
		t.Fatalf("add l1: %s", stderr)
	}
	h.fds[4] = "root-ca-secret\n"
	h.fds[6] = "entry-phrase-alpha\n"
	if code, _, stderr := h.run("password", "add", "--vault", pwVault, "--password-fd", "4", "--level", "2", "--entry-passphrase-fd", "6", "root/l2"); code != 0 {
		t.Fatalf("add l2: %s", stderr)
	}
	if h.auth.calls != 0 {
		t.Fatalf("adding new records called PAM %d times, want 0", h.auth.calls)
	}

	v, err := vault.OpenTyped(pwVault, vault.KindPassword, nil)
	if err != nil {
		t.Fatal(err)
	}
	l2Rec, err := v.GetPassword("root/l2")
	if err != nil {
		v.Close()
		t.Fatal(err)
	}
	if len(l2Rec.Password) != 0 || len(l2Rec.LockedSecret) == 0 || l2Rec.Level != vault.LevelTPMPAMPhrase {
		v.Close()
		t.Fatalf("level-2 record not sealed")
	}
	if _, err := vault.UnsealEntrySecret(vault.KindPassword, "wrong/name", []byte("entry-phrase-alpha"), l2Rec.LockedSecret); err == nil {
		v.Close()
		t.Fatal("UnsealEntrySecret accepted mismatched entry name")
	}
	v.Close()

	code, out, stderr := h.run("password", "get", "--vault", pwVault, "api/l0")
	if code != 0 || out != "api-key-val" || h.auth.calls != 0 {
		t.Fatalf("l0 get = (%d, %q, %q) calls=%d", code, out, stderr, h.auth.calls)
	}

	code, out, stderr = h.run("password", "get", "--vault", pwVault, "bank/l1")
	if code != 0 || out != "bank-pw-val" || h.auth.calls != 1 {
		t.Fatalf("l1 get = (%d, %q, %q) calls=%d", code, out, stderr, h.auth.calls)
	}

	h.fds[6] = "wrong-entry-phrase\n"
	if code, out, _ := h.run("password", "get", "--vault", pwVault, "--entry-passphrase-fd", "6", "root/l2"); code == 0 || out != "" {
		t.Fatalf("l2 get accepted wrong passphrase: code=%d out=%q", code, out)
	}
	h.fds[6] = "entry-phrase-alpha\n"
	code, out, stderr = h.run("password", "get", "--vault", pwVault, "--entry-passphrase-fd", "6", "root/l2")
	if code != 0 || out != "root-ca-secret" {
		t.Fatalf("l2 get = (%d, %q, %q)", code, out, stderr)
	}

	l2Export := filepath.Join(dir, "l2-pw.json")
	if code, _, stderr := h.run("password", "export", "--vault", pwVault, "--entry-passphrase-fd", "6", "--output", l2Export, "root/l2"); code != 0 {
		t.Fatalf("l2 export: %s", stderr)
	}
	if code, _, stderr := h.run("password", "delete", "--vault", pwVault, "--yes", "root/l2"); code != 0 {
		t.Fatalf("l2 delete: %s", stderr)
	}
	h.fds[7] = "entry-phrase-beta\n"
	if code, _, stderr := h.run("password", "import", "--vault", pwVault, "--entry-passphrase-fd", "7", "--input", l2Export); code != 0 {
		t.Fatalf("l2 import: %s", stderr)
	}
	code, out, stderr = h.run("password", "get", "--vault", pwVault, "--entry-passphrase-fd", "7", "root/l2")
	if code != 0 || out != "root-ca-secret" {
		t.Fatalf("post-import l2 get = (%d, %q, %q)", code, out, stderr)
	}

	if code, _, stderr := h.run("passkey", "init", "--vault", pkVault); code != 0 {
		t.Fatalf("passkey init default tpm: %s", stderr)
	}
	cred := vault.StoredCredential{
		ID:         bytes.Repeat([]byte{0x5e}, 32),
		RPID:       "level2.test",
		UserID:     []byte("uid-l2"),
		UserName:   "alice",
		PrivateKey: testPrivateKey(t),
		CreatedAt:  time.Now().UTC().Truncate(time.Second),
	}
	pkRaw, err := vault.MarshalPasskeyExport(cred)
	if err != nil {
		t.Fatal(err)
	}
	pkFile := filepath.Join(dir, "pk-l2-in.json")
	if err := os.WriteFile(pkFile, pkRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	h.fds[6] = "pk-entry-phrase-1\n"
	if code, _, stderr := h.run("passkey", "add", "--vault", pkVault, "--level", "2", "--entry-passphrase-fd", "6", "--input", pkFile); code != 0 {
		t.Fatalf("passkey add l2: %s", stderr)
	}

	pkv, err := vault.OpenTyped(pkVault, vault.KindPasskey, nil)
	if err != nil {
		t.Fatal(err)
	}
	stored := pkv.List()
	if len(stored) != 1 || len(stored[0].PrivateKey) != 0 || len(stored[0].LockedSecret) == 0 || stored[0].Level != vault.LevelTPMPAMPhrase {
		pkv.Close()
		t.Fatalf("level-2 passkey not sealed")
	}
	if _, err := vault.UnsealEntrySecret(vault.KindPasskey, "0000", []byte("pk-entry-phrase-1"), stored[0].LockedSecret); err == nil {
		pkv.Close()
		t.Fatal("passkey UnsealEntrySecret accepted mismatched credential ID")
	}
	pkv.Close()

	h.fds[6] = "wrong-pk-phrase\n"
	idHex := hex.EncodeToString(cred.ID)
	if code, _, _ := h.run("passkey", "get", "--vault", pkVault, "--entry-passphrase-fd", "6", idHex[:12]); code == 0 {
		t.Fatal("level-2 passkey get accepted wrong entry passphrase")
	}
	h.fds[6] = "pk-entry-phrase-1\n"
	pkOut := filepath.Join(dir, "pk-l2-out.json")
	if code, _, stderr := h.run("passkey", "export", "--vault", pkVault, "--entry-passphrase-fd", "6", "--output", pkOut, idHex[:12]); code != 0 {
		t.Fatalf("level-2 passkey export: %s", stderr)
	}
	exportedRaw, err := os.ReadFile(pkOut)
	if err != nil {
		t.Fatal(err)
	}
	exportedCred, err := vault.UnmarshalPasskeyExport(exportedRaw)
	if err != nil {
		t.Fatalf("unmarshal exported l2 passkey: %v", err)
	}
	if exportedCred.Level != vault.LevelTPMPAMPhrase || !bytes.Equal(exportedCred.PrivateKey, cred.PrivateKey) {
		t.Fatalf("exported level-2 passkey mismatch: level=%d", exportedCred.Level)
	}
}

func TestOutputAndSymlinkHazardsRejected(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.pkv")
	h := newTestHarness(true)
	h.fds[3] = "hazard-pass-123\n"
	h.fds[4] = "secret-val\n"

	if code, _, stderr := h.run("password", "init", "--vault", vaultPath, "--unlock", "passphrase", "--passphrase-fd", "3"); code != 0 {
		t.Fatalf("init: %s", stderr)
	}
	if code, _, stderr := h.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3", "--password-fd", "4", "item"); code != 0 {
		t.Fatalf("add: %s", stderr)
	}

	victim := filepath.Join(dir, "victim.txt")
	_ = os.WriteFile(victim, []byte("precious"), 0o600)
	sym := filepath.Join(dir, "link.out")
	_ = os.Symlink(victim, sym)

	hazards := []string{
		sym,
		vaultPath,
		vault.TPMBlobPath(vaultPath),
		vault.LockPath(vaultPath),
		vault.TxPath(vaultPath),
	}
	for _, target := range hazards {
		if code, _, _ := h.run("password", "backup", "--vault", vaultPath, "--passphrase-fd", "3", "--output", target); code == 0 {
			t.Errorf("backup accepted hazardous target %s", target)
		}
		if code, _, _ := h.run("password", "export", "--vault", vaultPath, "--passphrase-fd", "3", "--output", target, "item"); code == 0 {
			t.Errorf("export accepted hazardous target %s", target)
		}
	}

	got, _ := os.ReadFile(victim)
	if string(got) != "precious" {
		t.Fatalf("victim file was modified: %q", string(got))
	}

	vaultSym := filepath.Join(dir, "vault-link.pkv")
	_ = os.Symlink(vaultPath, vaultSym)
	if code, _, _ := h.run("password", "list", "--vault", vaultSym, "--passphrase-fd", "3"); code == 0 {
		t.Fatal("symlink vault path was accepted")
	}
}

func TestTerminalControlEscapingInListings(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "esc.pkv")
	v, err := vault.Create(vaultPath, vault.ModePassphrase, []byte("esc-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.SetCredentials([]vault.StoredCredential{{
		ID:         bytes.Repeat([]byte{0xab}, 32),
		RPID:       "evil.test",
		UserID:     []byte("u1"),
		UserName:   "alice\x1b[31mRED\u202espoof",
		PrivateKey: testPrivateKey(t),
		CreatedAt:  time.Now().UTC(),
	}}); err != nil {
		t.Fatal(err)
	}
	v.Close()

	h := newTestHarness(true)
	h.fds[3] = "esc-pass-123\n"
	code, stdout, stderr := h.run("passkey", "list", "--vault", vaultPath, "--passphrase-fd", "3")
	if code != 0 {
		t.Fatalf("list: %s", stderr)
	}
	if strings.Contains(stdout, "\x1b") || strings.Contains(stdout, "\u202e") {
		t.Fatalf("list output contained raw control/bidi sequence: %q", stdout)
	}
}

func b64(b []byte) string {
	raw, _ := json.Marshal(b)
	return strings.Trim(string(raw), `"`)
}
