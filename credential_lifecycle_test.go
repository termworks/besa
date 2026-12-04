package main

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
)

func TestParameterizedVaultLifecycle(t *testing.T) {
	for _, kind := range []vaultKind{kindPassword, kindPasskey} {
		t.Run(string(kind), func(t *testing.T) {
			withFakeTPM(t)
			dir := t.TempDir()
			vaultPath := filepath.Join(dir, string(kind)+".pkv")

			h := newTestHarness(true)
			h.fds[3] = "initial-passphrase-123\n"

			// Missing vault on read fails without creating files.
			if code, _, _ := h.run(string(kind), "list", "--vault", vaultPath, "--passphrase-fd", "3"); code == 0 {
				t.Fatal("list on missing vault succeeded")
			}
			if _, err := os.Stat(vaultPath); !os.IsNotExist(err) {
				t.Fatal("list on missing vault created a file")
			}

			// Init empty vault.
			if code, stdout, stderr := h.run(string(kind), "init", "--vault", vaultPath, "--unlock", "passphrase", "--passphrase-fd", "3"); code != 0 {
				t.Fatalf("init failed: %s", stderr)
			} else if stdout != "" {
				t.Fatalf("init wrote unexpected stdout: %q", stdout)
			}

			// Duplicate init fails.
			if code, _, _ := h.run(string(kind), "init", "--vault", vaultPath, "--unlock", "passphrase", "--passphrase-fd", "3"); code == 0 {
				t.Fatal("duplicate init should fail")
			}

			// Empty list --json returns [] not null.
			code, stdout, stderr := h.run(string(kind), "list", "--vault", vaultPath, "--json", "--passphrase-fd", "3")
			if code != 0 {
				t.Fatalf("list --json failed: %s", stderr)
			}
			if strings.TrimSpace(stdout) != "[]" {
				t.Fatalf("empty list --json = %q, want []", stdout)
			}

			// Opening with the opposite credential group must fail even on an empty vault.
			other := kindPasskey
			if kind == kindPasskey {
				other = kindPassword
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
	if code, _, stderr := h.run("password", "init", "--vault", vaultPath, "--passphrase-fd", "3"); code != 0 {
		t.Fatalf("init: %s", stderr)
	}

	// Preserve exact bytes including leading and trailing spaces.
	rawSecret := "  s3cr3t with   spaces  "
	h.fds[4] = rawSecret + "\n"
	if code, _, stderr := h.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3",
		"--password-fd", "4", "--username", "trim", "--url", "https://example.com", "example/personal"); code != 0 {
		t.Fatalf("add: %s", stderr)
	}

	// Duplicate without --replace must fail without changing vault.
	h.fds[4] = "other-secret\n"
	if code, _, _ := h.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3",
		"--password-fd", "4", "example/personal"); code == 0 {
		t.Fatal("duplicate add without --replace succeeded")
	}

	// Exact retrieval with NO trailing newline on stdout.
	code, stdout, stderr := h.run("password", "get", "--vault", vaultPath, "--passphrase-fd", "3", "example/personal")
	if code != 0 {
		t.Fatalf("get: %s", stderr)
	}
	if stdout != rawSecret {
		t.Fatalf("get stdout = %q, want exact %q", stdout, rawSecret)
	}

	// list --json must never contain the password value or field.
	code, listJSON, stderr := h.run("password", "list", "--vault", vaultPath, "--json", "--passphrase-fd", "3")
	if code != 0 {
		t.Fatalf("list --json: %s", stderr)
	}
	if strings.Contains(listJSON, rawSecret) || strings.Contains(listJSON, `"password"`) {
		t.Fatalf("list --json leaked secret: %s", listJSON)
	}

	// Export via alias to a mode-0600 file and verify overwrite refusal.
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

	// Replace updates full metadata and secret.
	h.fds[4] = "rotated-secret\n"
	if code, _, stderr := h.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3",
		"--password-fd", "4", "--replace", "--username", "newuser", "example/personal"); code != 0 {
		t.Fatalf("replace: %s", stderr)
	}
	code, stdout, _ = h.run("password", "get", "--vault", vaultPath, "--passphrase-fd", "3", "example/personal")
	if code != 0 || stdout != "rotated-secret" {
		t.Fatalf("after replace got (%d, %q)", code, stdout)
	}

	// Delete with wrong confirmation aborts; --yes deletes.
	h.prompt.lines = []string{"wrong-name"}
	if code, _, _ := h.run("password", "delete", "--vault", vaultPath, "--passphrase-fd", "3", "example/personal"); code == 0 {
		t.Fatal("delete with wrong confirmation succeeded")
	}
	if code, _, stderr := h.run("password", "delete", "--vault", vaultPath, "--passphrase-fd", "3", "--yes", "example/personal"); code != 0 {
		t.Fatalf("delete --yes: %s", stderr)
	}

	// Import alias restores the exported record losslessly.
	if code, _, stderr := h.run("password", "import", "--vault", vaultPath, "--passphrase-fd", "3", "--input", exportPath); code != 0 {
		t.Fatalf("import: %s", stderr)
	}
	code, stdout, _ = h.run("password", "get", "--vault", vaultPath, "--passphrase-fd", "3", "example/personal")
	if code != 0 || stdout != rawSecret {
		t.Fatalf("after import got (%d, %q), want %q", code, stdout, rawSecret)
	}

	// Oversized password on fd must be rejected, never truncated.
	h.fds[4] = strings.Repeat("A", maxPasswordBytes+1) + "\n"
	if code, _, _ := h.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3",
		"--password-fd", "4", "oversized/entry"); code == 0 {
		t.Fatal("oversized password on fd should fail")
	}
}

func TestPasskeyExportImportRoundTripAndSigning(t *testing.T) {
	dir := t.TempDir()
	srcVault := filepath.Join(dir, "src.pkv")
	dstVault := filepath.Join(dir, "dst.pkv")

	v, err := createVault(srcVault, modePassphrase, []byte("pass-one-123"))
	if err != nil {
		t.Fatal(err)
	}
	origCred, origPriv, err := v.addCredential(
		rpEntity{ID: "webauthn.test", Name: "WebAuthn Test"},
		userEntity{ID: []byte("uid-alice"), Name: "alice@example.test", DisplayName: "Alice"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.bumpSignCount(origCred.ID); err != nil {
		t.Fatal(err)
	}
	v.close()

	h := newTestHarness(true)
	h.fds[3] = "pass-one-123\n"
	h.fds[4] = "pass-two-456\n"

	// list --json must never leak private_key.
	code, listJSON, stderr := h.run("passkey", "list", "--vault", srcVault, "--json", "--passphrase-fd", "3")
	if code != 0 {
		t.Fatalf("passkey list --json: %s", stderr)
	}
	if strings.Contains(listJSON, "private_key") {
		t.Fatalf("passkey list --json leaked private_key: %s", listJSON)
	}

	// Export complete record to file.
	exportPath := filepath.Join(dir, "passkey.json")
	idHex := hex.EncodeToString(origCred.ID)
	if code, _, stderr := h.run("passkey", "get", "--vault", srcVault, "--passphrase-fd", "3",
		"--output", exportPath, idHex[:12]); code != 0 {
		t.Fatalf("passkey get: %s", stderr)
	}

	// Init destination vault and import record.
	if code, _, stderr := h.run("passkey", "init", "--vault", dstVault, "--passphrase-fd", "4"); code != 0 {
		t.Fatalf("dst init: %s", stderr)
	}
	if code, _, stderr := h.run("passkey", "add", "--vault", dstVault, "--passphrase-fd", "4",
		"--input", exportPath); code != 0 {
		t.Fatalf("dst import: %s", stderr)
	}

	// Verify imported credential preserves every field and signs verifiable assertions under original public key.
	dst, err := openVault(dstVault, []byte("pass-two-456"))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.close()

	creds := dst.list()
	if len(creds) != 1 {
		t.Fatalf("dst count = %d, want 1", len(creds))
	}
	got := creds[0]
	if !bytes.Equal(got.ID, origCred.ID) || got.RPID != origCred.RPID || got.RPName != origCred.RPName ||
		!bytes.Equal(got.UserID, origCred.UserID) || got.UserName != origCred.UserName ||
		got.UserDisplay != origCred.UserDisplay || got.SignCount != 1 || !got.CreatedAt.Equal(origCred.CreatedAt) {
		t.Fatalf("imported credential mismatch: got=%+v orig=%+v", got, origCred)
	}

	challenge := bytes.Repeat([]byte{0x42}, 32)
	_, newCount, authData, sig, err := dst.signAssertionTx(got.RPID, got.ID, nil, challenge)
	if err != nil {
		t.Fatalf("signAssertionTx after import: %v", err)
	}
	if newCount != 2 {
		t.Fatalf("sign count = %d, want 2", newCount)
	}
	signed := append(append([]byte{}, authData...), challenge...)
	digest := sha256.Sum256(signed)
	if !ecdsa.VerifyASN1(&origPriv.PublicKey, digest[:], sig) {
		t.Fatal("assertion signed by imported key did not verify against original public key")
	}
}

func TestPasskeyImportRejectsMalformedAndMultiConflict(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "pk.pkv")
	h := newTestHarness(true)
	h.fds[3] = "master-pass-123\n"
	if code, _, stderr := h.run("passkey", "init", "--vault", vaultPath, "--passphrase-fd", "3"); code != 0 {
		t.Fatalf("init: %s", stderr)
	}

	// Generate a wrong-curve (P-384) key.
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384Bytes, _ := x509.MarshalPKCS8PrivateKey(p384)
	validKey := testPrivateKey(t)

	badPayloads := []string{
		`{"format":"secy-record","version":99,"kind":"passkey","record":{}}`,
		`{"format":"wrong","version":1,"kind":"passkey","record":{}}`,
		`{"format":"secy-record","version":1,"kind":"password","record":{}}`,
		`{"format":"secy-record","version":1,"kind":"passkey","record":{"id":"AAAA","rp_id":".dummy","user_id":"AQ==","private_key":"` + b64(validKey) + `","created_at":"2026-01-01T00:00:00Z"}}`,
		`{"format":"secy-record","version":1,"kind":"passkey","record":{"id":"AAAA","rp_id":"example.com","user_id":"AQ==","private_key":"` + b64(p384Bytes) + `","created_at":"2026-01-01T00:00:00Z"}}`,
		`{"format":"secy-record","version":1,"kind":"passkey","record":{"id":"AAAA","rp_id":"example.com","user_id":"AQ==","private_key":"not-a-key","created_at":"2026-01-01T00:00:00Z"}}`,
		`{"format":"secy-record","version":1,"kind":"passkey","record":{"id":"AAAA","rp_id":"example.com","user_id":"AQ==","private_key":"` + b64(validKey) + `","created_at":"2026-01-01T00:00:00Z"}} trailing`,
		`{"format":"secy-record","version":1`,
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

	// Multi-record conflict: credA has ID1 + user1; credB has ID2 + user2.
	// Importing ID1 + user2 conflicts with TWO distinct records and must be rejected even with --replace.
	v, err := openVault(vaultPath, []byte("master-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	credA := storedCredential{
		ID: bytes.Repeat([]byte{0x01}, 32), RPID: "dup.test", UserID: []byte("user-1"),
		UserName: "u1", PrivateKey: testPrivateKey(t), CreatedAt: time.Now().UTC(),
	}
	credB := storedCredential{
		ID: bytes.Repeat([]byte{0x02}, 32), RPID: "dup.test", UserID: []byte("user-2"),
		UserName: "u2", PrivateKey: testPrivateKey(t), CreatedAt: time.Now().UTC(),
	}
	if err := v.importPasskey(credA, false); err != nil {
		t.Fatal(err)
	}
	if err := v.importPasskey(credB, false); err != nil {
		t.Fatal(err)
	}
	v.close()

	hybrid := storedCredential{
		ID: credA.ID, RPID: "dup.test", UserID: credB.UserID,
		UserName: "hybrid", PrivateKey: testPrivateKey(t), CreatedAt: time.Now().UTC(),
	}
	hybridRaw, err := marshalPasskeyExport(hybrid)
	if err != nil {
		t.Fatal(err)
	}
	hybridPath := filepath.Join(dir, "hybrid.json")
	_ = os.WriteFile(hybridPath, hybridRaw, 0o600)
	if code, _, _ := h.run("passkey", "add", "--vault", vaultPath, "--passphrase-fd", "3", "--replace", "--input", hybridPath); code == 0 {
		t.Fatal("multi-record conflict succeeded under --replace")
	}

	// Ambiguous selector on get and delete without --all must fail.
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
	vaultBytes, _, _, _, err := sealNewVaultMaterial(modePassphrase, []byte("legacy-pass-123"), []byte(payload))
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

	// Same-mode rekey (passphrase -> passphrase) must rotate passphrase so old one fails.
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

	// Transition passphrase -> tpm+passphrase -> tpm -> tpm -> passphrase.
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

	// Backup TPM vault and restore to a new destination.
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

	// Restore into wrong kind must fail and not touch destination.
	wrongDst := filepath.Join(dir, "wrong-kind.pkv")
	if code, _, _ := h.run("passkey", "restore", "--vault", wrongDst, "--input", tpmBak); code == 0 {
		t.Fatal("restoring password backup via passkey group succeeded")
	}
	if _, err := os.Stat(wrongDst); !os.IsNotExist(err) {
		t.Fatal("failed wrong-kind restore created destination file")
	}

	// Restore onto existing destination without --replace fails; with --replace backs up and replaces.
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
	// After restoring bak1 (passphrase mode), old .tpm blob must be removed and pass-alpha-123 must unlock it.
	if _, err := os.Stat(tpmBlobPath(restoredPath)); !os.IsNotExist(err) {
		t.Fatal("stale .tpm blob survived restore to passphrase-only backup")
	}
	if code, out, stderr := h.run("password", "get", "--vault", restoredPath, "--passphrase-fd", "3", "svc/prod"); code != 0 || out != "secret-value-xyz" {
		t.Fatalf("restored passphrase vault get failed: code=%d out=%q err=%s", code, out, stderr)
	}
}

func TestAuthFailClosedBlocksAllOperations(t *testing.T) {
	withFakeTPM(t)
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "auth-pw.pkv")

	okH := newTestHarness(true)
	okH.fds[3] = "auth-pass-123\n"
	okH.fds[4] = "top-secret\n"
	if code, _, stderr := okH.run("password", "init", "--vault", vaultPath, "--passphrase-fd", "3"); code != 0 {
		t.Fatalf("init: %s", stderr)
	}
	if code, _, stderr := okH.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3", "--password-fd", "4", "k"); code != 0 {
		t.Fatalf("add: %s", stderr)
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
		{"hardware-unavailable", errNoFingerprintHardware},
	} {
		t.Run(tc.name, func(t *testing.T) {
			denyH := newTestHarness(false)
			denyH.auth.err = tc.err
			denyH.fds[3] = "auth-pass-123\n"
			denyH.fds[4] = "new-secret\n"
			denyH.fds[5] = "new-pass-456\n"

			newVault := filepath.Join(dir, "denied-"+tc.name+".pkv")
			outFile := filepath.Join(dir, "denied-out-"+tc.name+".json")
			bakOut := filepath.Join(dir, "denied-bak-"+tc.name+".backup")
			restoreDst := filepath.Join(dir, "denied-restore-"+tc.name+".pkv")

			cmds := [][]string{
				{"password", "init", "--vault", newVault, "--unlock", "tpm"},
				{"password", "add", "--vault", vaultPath, "--passphrase-fd", "3", "--password-fd", "4", "k2"},
				{"password", "list", "--vault", vaultPath, "--passphrase-fd", "3"},
				{"password", "get", "--vault", vaultPath, "--passphrase-fd", "3", "--output", outFile, "k"},
				{"password", "delete", "--vault", vaultPath, "--passphrase-fd", "3", "--yes", "k"},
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
			for _, p := range []string{newVault, tpmBlobPath(newVault), outFile, bakOut, restoreDst} {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Errorf("denied auth created file %s", p)
				}
			}
		})
	}
}

func TestOutputAndSymlinkHazardsRejected(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.pkv")
	h := newTestHarness(true)
	h.fds[3] = "hazard-pass-123\n"
	h.fds[4] = "secret-val\n"

	if code, _, stderr := h.run("password", "init", "--vault", vaultPath, "--passphrase-fd", "3"); code != 0 {
		t.Fatalf("init: %s", stderr)
	}
	if code, _, stderr := h.run("password", "add", "--vault", vaultPath, "--passphrase-fd", "3", "--password-fd", "4", "item"); code != 0 {
		t.Fatalf("add: %s", stderr)
	}

	victim := filepath.Join(dir, "victim.txt")
	_ = os.WriteFile(victim, []byte("precious"), 0o600)
	sym := filepath.Join(dir, "link.out")
	_ = os.Symlink(victim, sym)

	// Refuses writing through symlink or onto protected vault files.
	hazards := []string{
		sym,
		vaultPath,
		tpmBlobPath(vaultPath),
		vaultLockPath(vaultPath),
		vaultTxPath(vaultPath),
	}
	for _, target := range hazards {
		if code, _, _ := h.run("password", "backup", "--vault", vaultPath, "--passphrase-fd", "3", "--output", target); code == 0 {
			t.Errorf("backup accepted hazardous target %s", target)
		}
		if code, _, _ := h.run("password", "export", "--vault", vaultPath, "--passphrase-fd", "3", "--output", target, "item"); code == 0 {
			t.Errorf("export accepted hazardous target %s", target)
		}
	}

	// Victim file must remain completely untouched.
	got, _ := os.ReadFile(victim)
	if string(got) != "precious" {
		t.Fatalf("victim file was modified: %q", string(got))
	}

	// Symlink vault path itself must be rejected.
	vaultSym := filepath.Join(dir, "vault-link.pkv")
	_ = os.Symlink(vaultPath, vaultSym)
	if code, _, _ := h.run("password", "list", "--vault", vaultSym, "--passphrase-fd", "3"); code == 0 {
		t.Fatal("symlink vault path was accepted")
	}
}

func TestTerminalControlEscapingInListings(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "esc.pkv")
	v, err := createVault(vaultPath, modePassphrase, []byte("esc-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	v.contents.Credentials = []storedCredential{{
		ID:         bytes.Repeat([]byte{0xab}, 32),
		RPID:       "evil.test",
		UserID:     []byte("u1"),
		UserName:   "alice\x1b[31mRED\u202espoof",
		PrivateKey: testPrivateKey(t),
		CreatedAt:  time.Now().UTC(),
	}}
	if err := v.save(); err != nil {
		t.Fatal(err)
	}
	v.close()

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
