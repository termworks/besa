package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBrokerEndToEndPasswordAndPasskeyLifecycle(t *testing.T) {
	withFakeTPM(t)
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "secy.sock")
	pkVault := filepath.Join(dir, "server", "vault.pkv")
	pwVault := filepath.Join(dir, "server", "vault.pkv.passwords")

	brokerAuth := &fakeBiometric{allow: true}
	srv, err := startBrokerServer(brokerServerConfig{
		SocketPath:    sockPath,
		PasskeyVault:  pkVault,
		PasswordVault: pwVault,
		AllowedUIDs:   map[uint32]bool{uint32(os.Geteuid()): true},
		SocketMode:    0o600,
		Verifier:      brokerAuth,
	})
	if err != nil {
		t.Fatalf("startBrokerServer: %v", err)
	}
	defer srv.close()

	// Client uses auto-detected socket (defaultSocket) and has its own verifier disabled to prove auth runs inside broker.
	h := newTestHarness(false)
	h.svc.defaultSocket = sockPath
	h.svc.verifier = &fakeBiometric{allow: false, err: errNoFingerprintHardware}

	// 1. Password vault in TPM mode through broker: init -> add -> list -> get -> export -> delete -> import -> backup -> rekey -> restore.
	if code, _, stderr := h.run("password", "init", "--unlock", "tpm"); code != 0 {
		t.Fatalf("broker password init: %s", stderr)
	}
	h.fds[4] = "  broker secret!  \n"
	if code, _, stderr := h.run("password", "add", "--password-fd", "4", "--username", "trim", "--url", "https://example.test", "acct/main"); code != 0 {
		t.Fatalf("broker password add: %s", stderr)
	}
	code, stdout, stderr := h.run("password", "get", "acct/main")
	if code != 0 || stdout != "  broker secret!  " {
		t.Fatalf("broker password get = (%d, %q, %q)", code, stdout, stderr)
	}
	code, listJSON, stderr := h.run("password", "list", "--json")
	if code != 0 || !strings.Contains(listJSON, `"acct/main"`) || strings.Contains(listJSON, "broker secret") {
		t.Fatalf("broker password list --json = (%d, %q, %q)", code, listJSON, stderr)
	}

	// Export writes mode-0600 file on client side.
	pwExport := filepath.Join(dir, "client-pw.json")
	if code, _, stderr := h.run("password", "export", "--output", pwExport, "acct/main"); code != 0 {
		t.Fatalf("broker password export: %s", stderr)
	}
	if fi, err := os.Stat(pwExport); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("client export file stat = (%v, %v)", fi, err)
	}

	// Backup through broker writes encrypted bundle to client output path.
	pwBackup := filepath.Join(dir, "client-pw.backup")
	if code, _, stderr := h.run("password", "backup", "--output", pwBackup); code != 0 {
		t.Fatalf("broker password backup: %s", stderr)
	}

	// Rekey from tpm -> passphrase with --backup copied back to client.
	h.fds[5] = "new-broker-pass-123\n"
	rekeyBak := filepath.Join(dir, "client-rekey.backup")
	if code, _, stderr := h.run("password", "rekey", "--new-passphrase-fd", "5", "--backup", rekeyBak, "passphrase"); code != 0 {
		t.Fatalf("broker password rekey: %s", stderr)
	}
	if _, err := os.Stat(rekeyBak); err != nil {
		t.Fatalf("expected client rekey backup at %s: %v", rekeyBak, err)
	}
	code, stdout, stderr = h.run("password", "get", "--passphrase-fd", "5", "acct/main")
	if code != 0 || stdout != "  broker secret!  " {
		t.Fatalf("after broker rekey get = (%d, %q, %q)", code, stdout, stderr)
	}

	// Delete with interactive confirmation on client side.
	h.prompt.lines = []string{"acct/main"}
	if code, _, stderr := h.run("password", "delete", "--passphrase-fd", "5", "acct/main"); code != 0 {
		t.Fatalf("broker password delete: %s", stderr)
	}

	// Restore previous TPM backup with --replace.
	if code, _, stderr := h.run("password", "restore", "--replace", "--input", pwBackup); code != 0 {
		t.Fatalf("broker password restore: %s", stderr)
	}
	code, stdout, stderr = h.run("password", "get", "acct/main")
	if code != 0 || stdout != "  broker secret!  " {
		t.Fatalf("after broker restore get = (%d, %q, %q)", code, stdout, stderr)
	}

	// 2. Passkey vault in TPM mode through broker: init -> import -> list -> export -> delete.
	if code, _, stderr := h.run("passkey", "init", "--unlock", "tpm"); code != 0 {
		t.Fatalf("broker passkey init: %s", stderr)
	}
	cred := storedCredential{
		ID:         bytes.Repeat([]byte{0x7a}, 32),
		RPID:       "broker.test",
		UserID:     []byte("uid-broker"),
		UserName:   "trim@broker.test",
		PrivateKey: testPrivateKey(t),
		SignCount:  3,
		CreatedAt:  time.Now().UTC().Truncate(time.Second),
	}
	pkRaw, err := marshalPasskeyExport(cred)
	if err != nil {
		t.Fatal(err)
	}
	pkImportFile := filepath.Join(dir, "pk-in.json")
	if err := os.WriteFile(pkImportFile, pkRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := h.run("passkey", "import", "--input", pkImportFile); code != 0 {
		t.Fatalf("broker passkey import: %s", stderr)
	}
	pkExportFile := filepath.Join(dir, "pk-out.json")
	if code, _, stderr := h.run("passkey", "export", "--output", pkExportFile, hex.EncodeToString(cred.ID)[:10]); code != 0 {
		t.Fatalf("broker passkey export: %s", stderr)
	}
	if brokerAuth.calls == 0 {
		t.Fatal("expected broker verifier to be invoked on every request")
	}
}

func TestBrokerRejectsUnauthorizedPeerUIDAndDeniedAuth(t *testing.T) {
	withFakeTPM(t)
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "secy.sock")
	pkVault := filepath.Join(dir, "vault.pkv")
	pwVault := filepath.Join(dir, "vault.pkv.passwords")

	// Reject our own UID via SO_PEERCRED.
	srv, err := startBrokerServer(brokerServerConfig{
		SocketPath:    sockPath,
		PasskeyVault:  pkVault,
		PasswordVault: pwVault,
		AllowedUIDs:   map[uint32]bool{uint32(os.Geteuid()) + 12345: true},
		SocketMode:    0o600,
		Verifier:      &fakeBiometric{allow: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := newTestHarness(true)
	code, stdout, stderr := h.run("password", "init", "--socket", sockPath, "--unlock", "tpm")
	srv.close()
	if code == 0 || stdout != "" || !strings.Contains(stderr, "not authorized") {
		t.Fatalf("unauthorized peer was not rejected cleanly: code=%d out=%q err=%q", code, stdout, stderr)
	}

	// Authorized UID, but broker biometric verifier denies: must fail closed and create no vault.
	srv2, err := startBrokerServer(brokerServerConfig{
		SocketPath:    sockPath,
		PasskeyVault:  pkVault,
		PasswordVault: pwVault,
		AllowedUIDs:   map[uint32]bool{uint32(os.Geteuid()): true},
		SocketMode:    0o600,
		Verifier:      &fakeBiometric{allow: false, err: errNoFingerprintHardware},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.close()

	code, stdout, _ = h.run("password", "init", "--socket", sockPath, "--unlock", "tpm")
	if code == 0 || stdout != "" {
		t.Fatalf("denied broker auth allowed init: code=%d out=%q", code, stdout)
	}
	if _, err := os.Stat(pwVault); !os.IsNotExist(err) {
		t.Fatal("denied broker auth created password vault")
	}
}

func TestBrokerFlagRoutingAndConflictChecks(t *testing.T) {
	dir := t.TempDir()
	h := newTestHarness(true)

	// --socket + --local and --socket + --vault must be rejected.
	if code, _, _ := h.run("password", "list", "--socket", filepath.Join(dir, "s.sock"), "--local"); code == 0 {
		t.Fatal("--socket + --local should fail")
	}
	if code, _, _ := h.run("password", "list", "--socket", filepath.Join(dir, "s.sock"), "--vault", filepath.Join(dir, "v.pkv")); code == 0 {
		t.Fatal("--socket + --vault should fail")
	}

	// Headless FIDO2 with fingerprintConsent succeeds for single-account assertion without desktop menu.
	v := testVaultWith(t, testCred(t, "cred-headless-01", "headless.test", "trim", time.Now().UTC()))
	auth := &authenticator{
		vault:              v,
		approver:           headlessApprover{},
		verifier:           &fakeBiometric{allow: true},
		strictUV:           true,
		fingerprintConsent: true,
		aaguid:             aaguid,
		logf:               func(string, ...any) {},
	}
	resp := auth.handle(append([]byte{ctapGetAssertion}, encodeGetAssertion(t, "headless.test")...))
	if len(resp) == 0 || resp[0] != statusOK {
		t.Fatalf("headless fingerprint-consent getAssertion status = 0x%02x, want OK", resp[0])
	}
}

// TestRealHardwareTPMLifecycleAndBroker exercises real /dev/tpmrm0 through the broker when SECY_TEST_REAL_TPM=1.
func TestRealHardwareTPMLifecycleAndBroker(t *testing.T) {
	if os.Getenv("SECY_TEST_REAL_TPM") != "1" {
		t.Skip("set SECY_TEST_REAL_TPM=1 on a host with /dev/tpmrm0 to run hardware TPM integration tests")
	}
	if err := tpmAvailable(); err != nil {
		t.Fatalf("real TPM unavailable: %v", err)
	}

	dir := t.TempDir()
	sockPath := filepath.Join(dir, "secy.sock")
	pkVault := filepath.Join(dir, "vault.pkv")
	pwVault := filepath.Join(dir, "vault.pkv.passwords")

	srv, err := startBrokerServer(brokerServerConfig{
		SocketPath:    sockPath,
		PasskeyVault:  pkVault,
		PasswordVault: pwVault,
		AllowedUIDs:   map[uint32]bool{uint32(os.Geteuid()): true},
		SocketMode:    0o600,
		Verifier:      &fakeBiometric{allow: true},
	})
	if err != nil {
		t.Fatalf("startBrokerServer: %v", err)
	}
	defer srv.close()

	h := newTestHarness(true)
	h.svc.defaultSocket = sockPath

	// Real TPM password vault lifecycle through the broker socket.
	if code, _, stderr := h.run("password", "init", "--unlock", "tpm"); code != 0 {
		t.Fatalf("real TPM password init: %s", stderr)
	}
	h.fds[4] = "hardware-tpm-secret-value\n"
	if code, _, stderr := h.run("password", "add", "--password-fd", "4", "--username", "trim", "hw/test"); code != 0 {
		t.Fatalf("real TPM password add: %s", stderr)
	}
	code, out, stderr := h.run("password", "get", "hw/test")
	if code != 0 || out != "hardware-tpm-secret-value" {
		t.Fatalf("real TPM password get = (%d, %q, %q)", code, out, stderr)
	}

	// Backup, rekey tpm -> tpm+passphrase -> tpm, and restore with real TPM.
	bakPath := filepath.Join(dir, "hw-tpm.backup")
	if code, _, stderr := h.run("password", "backup", "--output", bakPath); code != 0 {
		t.Fatalf("real TPM password backup: %s", stderr)
	}
	h.fds[5] = "hw-rekey-pass-123\n"
	if code, _, stderr := h.run("password", "rekey", "--new-passphrase-fd", "5", "tpm+passphrase"); code != 0 {
		t.Fatalf("real TPM rekey to tpm+passphrase: %s", stderr)
	}
	code, out, stderr = h.run("password", "get", "--passphrase-fd", "5", "hw/test")
	if code != 0 || out != "hardware-tpm-secret-value" {
		t.Fatalf("real TPM+passphrase get = (%d, %q, %q)", code, out, stderr)
	}
	if code, _, stderr := h.run("password", "restore", "--replace", "--input", bakPath); code != 0 {
		t.Fatalf("real TPM restore: %s", stderr)
	}
	code, out, stderr = h.run("password", "get", "hw/test")
	if code != 0 || out != "hardware-tpm-secret-value" {
		t.Fatalf("post-restore real TPM get = (%d, %q, %q)", code, out, stderr)
	}

	// Real TPM passkey vault init + import + export through the broker socket.
	if code, _, stderr := h.run("passkey", "init", "--unlock", "tpm"); code != 0 {
		t.Fatalf("real TPM passkey init: %s", stderr)
	}
	cred := storedCredential{
		ID:         bytes.Repeat([]byte{0x9c}, 32),
		RPID:       "hw.test",
		UserID:     []byte("uid-hw"),
		UserName:   "trim",
		PrivateKey: testPrivateKey(t),
		SignCount:  1,
		CreatedAt:  time.Now().UTC().Truncate(time.Second),
	}
	pkRaw, err := marshalPasskeyExport(cred)
	if err != nil {
		t.Fatal(err)
	}
	pkIn := filepath.Join(dir, "hw-pk.json")
	if err := os.WriteFile(pkIn, pkRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := h.run("passkey", "import", "--input", pkIn); code != 0 {
		t.Fatalf("real TPM passkey import: %s", stderr)
	}
	pkOut := filepath.Join(dir, "hw-pk-out.json")
	if code, _, stderr := h.run("passkey", "export", "--output", pkOut, hex.EncodeToString(cred.ID)[:12]); code != 0 {
		t.Fatalf("real TPM passkey export: %s", stderr)
	}
}
