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

	var seenPID, seenUID uint32
	brokerAuth := &fakeBiometric{allow: true}
	srv, err := startBrokerServer(brokerServerConfig{
		SocketPath:    sockPath,
		PasskeyVault:  pkVault,
		PasswordVault: pwVault,
		AllowedUIDs:   map[uint32]bool{uint32(os.Geteuid()): true},
		SocketMode:    0o600,
		OpenAuthForPeer: func(pid, uid uint32) (biometricVerifier, error) {
			seenPID, seenUID = pid, uid
			return brokerAuth, nil
		},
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

	// All prior level-0 operations must not have invoked PAM.
	if brokerAuth.calls != 0 {
		t.Fatalf("level-0 broker operations before restore --replace invoked PAM %d times, want 0", brokerAuth.calls)
	}

	// Restore previous TPM backup with --replace (replacing an existing vault invokes PAM once).
	if code, _, stderr := h.run("password", "restore", "--replace", "--input", pwBackup); code != 0 {
		t.Fatalf("broker password restore: %s", stderr)
	}
	if brokerAuth.calls != 1 {
		t.Fatalf("restore --replace PAM calls = %d, want 1", brokerAuth.calls)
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
	if brokerAuth.calls != 1 {
		t.Fatalf("level-0 passkey operations changed PAM count to %d, want 1", brokerAuth.calls)
	}

	// 3. Level-1 and level-2 password operations through broker invoke peer PAM verifier.
	h.fds[4] = "broker-l1-secret\n"
	if code, _, stderr := h.run("password", "add", "--level", "1", "--password-fd", "4", "acct/l1"); code != 0 {
		t.Fatalf("broker password add l1: %s", stderr)
	}
	code, stdout, stderr = h.run("password", "get", "acct/l1")
	if code != 0 || stdout != "broker-l1-secret" {
		t.Fatalf("broker password get l1 = (%d, %q, %q)", code, stdout, stderr)
	}
	if brokerAuth.calls != 2 || seenPID != uint32(os.Getpid()) || seenUID != uint32(os.Geteuid()) {
		t.Fatalf("broker peer auth mismatch: calls=%d pid=%d uid=%d", brokerAuth.calls, seenPID, seenUID)
	}

	h.fds[4] = "broker-l2-secret\n"
	h.fds[6] = "broker-entry-pass-42\n"
	if code, _, stderr := h.run("password", "add", "--level", "2", "--password-fd", "4", "--entry-passphrase-fd", "6", "acct/l2"); code != 0 {
		t.Fatalf("broker password add l2: %s", stderr)
	}
	h.fds[6] = "wrong-broker-entry-pass\n"
	if code, out, _ := h.run("password", "get", "--entry-passphrase-fd", "6", "acct/l2"); code == 0 || out != "" {
		t.Fatalf("broker l2 accepted wrong entry passphrase: (%d, %q)", code, out)
	}
	h.fds[6] = "broker-entry-pass-42\n"
	code, stdout, stderr = h.run("password", "get", "--entry-passphrase-fd", "6", "acct/l2")
	if code != 0 || stdout != "broker-l2-secret" {
		t.Fatalf("broker password get l2 = (%d, %q, %q)", code, stdout, stderr)
	}
	if brokerAuth.calls < 3 {
		t.Fatalf("expected broker PAM verifier calls >= 3, got %d", brokerAuth.calls)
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

	// Authorized UID, but broker PAM verifier denies: level-0 init/add works, level-1 get/delete/backup fails closed.
	srv2, err := startBrokerServer(brokerServerConfig{
		SocketPath:    sockPath,
		PasskeyVault:  pkVault,
		PasswordVault: pwVault,
		AllowedUIDs:   map[uint32]bool{uint32(os.Geteuid()): true},
		SocketMode:    0o600,
		Verifier:      &fakeBiometric{allow: false, err: errPolkitUnavailable},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.close()

	if code, _, stderr := h.run("password", "init", "--socket", sockPath, "--unlock", "tpm"); code != 0 {
		t.Fatalf("level-0 init failed: %s", stderr)
	}
	h.fds[4] = "l1-secret\n"
	if code, _, stderr := h.run("password", "add", "--socket", sockPath, "--level", "1", "--password-fd", "4", "sec/l1"); code != 0 {
		t.Fatalf("level-1 add failed: %s", stderr)
	}
	if code, stdout, _ := h.run("password", "get", "--socket", sockPath, "sec/l1"); code == 0 || stdout != "" {
		t.Fatalf("denied broker auth allowed level-1 get: code=%d out=%q", code, stdout)
	}
	if code, stdout, _ := h.run("password", "delete", "--socket", sockPath, "--yes", "sec/l1"); code == 0 || stdout != "" {
		t.Fatalf("denied broker auth allowed level-1 delete: code=%d out=%q", code, stdout)
	}
	bakPath := filepath.Join(dir, "denied.backup")
	if code, stdout, _ := h.run("password", "backup", "--socket", sockPath, "--output", bakPath); code == 0 || stdout != "" {
		t.Fatalf("denied broker auth allowed backup of level-1 vault: code=%d out=%q", code, stdout)
	}
	if _, err := os.Stat(bakPath); !os.IsNotExist(err) {
		t.Fatal("denied broker auth created backup file")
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

	// Headless FIDO2 level-0 skips PAM, level-1 requires PAM, level-2 requires PAM + entry passphrase.
	c0 := testCred(t, "cred-headless-l0", "l0.test", "trim", time.Now().UTC())
	c0.Level = levelTPMOnly
	c1 := testCred(t, "cred-headless-l1", "l1.test", "trim", time.Now().UTC())
	c1.Level = levelTPMPAM
	c2 := testCred(t, "cred-headless-l2", "l2.test", "trim", time.Now().UTC())
	c2.Level = levelTPMPAMPhrase
	lockedKey, err := sealEntrySecret(kindPasskey, passkeyEntryIdentity(c2.ID), []byte("pk-l2-pass"), c2.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	c2.PrivateKey = nil
	c2.LockedSecret = lockedKey

	v := testVaultWith(t, c0, c1, c2)
	bio := &fakeBiometric{allow: true}
	auth := &authenticator{
		vault:              v,
		approver:           headlessApprover{},
		verifier:           bio,
		strictUV:           true,
		fingerprintConsent: true,
		aaguid:             aaguid,
		logf:               func(string, ...any) {},
	}

	// Level 0: succeeds without calling PAM verifier.
	resp := auth.handle(append([]byte{ctapGetAssertion}, encodeGetAssertion(t, "l0.test")...))
	if len(resp) == 0 || resp[0] != statusOK || bio.calls != 0 {
		t.Fatalf("level-0 headless getAssertion status=0x%02x calls=%d, want OK/0", resp[0], bio.calls)
	}

	// Level 1: calls PAM verifier; denied when verifier rejects.
	resp = auth.handle(append([]byte{ctapGetAssertion}, encodeGetAssertion(t, "l1.test")...))
	if len(resp) == 0 || resp[0] != statusOK || bio.calls != 1 {
		t.Fatalf("level-1 headless getAssertion status=0x%02x calls=%d, want OK/1", resp[0], bio.calls)
	}
	bio.allow = false
	resp = auth.handle(append([]byte{ctapGetAssertion}, encodeGetAssertion(t, "l1.test")...))
	if len(resp) == 0 || resp[0] != statusOperationDenied {
		t.Fatalf("level-1 denied PAM status=0x%02x, want denied", resp[0])
	}

	// Level 2: denied without entryPassPrompt; succeeds with valid passphrase.
	bio.allow = true
	resp = auth.handle(append([]byte{ctapGetAssertion}, encodeGetAssertion(t, "l2.test")...))
	if len(resp) == 0 || resp[0] != statusOperationDenied {
		t.Fatalf("level-2 without passphrase prompt status=0x%02x, want denied", resp[0])
	}
	auth.entryPassPrompt = func(string) ([]byte, error) { return []byte("pk-l2-pass"), nil }
	resp = auth.handle(append([]byte{ctapGetAssertion}, encodeGetAssertion(t, "l2.test")...))
	if len(resp) == 0 || resp[0] != statusOK {
		t.Fatalf("level-2 with valid passphrase status=0x%02x, want OK", resp[0])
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

	h := newTestHarness(true)
	h.svc.defaultSocket = sockPath

	// Real TPM password vault lifecycle through the broker socket (levels 0, 1, and 2).
	if code, _, stderr := h.run("password", "init", "--unlock", "tpm"); code != 0 {
		t.Fatalf("real TPM password init: %s", stderr)
	}
	h.fds[4] = "hardware-tpm-secret-value\n"
	if code, _, stderr := h.run("password", "add", "--password-fd", "4", "--username", "trim", "hw/test"); code != 0 {
		t.Fatalf("real TPM password add: %s", stderr)
	}
	code, out, stderr := h.run("password", "get", "hw/test")
	if code != 0 || out != "hardware-tpm-secret-value" || brokerAuth.calls != 0 {
		t.Fatalf("real TPM level-0 password get = (%d, %q, %q) calls=%d", code, out, stderr, brokerAuth.calls)
	}
	h.fds[4] = "hw-level1-secret\n"
	if code, _, stderr := h.run("password", "add", "--level", "1", "--password-fd", "4", "hw/l1"); code != 0 {
		t.Fatalf("real TPM level-1 add: %s", stderr)
	}
	code, out, stderr = h.run("password", "get", "hw/l1")
	if code != 0 || out != "hw-level1-secret" || brokerAuth.calls != 1 {
		t.Fatalf("real TPM level-1 get = (%d, %q, %q) calls=%d", code, out, stderr, brokerAuth.calls)
	}
	h.fds[4] = "hw-level2-secret\n"
	h.fds[6] = "hw-entry-pass-99\n"
	if code, _, stderr := h.run("password", "add", "--level", "2", "--password-fd", "4", "--entry-passphrase-fd", "6", "hw/l2"); code != 0 {
		t.Fatalf("real TPM level-2 add: %s", stderr)
	}
	code, out, stderr = h.run("password", "get", "--entry-passphrase-fd", "6", "hw/l2")
	if code != 0 || out != "hw-level2-secret" || brokerAuth.calls != 2 {
		t.Fatalf("real TPM level-2 get = (%d, %q, %q) calls=%d", code, out, stderr, brokerAuth.calls)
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
