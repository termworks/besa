package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/termworks/besa/src/pkg/agevault"
	"github.com/termworks/besa/src/pkg/tpm"
)

func TestAgeCLIFullLifecycleAndMultiPCEnroll(t *testing.T) {
	pc1TPM := newFakeTPM(t)
	restore := tpm.SetProvider(pc1TPM)
	defer restore()

	ykID, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ykRec := ykID.Recipient().String()

	idFile := filepath.Join(t.TempDir(), "yubikey.txt")
	if err := os.WriteFile(idFile, []byte(ykID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pc1Dir := t.TempDir()
	pwVault := filepath.Join(pc1Dir, "vault.pkv.password")

	h := newTestHarness(true)
	// Init PQ age vault with TPM + YubiKey
	if code, _, stderr := h.run("pw", "init", "--vault", pwVault, "--unlock", "age", "--label", "core", "--recipient", ykRec); code != 0 {
		t.Fatalf("pw init --unlock age: %s", stderr)
	}

	// Recipients audit reports 100% PQ, distinct yubikey label, and shortened PQ strings
	code, recOut, recErr := h.run("pw", "recipients", "--vault", pwVault)
	if code != 0 || !strings.Contains(recOut, "core-l0") || !strings.Contains(recOut, "core-l1") || !strings.Contains(recOut, "yubikey") || !strings.Contains(recOut, "...") || !strings.Contains(recErr, "100% PQ") {
		t.Fatalf("pw recipients: code=%d out=%q err=%q", code, recOut, recErr)
	}

	// Add entries across all 4 security levels (0, 1, 2, 3)
	h.fds[4] = "secret-level-0\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pwVault, "--level", "0", "--password-fd", "4", "api/l0"); code != 0 {
		t.Fatalf("add L0: %s", stderr)
	}
	h.fds[4] = "secret-level-1\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pwVault, "--level", "1", "--password-fd", "4", "bank/l1"); code != 0 {
		t.Fatalf("add L1: %s", stderr)
	}
	h.fds[4] = "secret-level-2\n"
	h.fds[5] = "entry-pass-l2\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pwVault, "--level", "2", "--password-fd", "4", "--entry-passphrase-fd", "5", "root/l2"); code != 0 {
		t.Fatalf("add L2: %s", stderr)
	}
	h.fds[4] = "secret-level-3\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pwVault, "--level", "3", "--password-fd", "4", "seed/l3"); code != 0 {
		t.Fatalf("add L3: %s", stderr)
	}

	// Verify L0, L1, L2, L3 retrieval
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "api/l0"); code != 0 || out != "secret-level-0" {
		t.Fatalf("get L0 = (%d, %q, %q)", code, out, stderr)
	}
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "bank/l1"); code != 0 || out != "secret-level-1" {
		t.Fatalf("get L1 = (%d, %q, %q)", code, out, stderr)
	}
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "--entry-passphrase-fd", "5", "root/l2"); code != 0 || out != "secret-level-2" {
		t.Fatalf("get L2 = (%d, %q, %q)", code, out, stderr)
	}
	// L3 must FAIL without YubiKey identity!
	if code, _, _ := h.run("pw", "get", "--vault", pwVault, "seed/l3"); code == 0 {
		t.Fatal("L3 succeeded without YubiKey identity")
	}
	// L3 succeeds with YubiKey identity!
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "--identity", idFile, "seed/l3"); code != 0 || out != "secret-level-3" {
		t.Fatalf("get L3 with identity = (%d, %q, %q)", code, out, stderr)
	}

	// Level 1 denied when PAM rejects
	denyH := newTestHarness(false)
	if code, _, _ := denyH.run("pw", "get", "--vault", pwVault, "bank/l1"); code == 0 {
		t.Fatal("L1 succeeded when PAM denied")
	}

	// Promote L0 -> L3 and verify YubiKey requirement
	if code, _, stderr := h.run("pw", "level", "--vault", pwVault, "api/l0", "3"); code != 0 {
		t.Fatalf("promote L0->L3: %s", stderr)
	}
	if code, _, _ := h.run("pw", "get", "--vault", pwVault, "api/l0"); code == 0 {
		t.Fatal("promoted L3 succeeded without YubiKey identity")
	}
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "--identity", idFile, "api/l0"); code != 0 || out != "secret-level-0" {
		t.Fatalf("get promoted L3 = (%d, %q, %q)", code, out, stderr)
	}

	// Standard age CLI compatibility: vault file on disk decrypts straight to JSON with ykID
	rawVault, err := os.ReadFile(pwVault)
	if err != nil {
		t.Fatal(err)
	}
	plainJSON, err := agevault.Decrypt(rawVault, ykID)
	if err != nil || !strings.Contains(string(plainJSON), `"besa-passwords/v1"`) {
		t.Fatalf("plain age decrypt failed: %v", err)
	}

	// Copy vault to PC #2 with a fresh TPM and enroll with YubiKey
	pc2Dir := t.TempDir()
	pc2Vault := filepath.Join(pc2Dir, "vault.pkv.password")
	if err := os.WriteFile(pc2Vault, rawVault, 0o600); err != nil {
		t.Fatal(err)
	}
	pc2TPM := newFakeTPM(t)
	tpm.SetProvider(pc2TPM)

	if code, _, stderr := h.run("pw", "enroll", "--vault", pc2Vault, "--identity", idFile, "--label", "tron"); code != 0 {
		t.Fatalf("pw enroll on PC2: %s", stderr)
	}
	// PC2 unlocks L1 tap-free via its own PolicySigned TPM!
	if code, out, stderr := h.run("pw", "get", "--vault", pc2Vault, "bank/l1"); code != 0 || out != "secret-level-1" {
		t.Fatalf("PC2 get L1 after enroll = (%d, %q, %q)", code, out, stderr)
	}

	// Mixing a classical recipient into a PQ vault is rejected to prevent PQ downgrade
	xID, _ := age.GenerateX25519Identity()
	if code, _, _ := h.run("pw", "recipients", "--vault", pc2Vault, "--role", "recovery", "--label", "old-key", "add", xID.Recipient().String()); code == 0 {
		t.Fatal("expected mixing classical recipient into PQ vault to fail")
	}

	// Adding and removing a PQ recovery recipient succeeds cleanly
	recID, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := h.run("pw", "recipients", "--vault", pc2Vault, "--role", "recovery", "--label", "paper-pq", "add", recID.Recipient().String()); code != 0 {
		t.Fatalf("recipients add PQ recovery: code=%d err=%q", code, stderr)
	}
	if code, _, stderr := h.run("pw", "recipients", "--vault", pc2Vault, "remove", "paper-pq"); code != 0 {
		t.Fatalf("recipients remove: %s", stderr)
	}
	if code, _, stderr := h.run("pw", "recipients", "--vault", pc2Vault); code != 0 || !strings.Contains(stderr, "100% PQ") {
		t.Fatalf("expected 100%% PQ status: code=%d err=%q", code, stderr)
	}
}

func TestAgeCLILevel2YubiKeyRecoveryAndReset(t *testing.T) {
	restore := tpm.SetProvider(newFakeTPM(t))
	defer restore()

	ykID, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idFile := filepath.Join(t.TempDir(), "identity.txt")
	if err := os.WriteFile(idFile, []byte(ykID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pwVault := filepath.Join(t.TempDir(), "vault.pkv.password")
	h := newTestHarness(true)
	if code, _, stderr := h.run("pw", "init", "--vault", pwVault, "--unlock", "age", "--label", "core", "--recipient", "yk="+ykID.Recipient().String()); code != 0 {
		t.Fatalf("pw init: %s", stderr)
	}

	h.fds[4] = "my-l2-secret\n"
	h.fds[5] = "old-passphrase\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pwVault, "--level", "2", "--password-fd", "4", "--entry-passphrase-fd", "5", "bank/master"); code != 0 {
		t.Fatalf("add L2: %s", stderr)
	}

	// Normal passphrase unlock succeeds without YubiKey.
	h.fds[5] = "old-passphrase\n"
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "--entry-passphrase-fd", "5", "bank/master"); code != 0 || out != "my-l2-secret" {
		t.Fatalf("get L2 with passphrase = (%d, %q, %q)", code, out, stderr)
	}

	// YubiKey recovery unlocks without knowing the passphrase.
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "--recover", "--identity", idFile, "bank/master"); code != 0 || out != "my-l2-secret" {
		t.Fatalf("get L2 with --recover = (%d, %q, %q)", code, out, stderr)
	}

	// Reset forgotten passphrase via `level --recover <name> 2`.
	h.fds[6] = "new-passphrase\n"
	if code, _, stderr := h.run("pw", "level", "--vault", pwVault, "--recover", "--identity", idFile, "--entry-passphrase-fd", "6", "bank/master", "2"); code != 0 {
		t.Fatalf("level --recover reset: %s", stderr)
	}

	h.fds[5] = "old-passphrase\n"
	if code, _, _ := h.run("pw", "get", "--vault", pwVault, "--entry-passphrase-fd", "5", "bank/master"); code == 0 {
		t.Fatal("expected old passphrase to fail after reset")
	}
	h.fds[6] = "new-passphrase\n"
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "--entry-passphrase-fd", "6", "bank/master"); code != 0 || out != "my-l2-secret" {
		t.Fatalf("get L2 with new passphrase = (%d, %q, %q)", code, out, stderr)
	}
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "--recover", "--identity", idFile, "bank/master"); code != 0 || out != "my-l2-secret" {
		t.Fatalf("get L2 with --recover after reset = (%d, %q, %q)", code, out, stderr)
	}

	// Opt-out via --no-recovery omits RecoverySecret.
	h.fds[4] = "strict-l2-secret\n"
	h.fds[5] = "strict-pass\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pwVault, "--level", "2", "--no-recovery", "--password-fd", "4", "--entry-passphrase-fd", "5", "bank/strict"); code != 0 {
		t.Fatalf("add L2 --no-recovery: %s", stderr)
	}
	if code, _, _ := h.run("pw", "get", "--vault", pwVault, "--recover", "--identity", idFile, "bank/strict"); code == 0 {
		t.Fatal("expected --recover to fail for --no-recovery entry")
	}
	h.fds[5] = "strict-pass\n"
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "--entry-passphrase-fd", "5", "bank/strict"); code != 0 || out != "strict-l2-secret" {
		t.Fatalf("get strict L2 = (%d, %q, %q)", code, out, stderr)
	}
}

func TestAgeCLIBatchLevelGlobAndFolder(t *testing.T) {
	restore := tpm.SetProvider(newFakeTPM(t))
	defer restore()

	ykID, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idFile := filepath.Join(t.TempDir(), "identity.txt")
	if err := os.WriteFile(idFile, []byte(ykID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pwVault := filepath.Join(t.TempDir(), "vault.pkv.password")
	h := newTestHarness(true)
	if code, _, stderr := h.run("pw", "init", "--vault", pwVault, "--unlock", "age", "--label", "core", "--recipient", "yk="+ykID.Recipient().String()); code != 0 {
		t.Fatalf("pw init: %s", stderr)
	}

	addEntry := func(level, name, secret string) {
		h.fds[4] = secret + "\n"
		args := []string{"pw", "add", "--vault", pwVault, "--level", level, "--password-fd", "4"}
		if level == "2" {
			h.fds[5] = "shared-l2-pass\n"
			args = append(args, "--entry-passphrase-fd", "5")
		}
		args = append(args, name)
		if code, _, stderr := h.run(args...); code != 0 {
			t.Fatalf("add %s (L%s): %s", name, level, stderr)
		}
	}

	addEntry("1", "devices/gate/bresilla", "gate-user")
	addEntry("1", "devices/gate/root", "gate-root")
	addEntry("1", "devices/hive/bresilla", "hive-user")
	addEntry("1", "devices/hive/root", "hive-root")
	addEntry("2", "services/gate/innernet/skynet0/db", "gate-db")
	addEntry("2", "services/hive/innernet/skynet0/db", "hive-db")

	// Glob matches only devices/*/bresilla and leaves devices/*/root at L1.
	if code, _, stderr := h.run("pw", "level", "--vault", pwVault, "devices/*/bresilla", "0"); code != 0 {
		t.Fatalf("glob level -> 0: %s", stderr)
	}
	if code, out, stderr := h.run("pw", "ls", "--vault", pwVault, "--flat"); code != 0 {
		t.Fatalf("pw ls: %s", stderr)
	} else {
		for _, want := range []string{
			"devices/gate/bresilla",
			"devices/hive/bresilla",
			"devices/gate/root",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("missing %q in ls output:\n%s", want, out)
			}
		}
	}
	if code, out, stderr := h.run("pw", "ls", "--vault", pwVault); code != 0 || strings.Contains(out, "bresilla [L1]") || !strings.Contains(out, "root [L1]") {
		t.Fatalf("expected bresilla at L0 and root at L1:\n%s\nerr=%s", out, stderr)
	}
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "devices/gate/bresilla"); code != 0 || out != "gate-user" {
		t.Fatalf("get moved L0 = (%d, %q, %q)", code, out, stderr)
	}

	// Recursive ** glob with --recover moves both nested db entries L2 -> L1 in one shot.
	if code, _, stderr := h.run("pw", "level", "--vault", pwVault, "--recover", "--identity", idFile, "services/**/db", "1"); code != 0 {
		t.Fatalf("recursive glob level --recover: %s", stderr)
	}
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "services/hive/innernet/skynet0/db"); code != 0 || out != "hive-db" {
		t.Fatalf("get moved L1 db = (%d, %q, %q)", code, out, stderr)
	}

	// Folder prefix moves all entries under devices/ to L2 with a single passphrase fd.
	h.fds[5] = "batch-l2-pass\n"
	if code, _, stderr := h.run("pw", "level", "--vault", pwVault, "--entry-passphrase-fd", "5", "devices/", "2"); code != 0 {
		t.Fatalf("folder level -> 2: %s", stderr)
	}
	h.fds[5] = "batch-l2-pass\n"
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "--entry-passphrase-fd", "5", "devices/hive/root"); code != 0 || out != "hive-root" {
		t.Fatalf("get folder-moved L2 = (%d, %q, %q)", code, out, stderr)
	}

	// Multiple explicit selectors move back to L0 using --recover.
	if code, _, stderr := h.run("pw", "level", "--vault", pwVault, "--recover", "--identity", idFile, "devices/gate/bresilla", "devices/hive/bresilla", "0"); code != 0 {
		t.Fatalf("multi-selector level -> 0: %s", stderr)
	}
	if code, out, stderr := h.run("pw", "get", "--vault", pwVault, "devices/hive/bresilla"); code != 0 || out != "hive-user" {
		t.Fatalf("get multi-selector L0 = (%d, %q, %q)", code, out, stderr)
	}
}
