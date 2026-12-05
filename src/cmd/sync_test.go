package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/termworks/besa/src/pkg/tpm"
)

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return string(out)
}

func initGitTestIdentity(t *testing.T, dir string) {
	t.Helper()
	runGitTest(t, dir, "config", "user.name", "Besa Test")
	runGitTest(t, dir, "config", "user.email", "besa@example.com")
	runGitTest(t, dir, "config", "commit.gpgsign", "false")
}

func TestBesaSyncTwoMachinesDistinctTPMsAndDivergedMerge(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	pc1TPM := newFakeTPM(t)
	pc2TPM := newFakeTPM(t)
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

	// Bare remote git repository.
	remoteDir := filepath.Join(t.TempDir(), "remote.git")
	if err := os.MkdirAll(remoteDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, remoteDir, "init", "--bare", "-b", "main")

	// PC 1 repo + vaults.
	pc1Dir := filepath.Join(t.TempDir(), "pc1")
	if err := os.MkdirAll(pc1Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, pc1Dir, "init", "-b", "main")
	initGitTestIdentity(t, pc1Dir)
	runGitTest(t, pc1Dir, "remote", "add", "origin", remoteDir)
	if err := os.WriteFile(filepath.Join(pc1Dir, ".gitignore"), []byte("*.age.tpm\npolkit-signer.key\nidentity.txt\n*.lock\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, pc1Dir, "add", ".gitignore")
	runGitTest(t, pc1Dir, "commit", "-m", "chore: gitignore")

	pc1PW := filepath.Join(pc1Dir, "vault.pkv.password")
	pc1PK := filepath.Join(pc1Dir, "vault.pkv.passkey")

	h := newTestHarness(true)
	if code, _, stderr := h.run("pw", "init", "--vault", pc1PW, "--unlock", "age", "--label", "core", "--recipient", ykRec); code != 0 {
		t.Fatalf("pc1 pw init: %s", stderr)
	}
	if code, _, stderr := h.run("pk", "init", "--vault", pc1PK, "--unlock", "age", "--label", "core", "--recipient", ykRec); code != 0 {
		t.Fatalf("pc1 pk init: %s", stderr)
	}

	h.fds[4] = "initial-a\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pc1PW, "--password-fd", "4", "shared/a"); code != 0 {
		t.Fatalf("pc1 add shared/a: %s", stderr)
	}
	h.fds[4] = "will-delete\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pc1PW, "--password-fd", "4", "shared/drop"); code != 0 {
		t.Fatalf("pc1 add shared/drop: %s", stderr)
	}
	h.fds[4] = "will-rename\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pc1PW, "--password-fd", "4", "shared/old"); code != 0 {
		t.Fatalf("pc1 add shared/old: %s", stderr)
	}

	// PC 1 initial sync pushes main.
	if code, _, stderr := h.run("sync", "--dir", pc1Dir); code != 0 {
		t.Fatalf("pc1 initial sync: %s", stderr)
	}

	// PC 2 clones remote with its own distinct TPM and enrolls using YubiKey.
	pc2Dir := filepath.Join(t.TempDir(), "pc2")
	runGitTest(t, filepath.Dir(pc2Dir), "clone", remoteDir, pc2Dir)
	initGitTestIdentity(t, pc2Dir)
	pc2PW := filepath.Join(pc2Dir, "vault.pkv.password")
	pc2PK := filepath.Join(pc2Dir, "vault.pkv.passkey")

	tpm.SetProvider(pc2TPM)
	if code, _, stderr := h.run("pw", "enroll", "--vault", pc2PW, "--identity", idFile, "--label", "laptop"); code != 0 {
		t.Fatalf("pc2 pw enroll: %s", stderr)
	}
	if code, _, stderr := h.run("pk", "enroll", "--vault", pc2PK, "--identity", idFile, "--label", "laptop"); code != 0 {
		t.Fatalf("pc2 pk enroll: %s", stderr)
	}
	if code, _, stderr := h.run("sync", "--dir", pc2Dir); code != 0 {
		t.Fatalf("pc2 enroll sync: %s", stderr)
	}

	// PC 1 fast-forwards to receive PC 2's TPM recipients.
	tpm.SetProvider(pc1TPM)
	if code, _, stderr := h.run("sync", "--dir", pc1Dir); code != 0 {
		t.Fatalf("pc1 ff sync: %s", stderr)
	}

	// Diverged concurrent edits on PC 1 (TPM #1, no YubiKey) and PC 2 (TPM #2, no YubiKey).
	h.fds[4] = "only-pc1\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pc1PW, "--password-fd", "4", "pc1/entry"); code != 0 {
		t.Fatalf("pc1 add pc1/entry: %s", stderr)
	}
	if code, _, stderr := h.run("pw", "delete", "--vault", pc1PW, "--yes", "shared/drop"); code != 0 {
		t.Fatalf("pc1 delete shared/drop: %s", stderr)
	}
	if code, _, stderr := h.run("pw", "mv", "--vault", pc1PW, "shared/old", "shared/new"); code != 0 {
		t.Fatalf("pc1 mv shared/old: %s", stderr)
	}
	if code, _, stderr := h.run("sync", "--dir", pc1Dir); code != 0 {
		t.Fatalf("pc1 diverged push: %s", stderr)
	}

	// Switch to PC 2 (TPM #2) and make concurrent edits before syncing.
	tpm.SetProvider(pc2TPM)
	h.fds[4] = "only-pc2\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pc2PW, "--password-fd", "4", "pc2/entry"); code != 0 {
		t.Fatalf("pc2 add pc2/entry: %s", stderr)
	}
	h.fds[4] = "updated-on-pc2\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pc2PW, "--replace", "--password-fd", "4", "shared/a"); code != 0 {
		t.Fatalf("pc2 update shared/a: %s", stderr)
	}

	// Dry-run previews merge without modifying repo.
	if code, _, stderr := h.run("sync", "--dir", pc2Dir, "--dry-run"); code != 0 || !strings.Contains(stderr, "would commit and merge") {
		t.Fatalf("pc2 sync --dry-run = (%d, %q)", code, stderr)
	}

	// Real sync on PC 2 resolves diverged encrypted vault in memory using TPM #2 alone and pushes.
	if code, _, stderr := h.run("sync", "--dir", pc2Dir); code != 0 {
		t.Fatalf("pc2 diverged sync: %s", stderr)
	}

	// PC 1 fast-forwards to get the merged result.
	tpm.SetProvider(pc1TPM)
	if code, _, stderr := h.run("sync", "--dir", pc1Dir); code != 0 {
		t.Fatalf("pc1 final sync: %s", stderr)
	}

	// Verify both PC 1 (TPM #1) and PC 2 (TPM #2) see identical converged state.
	for _, tc := range []struct {
		name  string
		tpm   tpm.Provider
		vault string
		dir   string
	}{
		{"pc1", pc1TPM, pc1PW, pc1Dir},
		{"pc2", pc2TPM, pc2PW, pc2Dir},
	} {
		tpm.SetProvider(tc.tpm)
		if code, out, stderr := h.run("pw", "get", "--vault", tc.vault, "pc1/entry"); code != 0 || out != "only-pc1" {
			t.Fatalf("%s pc1/entry = (%d, %q, %q)", tc.name, code, out, stderr)
		}
		if code, out, stderr := h.run("pw", "get", "--vault", tc.vault, "pc2/entry"); code != 0 || out != "only-pc2" {
			t.Fatalf("%s pc2/entry = (%d, %q, %q)", tc.name, code, out, stderr)
		}
		if code, out, stderr := h.run("pw", "get", "--vault", tc.vault, "shared/a"); code != 0 || out != "updated-on-pc2" {
			t.Fatalf("%s shared/a = (%d, %q, %q)", tc.name, code, out, stderr)
		}
		if code, out, stderr := h.run("pw", "get", "--vault", tc.vault, "shared/new"); code != 0 || out != "will-rename" {
			t.Fatalf("%s shared/new = (%d, %q, %q)", tc.name, code, out, stderr)
		}
		if code, _, _ := h.run("pw", "get", "--vault", tc.vault, "shared/drop"); code == 0 {
			t.Fatalf("%s shared/drop should be deleted", tc.name)
		}
		if code, _, _ := h.run("pw", "get", "--vault", tc.vault, "shared/old"); code == 0 {
			t.Fatalf("%s shared/old should be deleted after rename", tc.name)
		}
		// Ensure machine-local keys were never committed.
		tracked := runGitTest(t, tc.dir, "ls-files")
		for _, secretFile := range []string{"machine-l0.age.tpm", "machine-l1.age.tpm", "polkit-signer.key", "identity.txt"} {
			if strings.Contains(tracked, secretFile) {
				t.Fatalf("%s tracked sensitive file %q in git:\n%s", tc.name, secretFile, tracked)
			}
		}
	}
}
