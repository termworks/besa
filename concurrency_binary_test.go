package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSubprocessVaultWriterHelper is invoked by TestSubprocessConcurrentWriters to test real OS locking.
func TestSubprocessVaultWriterHelper(t *testing.T) {
	vaultPath := os.Getenv("SECY_TEST_SUBPROC_VAULT")
	workerID := os.Getenv("SECY_TEST_SUBPROC_ID")
	if vaultPath == "" || workerID == "" {
		return
	}
	v, err := openTypedVault(vaultPath, kindPassword, []byte("subproc-pass-123"))
	if err != nil {
		t.Fatalf("worker %s open: %v", workerID, err)
	}
	defer v.close()
	for i := 0; i < 6; i++ {
		name := fmt.Sprintf("worker-%s/item-%d", workerID, i)
		if err := v.addPassword(passwordRecord{
			Name:     name,
			Password: []byte("pw-" + name),
		}, false); err != nil {
			t.Fatalf("worker %s add %s: %v", workerID, name, err)
		}
	}
}

func TestSubprocessConcurrentWritersAndLockAlias(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns subprocesses; skipped with -short")
	}
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	linkDir := filepath.Join(dir, "alias")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}

	vaultPath := filepath.Join(realDir, "vault.pkv.passwords")
	aliasPath := filepath.Join(linkDir, "vault.pkv.passwords")
	v, err := createTypedVault(vaultPath, kindPassword, modePassphrase, []byte("subproc-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	v.close()

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	paths := []string{vaultPath, aliasPath, vaultPath}
	var wg sync.WaitGroup
	errs := make(chan error, len(paths))
	for i, p := range paths {
		wg.Add(1)
		go func(id int, target string) {
			defer wg.Done()
			cmd := exec.Command(exe, "-test.run=^TestSubprocessVaultWriterHelper$")
			cmd.Env = append(os.Environ(),
				"SECY_TEST_SUBPROC_VAULT="+target,
				fmt.Sprintf("SECY_TEST_SUBPROC_ID=%d", id),
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				errs <- fmt.Errorf("worker %d failed: %v\n%s", id, err, out)
			}
		}(i, p)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	reopened, err := openTypedVault(vaultPath, kindPassword, []byte("subproc-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.close()
	entries, err := reopened.listPasswords()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 18 {
		t.Fatalf("got %d entries after 3 concurrent subprocesses (6 each), want 18", len(entries))
	}
}

func TestDaemonConcurrencyReloadDeleteAndExternalRekey(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "daemon.pkv")
	daemonVault, err := createVault(vaultPath, modePassphrase, []byte("daemon-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	defer daemonVault.close()

	auth := &authenticator{
		vault:    daemonVault,
		approver: autoApprover{},
		aaguid:   aaguid,
		logf:     func(string, ...any) {},
	}

	// External CLI imports a passkey while the daemon already holds an open vault handle.
	imported := storedCredential{
		ID:         bytes.Repeat([]byte{0x55}, 32),
		RPID:       "live.test",
		UserID:     []byte("u-live"),
		UserName:   "live-user",
		PrivateKey: testPrivateKey(t),
		CreatedAt:  time.Now().UTC(),
	}
	cliVault, err := openVault(vaultPath, []byte("daemon-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cliVault.importPasskey(imported, false); err != nil {
		t.Fatal(err)
	}
	cliVault.close()

	// Daemon must see the externally imported passkey and sign an assertion immediately.
	resp := auth.handle(append([]byte{ctapGetAssertion}, encodeGetAssertion(t, "live.test")...))
	if len(resp) == 0 || resp[0] != statusOK {
		t.Fatalf("daemon getAssertion after CLI import: status 0x%02x, want OK", resp[0])
	}

	// External CLI deletes the passkey; daemon must NOT sign from a stale snapshot.
	cliVault2, err := openVault(vaultPath, []byte("daemon-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cliVault2.remove(func(c storedCredential) bool { return c.RPID == "live.test" }); err != nil {
		t.Fatal(err)
	}
	cliVault2.close()

	resp2 := auth.handle(append([]byte{ctapGetAssertion}, encodeGetAssertion(t, "live.test")...))
	if len(resp2) == 0 || resp2[0] != statusNoCredentials {
		t.Fatalf("daemon getAssertion after CLI delete: status 0x%02x, want NO_CREDENTIALS", resp2[0])
	}

	// Re-add credential, then externally rekey to a new passphrase; daemon must discard stale key and refuse.
	cliVault3, err := openVault(vaultPath, []byte("daemon-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cliVault3.importPasskey(imported, false); err != nil {
		t.Fatal(err)
	}
	if err := cliVault3.rekey(modePassphrase, []byte("rotated-daemon-pass")); err != nil {
		t.Fatal(err)
	}
	cliVault3.close()

	resp3 := auth.handle(append([]byte{ctapGetAssertion}, encodeGetAssertion(t, "live.test")...))
	if len(resp3) == 0 || resp3[0] == statusOK {
		t.Fatalf("daemon signed assertion after external passphrase rekey (status 0x%02x)", resp3[0])
	}
	if daemonVault.key != nil {
		t.Fatal("daemon failed to discard cached key after external passphrase rekey")
	}
}

func TestBinaryCLISmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("builds binary; skipped with -short")
	}
	bin := filepath.Join(t.TempDir(), "secy")
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	build := exec.Command(goBin, "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOFLAGS=")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	for _, args := range [][]string{
		{"version"},
		{"-version"},
		{"help"},
		{"-h"},
		{"password", "--help"},
		{"passkey", "--help"},
		{"serve", "--help"},
		{"password", "export", "--help"},
		{"passkey", "import", "--help"},
	} {
		cmd := exec.Command(bin, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("secy %v failed: %v\n%s", args, err, out)
		}
	}

	// Unknown command must exit 2.
	cmd := exec.Command(bin, "no-such-cmd")
	err := cmd.Run()
	var ee *exec.ExitError
	if err == nil || !errorsAs(err, &ee) || ee.ExitCode() != 2 {
		t.Fatalf("unknown command exit = %v, want exit code 2", err)
	}

	// Legacy -list with conflicting -auto-approve must exit 2.
	cmd2 := exec.Command(bin, "-list", "-auto-approve")
	err2 := cmd2.Run()
	if err2 == nil || !errorsAs(err2, &ee) || ee.ExitCode() != 2 {
		t.Fatalf("conflicting legacy flags exit = %v, want exit code 2", err2)
	}

	// Help output mentions both symmetric groups.
	helpOut, _ := exec.Command(bin, "help").CombinedOutput()
	if !strings.Contains(string(helpOut), "secy password") || !strings.Contains(string(helpOut), "secy passkey") {
		t.Fatalf("root help missing symmetric groups:\n%s", helpOut)
	}
}

func errorsAs[T any](err error, target *T) bool {
	if err == nil {
		return false
	}
	v, ok := err.(T)
	if ok {
		*target = v
		return true
	}
	return false
}
