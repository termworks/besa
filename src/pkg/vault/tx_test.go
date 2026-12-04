package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/termworks/besa/src/pkg/harden"
	"github.com/termworks/besa/src/pkg/tpm"
)

type fakeTPM struct {
	mu  sync.Mutex
	key []byte
}

func withFakeTPM(t *testing.T) {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tpm.SetProvider(&fakeTPM{key: k}))
}

func (f *fakeTPM) Available() error { return nil }

func (f *fakeTPM) Seal(secret []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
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

func (f *fakeTPM) Unseal(blob []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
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

func TestCommitVaultPairCrashRecoveryAllSteps(t *testing.T) {
	withFakeTPM(t)

	steps := []string{
		"stage_vault",
		"stage_tpm",
		"save_prev_vault",
		"save_prev_tpm",
		"write_journal_prepared",
		"write_journal_committing",
		"install_vault",
		"install_tpm",
		"remove_journal",
		"cleanup",
	}

	transitions := []struct {
		name    string
		oldMode UnlockMode
		oldPass []byte
		newMode UnlockMode
		newPass []byte
	}{
		{"tpm-to-passphrase", ModeTPM, nil, ModePassphrase, []byte("new-pass-123")},
		{"passphrase-to-tpm", ModePassphrase, []byte("old-pass-123"), ModeTPM, nil},
		{"tpm-to-tpm", ModeTPM, nil, ModeTPM, nil},
	}

	for _, tr := range transitions {
		for _, failStep := range steps {
			t.Run(tr.name+"/"+failStep, func(t *testing.T) {
				dir := t.TempDir()
				vaultPath := filepath.Join(dir, "crash.pkv")

				v, err := CreateTyped(vaultPath, KindPassword, tr.oldMode, tr.oldPass)
				if err != nil {
					t.Fatal(err)
				}
				if err := v.AddPassword(PasswordRecord{Name: "acct/old", Password: []byte("old-val")}, false); err != nil {
					t.Fatal(err)
				}
				v.Close()

				newPlain := []byte(`{"purpose":"besa-passwords/v1","entries":[{"name":"acct/new","password":"bmV3LXZhbA==","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}]}`)
				newVaultBytes, newTPMBlob, newKey, _, err := SealNewMaterial(tr.newMode, tr.newPass, newPlain)
				if err != nil {
					t.Fatal(err)
				}
				harden.Zero(newKey)

				canonical, err := CanonicalPath(vaultPath)
				if err != nil {
					t.Fatal(err)
				}
				lock, err := AcquireLock(canonical)
				if err != nil {
					t.Fatal(err)
				}

				injected := errors.New("injected crash at " + failStep)
				txFailHook = func(step string) error {
					if step == failStep {
						return injected
					}
					return nil
				}
				_ = CommitPair(canonical, newVaultBytes, newTPMBlob)
				txFailHook = nil
				lock.Release()

				mode, err := ReadHeader(vaultPath)
				if err != nil {
					t.Fatalf("ReadHeader after crash at %s: %v", failStep, err)
				}
				var pass []byte
				if mode == tr.oldMode {
					pass = tr.oldPass
				} else if mode == tr.newMode {
					pass = tr.newPass
				}
				reopened, err := OpenTyped(vaultPath, KindPassword, pass)
				if err != nil && tr.oldMode == tr.newMode {
					reopened, err = OpenTyped(vaultPath, KindPassword, tr.newPass)
				}
				if err != nil {
					t.Fatalf("vault failed to open after recovery from crash at %s (mode=%s): %v", failStep, mode, err)
				}
				entries, err := reopened.ListPasswords()
				reopened.Close()
				if err != nil || len(entries) != 1 {
					t.Fatalf("corrupt entries after crash at %s: %+v err=%v", failStep, entries, err)
				}
				isOld := mode == tr.oldMode && entries[0].Name == "acct/old" && string(entries[0].Password) == "old-val"
				isNew := mode == tr.newMode && entries[0].Name == "acct/new" && string(entries[0].Password) == "new-val"
				if !isOld && !isNew {
					t.Fatalf("recovered state is neither valid old nor valid new after crash at %s: mode=%s entry=%+v", failStep, mode, entries[0])
				}
			})
		}
	}
}
