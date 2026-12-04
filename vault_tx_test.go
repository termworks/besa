package main

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestCommitVaultPairCrashRecoveryAllSteps(t *testing.T) {
	sim := withFakeTPM(t)
	_ = sim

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
		oldMode unlockMode
		oldPass []byte
		newMode unlockMode
		newPass []byte
	}{
		{"tpm-to-passphrase", modeTPM, nil, modePassphrase, []byte("new-pass-123")},
		{"passphrase-to-tpm", modePassphrase, []byte("old-pass-123"), modeTPM, nil},
		{"tpm-to-tpm", modeTPM, nil, modeTPM, nil},
	}

	for _, tr := range transitions {
		for _, failStep := range steps {
			t.Run(tr.name+"/"+failStep, func(t *testing.T) {
				dir := t.TempDir()
				vaultPath := filepath.Join(dir, "crash.pkv")

				v, err := createTypedVault(vaultPath, kindPassword, tr.oldMode, tr.oldPass)
				if err != nil {
					t.Fatal(err)
				}
				if err := v.addPassword(passwordRecord{Name: "acct/old", Password: []byte("old-val")}, false); err != nil {
					t.Fatal(err)
				}
				v.close()

				newPlain := []byte(`{"purpose":"secy-passwords/v1","entries":[{"name":"acct/new","password":"bmV3LXZhbA==","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}]}`)
				newVaultBytes, newTPMBlob, newKey, _, err := sealNewVaultMaterial(tr.newMode, tr.newPass, newPlain)
				if err != nil {
					t.Fatal(err)
				}
				zero(newKey)

				canonical, err := canonicalVaultPath(vaultPath)
				if err != nil {
					t.Fatal(err)
				}
				lock, err := acquireVaultLock(canonical)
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
				_ = commitVaultPair(canonical, newVaultBytes, newTPMBlob)
				txFailHook = nil
				lock.release()

				// Reopening triggers recoverVaultTx and must yield either the complete old state or complete new state.
				mode, err := readVaultHeader(vaultPath)
				if err != nil {
					t.Fatalf("readVaultHeader after crash at %s: %v", failStep, err)
				}
				var pass []byte
				if mode == tr.oldMode {
					pass = tr.oldPass
				} else if mode == tr.newMode {
					pass = tr.newPass
				}
				// Try both passphrases if old and new share mode.
				reopened, err := openTypedVault(vaultPath, kindPassword, pass)
				if err != nil && tr.oldMode == tr.newMode {
					reopened, err = openTypedVault(vaultPath, kindPassword, tr.newPass)
				}
				if err != nil {
					t.Fatalf("vault failed to open after recovery from crash at %s (mode=%s): %v", failStep, mode, err)
				}
				entries, err := reopened.listPasswords()
				reopened.close()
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
