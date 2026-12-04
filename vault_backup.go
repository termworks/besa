package main

// Crash-safe vault/TPM commit journal, encrypted backup bundles, restore, and verified rekey.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const (
	backupFormat     = "secy-backup"
	backupVersion    = 1
	maxBackupBytes   = 32 << 20
	txJournalVersion = 1
)

// txFailHook is a test-only seam for injecting crashes at named transaction steps.
var txFailHook func(step string) error

func maybeFailTx(step string) error {
	if txFailHook != nil {
		return txFailHook(step)
	}
	return nil
}

type vaultTxJournal struct {
	Version   int    `json:"version"`
	State     string `json:"state"`
	OldExists bool   `json:"old_exists"`
	OldHasTPM bool   `json:"old_has_tpm"`
	NewHasTPM bool   `json:"new_has_tpm"`
}

func readTxJournal(canonicalVault string) (*vaultTxJournal, error) {
	raw, err := os.ReadFile(vaultTxPath(canonicalVault))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var j vaultTxJournal
	if err := decodeStrictJSON(raw, &j); err != nil {
		return nil, fmt.Errorf("corrupt transaction journal: %w", err)
	}
	if j.Version != txJournalVersion {
		return nil, fmt.Errorf("unsupported transaction journal version %d", j.Version)
	}
	return &j, nil
}

func writeTxJournal(canonicalVault string, j vaultTxJournal) error {
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return writeFileAtomic(vaultTxPath(canonicalVault), raw, 0o600)
}

func cleanupTxArtifacts(canonicalVault string) error {
	for _, p := range []string{
		vaultStagePath(canonicalVault),
		tpmStagePath(canonicalVault),
		vaultPrevPath(canonicalVault),
		tpmPrevPath(canonicalVault),
	} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return syncDir(filepath.Dir(canonicalVault))
}

func applyCommitStage(canonicalVault string, j vaultTxJournal) error {
	stageVault, err := os.ReadFile(vaultStagePath(canonicalVault))
	if err != nil {
		return fmt.Errorf("reading staged vault: %w", err)
	}
	if err := maybeFailTx("install_vault"); err != nil {
		return err
	}
	if err := writeFileAtomic(canonicalVault, stageVault, 0o600); err != nil {
		return fmt.Errorf("installing vault: %w", err)
	}
	if err := maybeFailTx("install_tpm"); err != nil {
		return err
	}
	if j.NewHasTPM {
		stageTPM, err := os.ReadFile(tpmStagePath(canonicalVault))
		if err != nil {
			return fmt.Errorf("reading staged TPM blob: %w", err)
		}
		if err := writeFileAtomic(tpmBlobPath(canonicalVault), stageTPM, 0o600); err != nil {
			return fmt.Errorf("installing TPM blob: %w", err)
		}
	} else {
		if err := os.Remove(tpmBlobPath(canonicalVault)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("removing old TPM blob: %w", err)
		}
		if err := syncDir(filepath.Dir(canonicalVault)); err != nil {
			return err
		}
	}
	if err := maybeFailTx("remove_journal"); err != nil {
		return err
	}
	if err := os.Remove(vaultTxPath(canonicalVault)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncDir(filepath.Dir(canonicalVault)); err != nil {
		return err
	}
	if err := maybeFailTx("cleanup"); err != nil {
		return err
	}
	return cleanupTxArtifacts(canonicalVault)
}

func applyRollbackPrev(canonicalVault string, j vaultTxJournal) error {
	if j.OldExists {
		prevVault, err := os.ReadFile(vaultPrevPath(canonicalVault))
		if err == nil {
			if err := writeFileAtomic(canonicalVault, prevVault, 0o600); err != nil {
				return fmt.Errorf("restoring previous vault: %w", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		if err := os.Remove(canonicalVault); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	if j.OldHasTPM {
		prevTPM, err := os.ReadFile(tpmPrevPath(canonicalVault))
		if err == nil {
			if err := writeFileAtomic(tpmBlobPath(canonicalVault), prevTPM, 0o600); err != nil {
				return fmt.Errorf("restoring previous TPM blob: %w", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		if err := os.Remove(tpmBlobPath(canonicalVault)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	if err := os.Remove(vaultTxPath(canonicalVault)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncDir(filepath.Dir(canonicalVault)); err != nil {
		return err
	}
	return cleanupTxArtifacts(canonicalVault)
}

// recoverVaultTx completes or rolls back any interrupted vault/TPM transaction.
// Caller must hold the vault lock.
func recoverVaultTx(canonicalVault string) error {
	j, err := readTxJournal(canonicalVault)
	if err != nil {
		return err
	}
	if j == nil {
		return cleanupTxArtifacts(canonicalVault)
	}
	switch j.State {
	case "committing":
		_, errVault := os.Stat(vaultStagePath(canonicalVault))
		stageOK := errVault == nil
		if stageOK && j.NewHasTPM {
			_, errTPM := os.Stat(tpmStagePath(canonicalVault))
			stageOK = errTPM == nil
		}
		if stageOK {
			return applyCommitStage(canonicalVault, *j)
		}
		return applyRollbackPrev(canonicalVault, *j)
	case "prepared", "rolling_back":
		return applyRollbackPrev(canonicalVault, *j)
	default:
		return fmt.Errorf("unknown transaction journal state %q", j.State)
	}
}

// commitVaultPair atomically installs a vault file and its optional TPM blob with crash recovery.
// Caller must hold the vault lock.
func commitVaultPair(canonicalVault string, newVaultBytes, newTPMBlob []byte) error {
	if err := recoverVaultTx(canonicalVault); err != nil {
		return fmt.Errorf("recovering prior transaction: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(canonicalVault), 0o700); err != nil {
		return err
	}

	var oldVaultBytes, oldTPMBlob []byte
	oldExists := false
	if raw, err := os.ReadFile(canonicalVault); err == nil {
		oldVaultBytes = raw
		oldExists = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	oldHasTPM := false
	if raw, err := os.ReadFile(tpmBlobPath(canonicalVault)); err == nil {
		oldTPMBlob = raw
		oldHasTPM = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	newHasTPM := len(newTPMBlob) > 0

	if err := maybeFailTx("stage_vault"); err != nil {
		return err
	}
	if err := writeFileAtomic(vaultStagePath(canonicalVault), newVaultBytes, 0o600); err != nil {
		return fmt.Errorf("staging vault: %w", err)
	}
	if newHasTPM {
		if err := maybeFailTx("stage_tpm"); err != nil {
			return err
		}
		if err := writeFileAtomic(tpmStagePath(canonicalVault), newTPMBlob, 0o600); err != nil {
			return fmt.Errorf("staging TPM blob: %w", err)
		}
	}

	if oldExists {
		if err := maybeFailTx("save_prev_vault"); err != nil {
			return err
		}
		if err := writeFileAtomic(vaultPrevPath(canonicalVault), oldVaultBytes, 0o600); err != nil {
			return fmt.Errorf("saving rollback vault: %w", err)
		}
	}
	if oldHasTPM {
		if err := maybeFailTx("save_prev_tpm"); err != nil {
			return err
		}
		if err := writeFileAtomic(tpmPrevPath(canonicalVault), oldTPMBlob, 0o600); err != nil {
			return fmt.Errorf("saving rollback TPM blob: %w", err)
		}
	}

	j := vaultTxJournal{
		Version:   txJournalVersion,
		State:     "prepared",
		OldExists: oldExists,
		OldHasTPM: oldHasTPM,
		NewHasTPM: newHasTPM,
	}
	if err := maybeFailTx("write_journal_prepared"); err != nil {
		return err
	}
	if err := writeTxJournal(canonicalVault, j); err != nil {
		return fmt.Errorf("writing prepared journal: %w", err)
	}

	j.State = "committing"
	if err := maybeFailTx("write_journal_committing"); err != nil {
		return err
	}
	if err := writeTxJournal(canonicalVault, j); err != nil {
		return fmt.Errorf("writing committing journal: %w", err)
	}

	return applyCommitStage(canonicalVault, j)
}

type vaultBackupBundle struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	Kind       string `json:"kind"`
	UnlockMode string `json:"unlock_mode"`
	CreatedAt  string `json:"created_at"`
	VaultB64   string `json:"vault_b64"`
	TPMBlobB64 string `json:"tpm_blob_b64,omitempty"`
}

type decodedBackup struct {
	Kind       vaultKind
	Mode       unlockMode
	VaultBytes []byte
	TPMBlob    []byte
}

func buildVaultBackupBytes(kind vaultKind, mode unlockMode, vaultBytes, tpmBlob []byte) ([]byte, error) {
	if mode.needsTPM() && len(tpmBlob) == 0 {
		return nil, errors.New("TPM-bound vault backup requires the sealed TPM blob")
	}
	if !mode.needsTPM() && len(tpmBlob) != 0 {
		return nil, errors.New("passphrase-only vault should not carry a TPM blob")
	}
	bundle := vaultBackupBundle{
		Format:     backupFormat,
		Version:    backupVersion,
		Kind:       string(kind),
		UnlockMode: mode.String(),
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		VaultB64:   base64.StdEncoding.EncodeToString(vaultBytes),
	}
	if len(tpmBlob) > 0 {
		bundle.TPMBlobB64 = base64.StdEncoding.EncodeToString(tpmBlob)
	}
	out, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func parseVaultBackupBytes(raw []byte, expectedKind vaultKind) (*decodedBackup, error) {
	if len(raw) == 0 {
		return nil, errors.New("backup input is empty")
	}
	if len(raw) > maxBackupBytes {
		return nil, fmt.Errorf("backup exceeds maximum size of %d bytes", maxBackupBytes)
	}
	var bundle vaultBackupBundle
	if err := decodeStrictJSON(raw, &bundle); err != nil {
		return nil, fmt.Errorf("invalid backup bundle: %w", err)
	}
	if bundle.Format != backupFormat {
		return nil, fmt.Errorf("unexpected backup format %q (want %q)", bundle.Format, backupFormat)
	}
	if bundle.Version != backupVersion {
		return nil, fmt.Errorf("unsupported backup version %d", bundle.Version)
	}
	kind := vaultKind(bundle.Kind)
	if kind != kindPasskey && kind != kindPassword {
		return nil, fmt.Errorf("unknown backup credential kind %q", bundle.Kind)
	}
	if expectedKind != "" && kind != expectedKind {
		return nil, fmt.Errorf("backup holds %s credentials, not %s", kind, expectedKind)
	}
	mode, err := parseUnlockMode(bundle.UnlockMode)
	if err != nil {
		return nil, fmt.Errorf("invalid backup unlock mode: %w", err)
	}
	vaultBytes, err := base64.StdEncoding.DecodeString(bundle.VaultB64)
	if err != nil || len(vaultBytes) == 0 {
		return nil, errors.New("backup vault data is invalid or empty")
	}
	var tpmBlob []byte
	if bundle.TPMBlobB64 != "" {
		tpmBlob, err = base64.StdEncoding.DecodeString(bundle.TPMBlobB64)
		if err != nil || len(tpmBlob) == 0 {
			return nil, errors.New("backup TPM blob data is invalid")
		}
	}
	if mode.needsTPM() && len(tpmBlob) == 0 {
		return nil, errors.New("TPM backup is missing its sealed TPM blob")
	}
	if !mode.needsTPM() && len(tpmBlob) != 0 {
		return nil, errors.New("passphrase-only backup unexpectedly includes a TPM blob")
	}
	hdrMode, err := parseVaultHeaderBytes(vaultBytes)
	if err != nil {
		return nil, fmt.Errorf("backup vault header is invalid: %w", err)
	}
	if hdrMode != mode {
		return nil, fmt.Errorf("backup metadata mode (%s) does not match vault header (%s)", mode, hdrMode)
	}
	return &decodedBackup{
		Kind:       kind,
		Mode:       mode,
		VaultBytes: vaultBytes,
		TPMBlob:    tpmBlob,
	}, nil
}

// defaultBackupPath returns a unique timestamped backup path beside vaultPath.
func defaultBackupPath(vaultPath string) string {
	return fmt.Sprintf("%s.bak-%s.backup", vaultPath, time.Now().UTC().Format("20060102-150405.000"))
}

// writeBackupFromLiveLocked reads the live vault and optional TPM blob and writes a verified backup file.
// Caller must hold the vault lock and have already recovered any pending transaction.
func writeBackupFromLiveLocked(canonicalVault string, kind vaultKind, outPath string, protectedVaults ...string) (string, error) {
	vaultBytes, err := os.ReadFile(canonicalVault)
	if err != nil {
		return "", fmt.Errorf("reading live vault for backup: %w", err)
	}
	mode, err := parseVaultHeaderBytes(vaultBytes)
	if err != nil {
		return "", err
	}
	var tpmBlob []byte
	if mode.needsTPM() {
		tpmBlob, err = os.ReadFile(tpmBlobPath(canonicalVault))
		if err != nil {
			return "", fmt.Errorf("reading TPM blob for backup: %w", err)
		}
	}
	data, err := buildVaultBackupBytes(kind, mode, vaultBytes, tpmBlob)
	if err != nil {
		return "", err
	}
	if outPath == "" {
		outPath = defaultBackupPath(canonicalVault)
	}
	allProtected := append([]string{canonicalVault}, protectedVaults...)
	if err := writePrivateNewFile(outPath, data, allProtected...); err != nil {
		return "", err
	}
	return outPath, nil
}

// decodeStrictJSON decodes exactly one JSON object/value with no unknown fields or trailing data.
func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing data after JSON value")
	}
	return nil
}
