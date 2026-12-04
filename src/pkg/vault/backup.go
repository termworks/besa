package vault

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
	backupFormat       = "besa-backup"
	legacyBackupFormat = "secy-backup"
	backupVersion      = 1
	MaxBackupBytes     = 32 << 20
	txJournalVersion   = 1
)

var txFailHook func(step string) error

func maybeFailTx(step string) error {
	if txFailHook != nil {
		return txFailHook(step)
	}
	return nil
}

type txJournal struct {
	Version   int    `json:"version"`
	State     string `json:"state"`
	OldExists bool   `json:"old_exists"`
	OldHasTPM bool   `json:"old_has_tpm"`
	NewHasTPM bool   `json:"new_has_tpm"`
}

func readTxJournal(canonicalVault string) (*txJournal, error) {
	raw, err := os.ReadFile(TxPath(canonicalVault))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var j txJournal
	if err := DecodeStrictJSON(raw, &j); err != nil {
		return nil, fmt.Errorf("corrupt transaction journal: %w", err)
	}
	if j.Version != txJournalVersion {
		return nil, fmt.Errorf("unsupported transaction journal version %d", j.Version)
	}
	return &j, nil
}

func writeTxJournal(canonicalVault string, j txJournal) error {
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return WriteFileAtomic(TxPath(canonicalVault), raw, 0o600)
}

func cleanupTxArtifacts(canonicalVault string) error {
	for _, p := range []string{
		stagePath(canonicalVault),
		tpmStagePath(canonicalVault),
		prevPath(canonicalVault),
		tpmPrevPath(canonicalVault),
	} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return syncDir(filepath.Dir(canonicalVault))
}

func applyCommitStage(canonicalVault string, j txJournal) error {
	stageVault, err := os.ReadFile(stagePath(canonicalVault))
	if err != nil {
		return fmt.Errorf("reading staged vault: %w", err)
	}
	if err := maybeFailTx("install_vault"); err != nil {
		return err
	}
	if err := WriteFileAtomic(canonicalVault, stageVault, 0o600); err != nil {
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
		if err := WriteFileAtomic(TPMBlobPath(canonicalVault), stageTPM, 0o600); err != nil {
			return fmt.Errorf("installing TPM blob: %w", err)
		}
	} else {
		if err := os.Remove(TPMBlobPath(canonicalVault)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("removing old TPM blob: %w", err)
		}
		if err := syncDir(filepath.Dir(canonicalVault)); err != nil {
			return err
		}
	}
	if err := maybeFailTx("remove_journal"); err != nil {
		return err
	}
	if err := os.Remove(TxPath(canonicalVault)); err != nil && !errors.Is(err, os.ErrNotExist) {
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

func applyRollbackPrev(canonicalVault string, j txJournal) error {
	if j.OldExists {
		prevVault, err := os.ReadFile(prevPath(canonicalVault))
		if err == nil {
			if err := WriteFileAtomic(canonicalVault, prevVault, 0o600); err != nil {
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
			if err := WriteFileAtomic(TPMBlobPath(canonicalVault), prevTPM, 0o600); err != nil {
				return fmt.Errorf("restoring previous TPM blob: %w", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		if err := os.Remove(TPMBlobPath(canonicalVault)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	if err := os.Remove(TxPath(canonicalVault)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncDir(filepath.Dir(canonicalVault)); err != nil {
		return err
	}
	return cleanupTxArtifacts(canonicalVault)
}

// RecoverTx completes or rolls back any interrupted vault/TPM commit under lock.
func RecoverTx(canonicalVault string) error {
	j, err := readTxJournal(canonicalVault)
	if err != nil {
		return err
	}
	if j == nil {
		return cleanupTxArtifacts(canonicalVault)
	}
	switch j.State {
	case "committing":
		_, errVault := os.Stat(stagePath(canonicalVault))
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

// CommitPair atomically installs a vault file and optional TPM blob with crash recovery.
func CommitPair(canonicalVault string, newVaultBytes, newTPMBlob []byte) error {
	if err := RecoverTx(canonicalVault); err != nil {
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
	if raw, err := os.ReadFile(TPMBlobPath(canonicalVault)); err == nil {
		oldTPMBlob = raw
		oldHasTPM = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	newHasTPM := len(newTPMBlob) > 0

	if err := maybeFailTx("stage_vault"); err != nil {
		return err
	}
	if err := WriteFileAtomic(stagePath(canonicalVault), newVaultBytes, 0o600); err != nil {
		return fmt.Errorf("staging vault: %w", err)
	}
	if newHasTPM {
		if err := maybeFailTx("stage_tpm"); err != nil {
			return err
		}
		if err := WriteFileAtomic(tpmStagePath(canonicalVault), newTPMBlob, 0o600); err != nil {
			return fmt.Errorf("staging TPM blob: %w", err)
		}
	}

	if oldExists {
		if err := maybeFailTx("save_prev_vault"); err != nil {
			return err
		}
		if err := WriteFileAtomic(prevPath(canonicalVault), oldVaultBytes, 0o600); err != nil {
			return fmt.Errorf("saving rollback vault: %w", err)
		}
	}
	if oldHasTPM {
		if err := maybeFailTx("save_prev_tpm"); err != nil {
			return err
		}
		if err := WriteFileAtomic(tpmPrevPath(canonicalVault), oldTPMBlob, 0o600); err != nil {
			return fmt.Errorf("saving rollback TPM blob: %w", err)
		}
	}

	j := txJournal{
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

type backupBundle struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	Kind       string `json:"kind"`
	UnlockMode string `json:"unlock_mode"`
	CreatedAt  string `json:"created_at"`
	VaultB64   string `json:"vault_b64"`
	TPMBlobB64 string `json:"tpm_blob_b64,omitempty"`
}

// DecodedBackup holds validated components unpacked from a backup bundle.
type DecodedBackup struct {
	Kind       Kind
	Mode       UnlockMode
	VaultBytes []byte
	TPMBlob    []byte
}

// BuildBackupBytes encodes encrypted vault bytes and optional TPM blob into a backup bundle.
func BuildBackupBytes(kind Kind, mode UnlockMode, vaultBytes, tpmBlob []byte) ([]byte, error) {
	if mode.NeedsTPM() && len(tpmBlob) == 0 {
		return nil, errors.New("TPM-bound vault backup requires the sealed TPM blob")
	}
	if !mode.NeedsTPM() && len(tpmBlob) != 0 {
		return nil, errors.New("passphrase-only vault should not carry a TPM blob")
	}
	bundle := backupBundle{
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

// ParseBackupBytes validates and decodes a versioned vault backup bundle.
func ParseBackupBytes(raw []byte, expectedKind Kind) (*DecodedBackup, error) {
	if len(raw) == 0 {
		return nil, errors.New("backup input is empty")
	}
	if len(raw) > MaxBackupBytes {
		return nil, fmt.Errorf("backup exceeds maximum size of %d bytes", MaxBackupBytes)
	}
	var bundle backupBundle
	if err := DecodeStrictJSON(raw, &bundle); err != nil {
		return nil, fmt.Errorf("invalid backup bundle: %w", err)
	}
	if bundle.Format != backupFormat && bundle.Format != legacyBackupFormat {
		return nil, fmt.Errorf("unexpected backup format %q (want %q)", bundle.Format, backupFormat)
	}
	if bundle.Version != backupVersion {
		return nil, fmt.Errorf("unsupported backup version %d", bundle.Version)
	}
	kind := Kind(bundle.Kind)
	if kind != KindPasskey && kind != KindPassword {
		return nil, fmt.Errorf("unknown backup credential kind %q", bundle.Kind)
	}
	if expectedKind != "" && kind != expectedKind {
		return nil, fmt.Errorf("backup holds %s credentials, not %s", kind, expectedKind)
	}
	mode, err := ParseUnlockMode(bundle.UnlockMode)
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
	if mode.NeedsTPM() && len(tpmBlob) == 0 {
		return nil, errors.New("TPM backup is missing its sealed TPM blob")
	}
	if !mode.NeedsTPM() && len(tpmBlob) != 0 {
		return nil, errors.New("passphrase-only backup unexpectedly includes a TPM blob")
	}
	hdrMode, err := ParseHeaderBytes(vaultBytes)
	if err != nil {
		return nil, fmt.Errorf("backup vault header is invalid: %w", err)
	}
	if hdrMode != mode {
		return nil, fmt.Errorf("backup metadata mode (%s) does not match vault header (%s)", mode, hdrMode)
	}
	return &DecodedBackup{
		Kind:       kind,
		Mode:       mode,
		VaultBytes: vaultBytes,
		TPMBlob:    tpmBlob,
	}, nil
}

func defaultBackupPath(vaultPath string) string {
	return fmt.Sprintf("%s.bak-%s.backup", vaultPath, time.Now().UTC().Format("20060102-150405.000"))
}

// WriteBackupFromLiveLocked snapshots the live vault and TPM blob into a private backup file.
func WriteBackupFromLiveLocked(canonicalVault string, kind Kind, outPath string, protectedVaults ...string) (string, error) {
	vaultBytes, err := os.ReadFile(canonicalVault)
	if err != nil {
		return "", fmt.Errorf("reading live vault for backup: %w", err)
	}
	mode, err := ParseHeaderBytes(vaultBytes)
	if err != nil {
		return "", err
	}
	var tpmBlob []byte
	if mode.NeedsTPM() {
		tpmBlob, err = os.ReadFile(TPMBlobPath(canonicalVault))
		if err != nil {
			return "", fmt.Errorf("reading TPM blob for backup: %w", err)
		}
	}
	data, err := BuildBackupBytes(kind, mode, vaultBytes, tpmBlob)
	if err != nil {
		return "", err
	}
	if outPath == "" {
		outPath = defaultBackupPath(canonicalVault)
	}
	allProtected := append([]string{canonicalVault}, protectedVaults...)
	if err := WritePrivateNewFile(outPath, data, allProtected...); err != nil {
		return "", err
	}
	return outPath, nil
}

// DecodeStrictJSON decodes one JSON value with no unknown fields or trailing data.
func DecodeStrictJSON(raw []byte, dst any) error {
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
