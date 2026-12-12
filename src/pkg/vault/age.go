package vault

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/termworks/besa/src/pkg/agevault"
	"github.com/termworks/besa/src/pkg/harden"
	"github.com/termworks/besa/src/pkg/tpm"
)

// AgeCreateOptions configures creation of a multi-recipient PQ age vault.
type AgeCreateOptions struct {
	ExtraRecipients []RecipientRecord
	PCRs            []int
	HostLabel       string
	SkipTPM         bool
}

// CreateAge creates a new multi-recipient post-quantum age vault at path.
func CreateAge(path string, kind Kind, opts AgeCreateOptions) (*Vault, error) {
	canonical, err := CanonicalPath(path)
	if err != nil {
		return nil, err
	}
	lock, err := AcquireLock(canonical)
	if err != nil {
		return nil, err
	}
	defer lock.Release()
	if err := RecoverTx(canonical); err != nil {
		return nil, err
	}
	if _, err := os.Stat(canonical); err == nil {
		return nil, fmt.Errorf("vault already exists at %s", canonical)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	dir := filepath.Dir(canonical)
	now := time.Now().UTC()
	var (
		recs []RecipientRecord
		ids  []age.Identity
	)

	if !opts.SkipTPM {
		if err := tpm.Available(); err != nil {
			return nil, err
		}
		l0, l1, err := agevault.EnsureMachineIdentities(dir, opts.HostLabel, opts.PCRs)
		if err != nil {
			return nil, err
		}
		l0ID, err := l0.Unseal(tpm.UnsealAuth{})
		if err != nil {
			return nil, fmt.Errorf("unsealing local TPM age identity: %w", err)
		}
		ids = append(ids, l0ID)
		recs = append(recs,
			RecipientRecord{Label: l0.Label, Role: agevault.RoleTPML0, Recipient: l0.Recipient, PCRs: l0.PCRs, AddedAt: now},
			RecipientRecord{Label: l1.Label, Role: agevault.RoleTPML1, Recipient: l1.Recipient, PCRs: l1.PCRs, AddedAt: now},
		)
	}

	for _, er := range opts.ExtraRecipients {
		if _, _, err := agevault.ParseRecipient(er.Recipient); err != nil {
			return nil, err
		}
		if er.Role == "" {
			er.Role = agevault.RoleYubiKey
		}
		if er.Label == "" {
			er.Label = er.Role
		}
		if er.AddedAt.IsZero() {
			er.AddedAt = now
		}
		recs = append(recs, er)
	}

	v := &Vault{
		path:   canonical,
		kind:   kind,
		mode:   ModeAge,
		ageIDs: ids,
		ageDir: dir,
	}
	if kind == KindPassword {
		v.passwords = passwordVaultContents{
			Purpose:    passwordVaultPurpose,
			Recipients: recs,
			Entries:    []PasswordRecord{},
		}
	} else {
		v.contents = vaultContents{
			Recipients:  recs,
			Credentials: []StoredCredential{},
		}
	}

	if len(v.outerRecipientStringsLocked()) == 0 {
		return nil, errors.New("age vault requires at least one outer recipient (TPM or --recipient)")
	}
	plain, err := v.marshalPayloadLocked()
	if err != nil {
		return nil, err
	}
	defer harden.Zero(plain)

	out, err := agevault.Encrypt(plain, v.outerRecipientStringsLocked())
	if err != nil {
		return nil, err
	}
	if err := CommitPair(canonical, out, nil); err != nil {
		return nil, err
	}
	return v, nil
}

// OpenAge opens an existing ModeAge vault using local TPM L0 identity and/or extra identities.
func OpenAge(path string, kind Kind, extraIDs []age.Identity) (*Vault, error) {
	canonical, err := CanonicalPath(path)
	if err != nil {
		return nil, err
	}
	lock, err := AcquireLock(canonical)
	if err != nil {
		return nil, err
	}
	defer lock.Release()
	if err := RecoverTx(canonical); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(canonical)
	if err != nil {
		return nil, err
	}
	if !agevault.IsAgeFile(raw) {
		return nil, errors.New("not an age-encrypted vault")
	}

	dir := filepath.Dir(canonical)
	ids := collectOuterIdentities(dir, extraIDs)
	if len(ids) == 0 {
		return nil, errors.New("no age identities available (enroll this machine with `enroll` or pass --identity)")
	}
	plain, err := agevault.Decrypt(raw, ids...)
	if err != nil {
		return nil, fmt.Errorf("unlocking age vault (enroll this PC with `enroll` or pass --identity): %w", err)
	}
	defer harden.Zero(plain)

	vc, pc, err := decodeTypedPayload(plain, kind)
	if err != nil {
		return nil, err
	}
	return &Vault{
		path:      canonical,
		kind:      kind,
		mode:      ModeAge,
		ageIDs:    ids,
		ageDir:    dir,
		contents:  vc,
		passwords: pc,
	}, nil
}

func collectOuterIdentities(dir string, extraIDs []age.Identity) []age.Identity {
	var ids []age.Identity
	l0Path := agevault.MachineIdentityPath(dir, agevault.RoleTPML0)
	if sealed, err := agevault.LoadSealedIdentity(l0Path); err == nil {
		if id, uErr := sealed.Unseal(tpm.UnsealAuth{}); uErr == nil {
			ids = append(ids, id)
		}
	}
	ids = append(ids, extraIDs...)
	return ids
}

func (v *Vault) refreshAgeFromDiskLocked(raw []byte) error {
	if v.mode != ModeAge {
		return ErrVaultRekeyed
	}
	if len(v.ageIDs) == 0 {
		v.ageIDs = collectOuterIdentities(v.ageDir, nil)
	}
	if len(v.ageIDs) == 0 {
		return ErrVaultRekeyed
	}
	plain, err := agevault.Decrypt(raw, v.ageIDs...)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrVaultRekeyed, err)
	}
	defer harden.Zero(plain)

	vc, pc, err := decodeTypedPayload(plain, v.kind)
	if err != nil {
		return err
	}
	v.contents = vc
	v.passwords = pc
	return nil
}

func (v *Vault) recipientsSliceLocked() []RecipientRecord {
	if v.kind == KindPassword {
		return v.passwords.Recipients
	}
	return v.contents.Recipients
}

func (v *Vault) setRecipientsSliceLocked(recs []RecipientRecord) {
	if v.kind == KindPassword {
		v.passwords.Recipients = recs
	} else {
		v.contents.Recipients = recs
	}
}

func (v *Vault) outerRecipientStringsLocked() []string {
	var out []string
	for _, r := range v.recipientsSliceLocked() {
		if r.Role == agevault.RoleTPML0 || r.Role == agevault.RoleYubiKey || r.Role == agevault.RoleRecovery {
			out = append(out, r.Recipient)
		}
	}
	return out
}

func (v *Vault) level1RecipientStringsLocked() []string {
	var out []string
	for _, r := range v.recipientsSliceLocked() {
		if r.Role == agevault.RoleTPML1 || r.Role == agevault.RoleYubiKey || r.Role == agevault.RoleRecovery {
			out = append(out, r.Recipient)
		}
	}
	return out
}

func (v *Vault) level2RecoveryRecipientStringsLocked() []string {
	var out []string
	for _, r := range v.recipientsSliceLocked() {
		if r.Role == agevault.RoleYubiKey || r.Role == agevault.RoleRecovery {
			out = append(out, r.Recipient)
		}
	}
	return out
}

func (v *Vault) level3RecipientStringsLocked() []string {
	var out []string
	for _, r := range v.recipientsSliceLocked() {
		if r.Role == agevault.RoleYubiKey {
			out = append(out, r.Recipient)
		}
	}
	return out
}

// Recipients returns a copy of all age recipients configured on this vault.
func (v *Vault) Recipients() ([]RecipientRecord, error) {
	var out []RecipientRecord
	err := v.WithExclusiveTx(func() error {
		recs := v.recipientsSliceLocked()
		out = make([]RecipientRecord, len(recs))
		copy(out, recs)
		return nil
	})
	return out, err
}

func (v *Vault) sealLevel1Locked(plain []byte) ([]byte, error) {
	recs := v.level1RecipientStringsLocked()
	if len(recs) == 0 {
		return nil, errors.New("no level-1 (PolicySigned TPM or YubiKey) recipients configured on vault")
	}
	return agevault.Encrypt(plain, recs)
}

func (v *Vault) unsealLevel1Locked(locked []byte, extraIDs []age.Identity) ([]byte, error) {
	var ids []age.Identity
	l1Path := agevault.MachineIdentityPath(v.ageDir, agevault.RoleTPML1)
	if sealed, err := agevault.LoadSealedIdentity(l1Path); err == nil {
		if signer, sErr := agevault.LoadPolkitSigner(v.ageDir); sErr == nil {
			if id, uErr := sealed.Unseal(tpm.UnsealAuth{Signer: signer}); uErr == nil {
				ids = append(ids, id)
			}
		}
	}
	ids = append(ids, extraIDs...)
	ids = append(ids, v.ageIDs...)
	if len(ids) == 0 {
		return nil, errors.New("level-1 secret requires PolicySigned TPM unseal or YubiKey identity")
	}
	return agevault.Decrypt(locked, ids...)
}

func (v *Vault) sealLevel2RecoveryLocked(plain []byte) ([]byte, error) {
	if v.mode != ModeAge {
		return nil, nil
	}
	recs := v.level2RecoveryRecipientStringsLocked()
	if len(recs) == 0 {
		return nil, nil
	}
	return agevault.Encrypt(plain, recs)
}

func (v *Vault) unsealLevel2RecoveryLocked(recovery []byte, extraIDs []age.Identity) ([]byte, error) {
	if len(recovery) == 0 {
		return nil, errors.New("level-2 entry has no YubiKey/recovery ciphertext")
	}
	if len(extraIDs) == 0 {
		return nil, errors.New("level-2 recovery requires your YubiKey/recovery identity (pass --identity or set BESA_AGE_IDENTITY)")
	}
	return agevault.Decrypt(recovery, extraIDs...)
}

func (v *Vault) sealLevel3Locked(plain []byte) ([]byte, error) {
	recs := v.level3RecipientStringsLocked()
	if len(recs) == 0 {
		return nil, errors.New("level-3 (YubiKey-only) entries require at least one yubikey recipient (add via `recipients add`)")
	}
	return agevault.Encrypt(plain, recs)
}

func (v *Vault) unsealLevel3Locked(locked []byte, extraIDs []age.Identity) ([]byte, error) {
	var ids []age.Identity
	ids = append(ids, extraIDs...)
	if len(ids) == 0 {
		return nil, errors.New("level-3 secret requires your YubiKey identity (pass --identity or set BESA_AGE_IDENTITY)")
	}
	return agevault.Decrypt(locked, ids...)
}

// SealLevel1Secret encrypts a level-1 entry secret to L1 PolicySigned TPM + YubiKey recipients.
func (v *Vault) SealLevel1Secret(plain []byte) ([]byte, error) {
	var out []byte
	err := v.WithExclusiveTx(func() error {
		if v.mode != ModeAge {
			return errors.New("byte-level level-1 encryption requires an age vault")
		}
		var sErr error
		out, sErr = v.sealLevel1Locked(plain)
		return sErr
	})
	return out, err
}

// UnsealLevel1Secret decrypts a level-1 LockedSecret using PolicySigned TPM (or YubiKey fallback).
func (v *Vault) UnsealLevel1Secret(locked []byte, extraIDs []age.Identity) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.unsealLevel1Locked(locked, extraIDs)
}

// SealLevel2Recovery encrypts a level-2 recovery copy to YubiKey/recovery recipients only (no TPM).
func (v *Vault) SealLevel2Recovery(plain []byte) ([]byte, error) {
	var out []byte
	err := v.WithExclusiveTx(func() error {
		var sErr error
		out, sErr = v.sealLevel2RecoveryLocked(plain)
		return sErr
	})
	return out, err
}

// UnsealLevel2Recovery decrypts a level-2 RecoverySecret using YubiKey/recovery identity only.
func (v *Vault) UnsealLevel2Recovery(recovery []byte, extraIDs []age.Identity) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.unsealLevel2RecoveryLocked(recovery, extraIDs)
}

// SealLevel3Secret encrypts a level-3 entry secret ONLY to YubiKey recipient(s) (no TPM).
func (v *Vault) SealLevel3Secret(plain []byte) ([]byte, error) {
	var out []byte
	err := v.WithExclusiveTx(func() error {
		if v.mode != ModeAge {
			return errors.New("level-3 (YubiKey-only) entries require an age vault (`--unlock age` or `rekey age`)")
		}
		var sErr error
		out, sErr = v.sealLevel3Locked(plain)
		return sErr
	})
	return out, err
}

// UnsealLevel3Secret decrypts a level-3 LockedSecret using YubiKey identity only.
func (v *Vault) UnsealLevel3Secret(locked []byte, yubikeyIDs []age.Identity) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.unsealLevel3Locked(locked, yubikeyIDs)
}

func (v *Vault) reencryptLevel1EntriesLocked(extraIDs []age.Identity) error {
	if v.kind == KindPassword {
		for i := range v.passwords.Entries {
			e := &v.passwords.Entries[i]
			if e.Level != LevelTPMPAM {
				continue
			}
			var plain []byte
			if len(e.LockedSecret) > 0 {
				var err error
				plain, err = v.unsealLevel1Locked(e.LockedSecret, extraIDs)
				if err != nil {
					return fmt.Errorf("re-encrypting level-1 password %q: %w", e.Name, err)
				}
			} else {
				plain = append([]byte(nil), e.Password...)
			}
			locked, err := v.sealLevel1Locked(plain)
			harden.Zero(plain)
			if err != nil {
				return fmt.Errorf("sealing level-1 password %q: %w", e.Name, err)
			}
			harden.Zero(e.Password)
			e.Password = nil
			e.LockedSecret = locked
		}
		return nil
	}

	for i := range v.contents.Credentials {
		c := &v.contents.Credentials[i]
		if c.Level != LevelTPMPAM {
			continue
		}
		var plain []byte
		if len(c.LockedSecret) > 0 {
			var err error
			plain, err = v.unsealLevel1Locked(c.LockedSecret, extraIDs)
			if err != nil {
				return fmt.Errorf("re-encrypting level-1 passkey %s: %w", c.RPID, err)
			}
		} else {
			plain = append([]byte(nil), c.PrivateKey...)
		}
		locked, err := v.sealLevel1Locked(plain)
		harden.Zero(plain)
		if err != nil {
			return fmt.Errorf("sealing level-1 passkey %s: %w", c.RPID, err)
		}
		harden.Zero(c.PrivateKey)
		c.PrivateKey = nil
		c.LockedSecret = locked
	}
	return nil
}

func (v *Vault) reencryptLevel2RecoveryLocked(extraIDs []age.Identity) error {
	if len(v.level2RecoveryRecipientStringsLocked()) == 0 {
		return nil
	}
	if v.kind == KindPassword {
		for i := range v.passwords.Entries {
			e := &v.passwords.Entries[i]
			if e.Level != LevelTPMPAMPhrase || len(e.RecoverySecret) == 0 {
				continue
			}
			plain, err := v.unsealLevel2RecoveryLocked(e.RecoverySecret, extraIDs)
			if err != nil {
				return fmt.Errorf("re-encrypting level-2 recovery for password %q: %w", e.Name, err)
			}
			recov, err := v.sealLevel2RecoveryLocked(plain)
			harden.Zero(plain)
			if err != nil {
				return err
			}
			e.RecoverySecret = recov
		}
		return nil
	}
	for i := range v.contents.Credentials {
		c := &v.contents.Credentials[i]
		if c.Level != LevelTPMPAMPhrase || len(c.RecoverySecret) == 0 {
			continue
		}
		plain, err := v.unsealLevel2RecoveryLocked(c.RecoverySecret, extraIDs)
		if err != nil {
			return fmt.Errorf("re-encrypting level-2 recovery for passkey %s: %w", c.RPID, err)
		}
		recov, err := v.sealLevel2RecoveryLocked(plain)
		harden.Zero(plain)
		if err != nil {
			return err
		}
		c.RecoverySecret = recov
	}
	return nil
}

func (v *Vault) reencryptLevel3EntriesLocked(yubikeyIDs []age.Identity) error {
	if len(v.level3RecipientStringsLocked()) == 0 {
		return nil
	}
	if v.kind == KindPassword {
		for i := range v.passwords.Entries {
			e := &v.passwords.Entries[i]
			if e.Level != LevelYubiKey || len(e.LockedSecret) == 0 {
				continue
			}
			plain, err := v.unsealLevel3Locked(e.LockedSecret, yubikeyIDs)
			if err != nil {
				return fmt.Errorf("re-encrypting level-3 password %q: %w", e.Name, err)
			}
			locked, err := v.sealLevel3Locked(plain)
			harden.Zero(plain)
			if err != nil {
				return err
			}
			e.LockedSecret = locked
		}
		return nil
	}
	for i := range v.contents.Credentials {
		c := &v.contents.Credentials[i]
		if c.Level != LevelYubiKey || len(c.LockedSecret) == 0 {
			continue
		}
		plain, err := v.unsealLevel3Locked(c.LockedSecret, yubikeyIDs)
		if err != nil {
			return fmt.Errorf("re-encrypting level-3 passkey %s: %w", c.RPID, err)
		}
		locked, err := v.sealLevel3Locked(plain)
		harden.Zero(plain)
		if err != nil {
			return err
		}
		c.LockedSecret = locked
	}
	return nil
}

// RekeyToAge migrates any vault to multi-recipient PQ age with automatic recovery backup.
func (v *Vault) RekeyToAge(opts AgeCreateOptions, backupPath string) (string, error) {
	var backupWritten string
	err := v.WithExclusiveTx(func() error {
		dir := filepath.Dir(v.path)
		now := time.Now().UTC()
		var (
			recs []RecipientRecord
			ids  []age.Identity
		)
		if !opts.SkipTPM {
			if err := tpm.Available(); err != nil {
				return err
			}
			l0, l1, err := agevault.EnsureMachineIdentities(dir, opts.HostLabel, opts.PCRs)
			if err != nil {
				return err
			}
			l0ID, err := l0.Unseal(tpm.UnsealAuth{})
			if err != nil {
				return fmt.Errorf("unsealing local TPM age identity: %w", err)
			}
			ids = append(ids, l0ID)
			recs = append(recs,
				RecipientRecord{Label: l0.Label, Role: agevault.RoleTPML0, Recipient: l0.Recipient, PCRs: l0.PCRs, AddedAt: now},
				RecipientRecord{Label: l1.Label, Role: agevault.RoleTPML1, Recipient: l1.Recipient, PCRs: l1.PCRs, AddedAt: now},
			)
		}
		for _, er := range opts.ExtraRecipients {
			if _, _, err := agevault.ParseRecipient(er.Recipient); err != nil {
				return err
			}
			if er.Role == "" {
				er.Role = agevault.RoleYubiKey
			}
			if er.Label == "" {
				er.Label = er.Role
			}
			if er.AddedAt.IsZero() {
				er.AddedAt = now
			}
			recs = append(recs, er)
		}

		v.ageDir = dir
		v.setRecipientsSliceLocked(recs)
		if len(v.outerRecipientStringsLocked()) == 0 {
			return errors.New("rekey to age requires at least one outer recipient (TPM or --recipient)")
		}
		if err := v.reencryptLevel1EntriesLocked(nil); err != nil {
			return err
		}

		plain, err := v.marshalPayloadLocked()
		if err != nil {
			return err
		}
		defer harden.Zero(plain)

		newVaultBytes, err := agevault.Encrypt(plain, v.outerRecipientStringsLocked())
		if err != nil {
			return err
		}

		if backupPath != "" || v.mode != ModeAge {
			bw, bErr := WriteBackupFromLiveLocked(v.path, v.kind, backupPath)
			if bErr != nil {
				return fmt.Errorf("creating pre-rekey recovery backup: %w", bErr)
			}
			backupWritten = bw
		}

		if err := CommitPair(v.path, newVaultBytes, nil); err != nil {
			return err
		}
		v.clearKeyLocked()
		v.mode = ModeAge
		v.ageIDs = ids
		v.ageDir = dir
		v.upgradedFromV1 = false
		return nil
	})
	return backupWritten, err
}

// EnrollMachine opens an existing ModeAge vault with extraIDs (e.g. YubiKey) and enrolls this PC's L0+L1 TPM keys.
func EnrollMachine(path string, kind Kind, extraIDs []age.Identity, hostLabel string, pcrs []int) (l0Rec, l1Rec string, err error) {
	if err := tpm.Available(); err != nil {
		return "", "", err
	}
	v, err := OpenAge(path, kind, extraIDs)
	if err != nil {
		return "", "", err
	}
	defer v.Close()

	err = v.WithExclusiveTx(func() error {
		l0, l1, err := agevault.EnsureMachineIdentities(v.ageDir, hostLabel, pcrs)
		if err != nil {
			return err
		}
		l0ID, err := l0.Unseal(tpm.UnsealAuth{})
		if err != nil {
			return fmt.Errorf("verifying newly sealed L0 TPM identity: %w", err)
		}

		now := time.Now().UTC()
		recs := upsertRecipient(v.recipientsSliceLocked(), RecipientRecord{
			Label: l0.Label, Role: agevault.RoleTPML0, Recipient: l0.Recipient, PCRs: l0.PCRs, AddedAt: now,
		})
		recs = upsertRecipient(recs, RecipientRecord{
			Label: l1.Label, Role: agevault.RoleTPML1, Recipient: l1.Recipient, PCRs: l1.PCRs, AddedAt: now,
		})
		v.setRecipientsSliceLocked(recs)
		rt := clearTombstone(v.recipientTombstonesSliceLocked(), l0.Recipient)
		rt = clearTombstone(rt, l1.Recipient)
		v.setRecipientTombstonesSliceLocked(rt)

		if err := v.reencryptLevel1EntriesLocked(extraIDs); err != nil {
			return err
		}
		v.ageIDs = append([]age.Identity{l0ID}, v.ageIDs...)
		l0Rec, l1Rec = l0.Recipient, l1.Recipient
		return v.saveLocked()
	})
	return l0Rec, l1Rec, err
}

// AddRecipient adds a new recipient (yubikey, recovery, or another machine) and re-encrypts the vault.
func (v *Vault) AddRecipient(rec RecipientRecord, extraIDs []age.Identity) error {
	if _, _, err := agevault.ParseRecipient(rec.Recipient); err != nil {
		return err
	}
	if rec.Role == "" {
		rec.Role = agevault.RoleYubiKey
	}
	if rec.Label == "" {
		rec.Label = rec.Role
	}
	if rec.AddedAt.IsZero() {
		rec.AddedAt = time.Now().UTC()
	}

	return v.WithExclusiveTx(func() error {
		if v.mode != ModeAge {
			return errors.New("recipient management requires an age vault (`--unlock age` or `rekey age`)")
		}
		recs := upsertRecipient(v.recipientsSliceLocked(), rec)
		v.setRecipientsSliceLocked(recs)
		v.setRecipientTombstonesSliceLocked(clearTombstone(v.recipientTombstonesSliceLocked(), rec.Recipient))
		if rec.Role == agevault.RoleTPML1 || rec.Role == agevault.RoleYubiKey || rec.Role == agevault.RoleRecovery {
			if err := v.reencryptLevel1EntriesLocked(extraIDs); err != nil {
				return err
			}
		}
		if (rec.Role == agevault.RoleYubiKey || rec.Role == agevault.RoleRecovery) && len(extraIDs) > 0 {
			if err := v.reencryptLevel2RecoveryLocked(extraIDs); err != nil {
				return err
			}
		}
		if rec.Role == agevault.RoleYubiKey && len(extraIDs) > 0 {
			if err := v.reencryptLevel3EntriesLocked(extraIDs); err != nil {
				return err
			}
		}
		return v.saveLocked()
	})
}

// RemoveRecipient removes matching recipients by label or recipient prefix and re-encrypts the vault.
func (v *Vault) RemoveRecipient(selector string, extraIDs []age.Identity) (int, error) {
	needle := strings.TrimSpace(selector)
	if needle == "" {
		return 0, errors.New("recipient selector must not be empty")
	}
	removed := 0
	err := v.WithExclusiveTx(func() error {
		if v.mode != ModeAge {
			return errors.New("recipient management requires an age vault")
		}
		cur := v.recipientsSliceLocked()
		var kept []RecipientRecord
		var gone []RecipientRecord
		for _, r := range cur {
			if r.Label == needle || r.Recipient == needle || strings.HasPrefix(r.Recipient, needle) {
				removed++
				gone = append(gone, r)
				continue
			}
			kept = append(kept, r)
		}
		if removed == 0 {
			return fmt.Errorf("no recipient matches %q", selector)
		}

		hasOuter := false
		for _, r := range kept {
			if r.Role == agevault.RoleTPML0 || r.Role == agevault.RoleYubiKey || r.Role == agevault.RoleRecovery {
				hasOuter = true
				break
			}
		}
		if !hasOuter {
			return errors.New("refusing to remove the last outer decryption recipient")
		}
		v.setRecipientsSliceLocked(kept)
		now := time.Now().UTC()
		rt := v.recipientTombstonesSliceLocked()
		for _, r := range gone {
			rt = upsertTombstone(rt, r.Recipient, now)
		}
		v.setRecipientTombstonesSliceLocked(rt)
		if len(v.level1RecipientStringsLocked()) > 0 {
			if err := v.reencryptLevel1EntriesLocked(extraIDs); err != nil {
				return err
			}
		}
		if len(extraIDs) > 0 {
			if err := v.reencryptLevel2RecoveryLocked(extraIDs); err != nil {
				return err
			}
			if err := v.reencryptLevel3EntriesLocked(extraIDs); err != nil {
				return err
			}
		}
		return v.saveLocked()
	})
	return removed, err
}

func (v *Vault) recipientTombstonesSliceLocked() []Tombstone {
	if v.kind == KindPassword {
		return v.passwords.RecipientTombstones
	}
	return v.contents.RecipientTombstones
}

func (v *Vault) setRecipientTombstonesSliceLocked(tombs []Tombstone) {
	if v.kind == KindPassword {
		v.passwords.RecipientTombstones = tombs
	} else {
		v.contents.RecipientTombstones = tombs
	}
}

func mergeRecipients(localRecs, otherRecs []RecipientRecord, localTombs, otherTombs []Tombstone) ([]RecipientRecord, []Tombstone) {
	tombMap := map[string]time.Time{}
	addTomb := func(t Tombstone) {
		if t.Key == "" || t.DeletedAt.IsZero() {
			return
		}
		if prev, ok := tombMap[t.Key]; !ok || t.DeletedAt.After(prev) {
			tombMap[t.Key] = t.DeletedAt
		}
	}
	for _, t := range localTombs {
		addTomb(t)
	}
	for _, t := range otherTombs {
		addTomb(t)
	}

	merged := append([]RecipientRecord(nil), localRecs...)
	for _, r := range otherRecs {
		merged = upsertRecipientLatest(merged, r)
	}

	var kept []RecipientRecord
	for _, r := range merged {
		if tombAt, dead := tombMap[r.Recipient]; dead {
			if r.AddedAt.After(tombAt) {
				delete(tombMap, r.Recipient)
				kept = append(kept, r)
			}
			continue
		}
		kept = append(kept, r)
	}
	// Safety invariant: never drop every outer recipient during merge.
	hasOuter := false
	for _, r := range kept {
		if r.Role == agevault.RoleTPML0 || r.Role == agevault.RoleYubiKey || r.Role == agevault.RoleRecovery {
			hasOuter = true
			break
		}
	}
	if !hasOuter {
		kept = merged
	}
	return kept, mapToSortedTombstones(tombMap)
}

func upsertRecipientLatest(recs []RecipientRecord, add RecipientRecord) []RecipientRecord {
	for i, r := range recs {
		if r.Recipient == add.Recipient {
			if add.AddedAt.After(r.AddedAt) {
				recs[i] = add
			}
			return recs
		}
	}
	return upsertRecipient(recs, add)
}

func upsertRecipient(recs []RecipientRecord, add RecipientRecord) []RecipientRecord {
	out := make([]RecipientRecord, 0, len(recs)+1)
	replaced := false
	for _, r := range recs {
		if r.Recipient == add.Recipient || (r.Label == add.Label && r.Role == add.Role) {
			if !replaced {
				out = append(out, add)
				replaced = true
			}
			continue
		}
		out = append(out, r)
	}
	if !replaced {
		out = append(out, add)
	}
	return out
}

// MergeStats summarizes records added, updated, deleted, and kept by a vault merge.
type MergeStats struct {
	Added   int
	Updated int
	Deleted int
	Kept    int
}

// MergeFrom merges entries, tombstones, and recipients from another vault of the same kind into v.
func (v *Vault) MergeFrom(other *Vault) (MergeStats, error) {
	var stats MergeStats
	if other == nil {
		return stats, errors.New("other vault is nil")
	}
	if v.kind != other.kind {
		return stats, fmt.Errorf("cannot merge %s vault into %s vault", other.kind, v.kind)
	}

	otherRecs, _ := other.Recipients()
	otherTombs, _ := other.Tombstones()
	var otherRecTombs []Tombstone
	if other.kind == KindPassword {
		otherRecTombs = append([]Tombstone(nil), other.passwords.RecipientTombstones...)
	} else {
		otherRecTombs = append([]Tombstone(nil), other.contents.RecipientTombstones...)
	}
	var (
		otherEntries []PasswordRecord
		otherCreds   []StoredCredential
	)
	if v.kind == KindPassword {
		var err error
		otherEntries, err = other.ListPasswords()
		if err != nil {
			return stats, err
		}
	} else {
		otherCreds = other.List()
	}

	err := v.WithExclusiveTx(func() error {
		if v.mode == ModeAge {
			mergedRecs, mergedRecTombs := mergeRecipients(
				v.recipientsSliceLocked(), otherRecs,
				v.recipientTombstonesSliceLocked(), otherRecTombs,
			)
			v.setRecipientsSliceLocked(mergedRecs)
			v.setRecipientTombstonesSliceLocked(mergedRecTombs)
		}
		stats = mergePayloads(v.kind, &v.contents, &v.passwords, otherEntries, otherCreds, otherTombs)
		return v.saveLocked()
	})
	return stats, err
}

// ErrUnlockIdentityRequired signals that decryption needs a YubiKey or age identity not currently available.
var ErrUnlockIdentityRequired = errors.New("yubikey or age identity required to unlock vault")

// UnlockState summarizes how the local machine can currently unlock an age vault on disk.
type UnlockState int

const (
	UnlockMissing UnlockState = iota
	UnlockTPM
	UnlockIdentityOnly
	UnlockLocked
)

// InspectAgeUnlock checks whether vaultPath can be decrypted by local TPM L0, only by extraIDs, or neither.
func InspectAgeUnlock(vaultPath, ageDir string, extraIDs []age.Identity) UnlockState {
	raw, err := os.ReadFile(vaultPath)
	if err != nil {
		return UnlockMissing
	}
	if !agevault.IsAgeFile(raw) {
		return UnlockLocked
	}
	if tpmIDs := collectOuterIdentities(ageDir, nil); len(tpmIDs) > 0 {
		if plain, decErr := agevault.Decrypt(raw, tpmIDs...); decErr == nil {
			harden.Zero(plain)
			return UnlockTPM
		}
	}
	if len(extraIDs) > 0 {
		if plain, decErr := agevault.Decrypt(raw, extraIDs...); decErr == nil {
			harden.Zero(plain)
			return UnlockIdentityOnly
		}
	}
	return UnlockLocked
}

// MergeAgeBytes decrypts two ModeAge vault blobs in memory, merges entries, tombstones,
// and recipients, and re-encrypts the merged vault for all combined recipients.
func MergeAgeBytes(localRaw, remoteRaw []byte, kind Kind, ageDir string, extraIDs []age.Identity) ([]byte, MergeStats, error) {
	var stats MergeStats
	if !agevault.IsAgeFile(localRaw) || !agevault.IsAgeFile(remoteRaw) {
		return nil, stats, errors.New("sync merge requires age-encrypted vaults on both sides")
	}
	ids := collectOuterIdentities(ageDir, extraIDs)
	if len(ids) == 0 {
		return nil, stats, fmt.Errorf("%w (enroll this machine with `besa sync --enroll` or pass --identity)", ErrUnlockIdentityRequired)
	}

	localPlain, err := agevault.Decrypt(localRaw, ids...)
	if err != nil {
		return nil, stats, fmt.Errorf("%w: unlocking local %s vault: %v", ErrUnlockIdentityRequired, kind, err)
	}
	defer harden.Zero(localPlain)

	remotePlain, err := agevault.Decrypt(remoteRaw, ids...)
	if err != nil {
		return nil, stats, fmt.Errorf("%w: unlocking remote %s vault: %v", ErrUnlockIdentityRequired, kind, err)
	}
	defer harden.Zero(remotePlain)

	localVC, localPC, err := decodeTypedPayload(localPlain, kind)
	if err != nil {
		return nil, stats, fmt.Errorf("decoding local %s vault: %w", kind, err)
	}
	remoteVC, remotePC, err := decodeTypedPayload(remotePlain, kind)
	if err != nil {
		return nil, stats, fmt.Errorf("decoding remote %s vault: %w", kind, err)
	}

	v := &Vault{
		kind:      kind,
		mode:      ModeAge,
		ageDir:    ageDir,
		contents:  localVC,
		passwords: localPC,
	}
	otherRecs := remoteVC.Recipients
	otherTombs := remoteVC.Tombstones
	otherRecTombs := remoteVC.RecipientTombstones
	if kind == KindPassword {
		otherRecs = remotePC.Recipients
		otherTombs = remotePC.Tombstones
		otherRecTombs = remotePC.RecipientTombstones
	}

	prevL1Count := len(v.level1RecipientStringsLocked())
	mergedRecs, mergedRecTombs := mergeRecipients(
		v.recipientsSliceLocked(), otherRecs,
		v.recipientTombstonesSliceLocked(), otherRecTombs,
	)
	v.setRecipientsSliceLocked(mergedRecs)
	v.setRecipientTombstonesSliceLocked(mergedRecTombs)

	stats = mergePayloads(kind, &v.contents, &v.passwords, remotePC.Entries, remoteVC.Credentials, otherTombs)
	if len(extraIDs) > 0 && len(v.level1RecipientStringsLocked()) > prevL1Count {
		_ = v.reencryptLevel1EntriesLocked(extraIDs)
	}

	recs := v.outerRecipientStringsLocked()
	if len(recs) == 0 {
		return nil, stats, errors.New("merged vault has no outer age recipients")
	}
	plain, err := v.marshalPayloadLocked()
	if err != nil {
		return nil, stats, err
	}
	defer harden.Zero(plain)

	out, err := agevault.Encrypt(plain, recs)
	if err != nil {
		return nil, stats, err
	}
	return out, stats, nil
}

func mergePayloads(
	kind Kind,
	localVC *vaultContents,
	localPC *passwordVaultContents,
	otherEntries []PasswordRecord,
	otherCreds []StoredCredential,
	otherTombs []Tombstone,
) MergeStats {
	var stats MergeStats
	tombMap := map[string]time.Time{}
	addTomb := func(t Tombstone) {
		if t.Key == "" || t.DeletedAt.IsZero() {
			return
		}
		if prev, ok := tombMap[t.Key]; !ok || t.DeletedAt.After(prev) {
			tombMap[t.Key] = t.DeletedAt
		}
	}

	if kind == KindPassword {
		for _, t := range localPC.Tombstones {
			addTomb(t)
		}
		for _, t := range otherTombs {
			addTomb(t)
		}
		localHad := make(map[string]bool, len(localPC.Entries))
		idxByName := make(map[string]int, len(localPC.Entries))
		for i, e := range localPC.Entries {
			localHad[e.Name] = true
			idxByName[e.Name] = i
		}
		for _, oe := range otherEntries {
			if tombAt, dead := tombMap[oe.Name]; dead && !oe.UpdatedAt.After(tombAt) {
				continue
			}
			if idx, exists := idxByName[oe.Name]; !exists {
				localPC.Entries = append(localPC.Entries, clonePasswordRecord(oe))
				idxByName[oe.Name] = len(localPC.Entries) - 1
				stats.Added++
			} else if oe.UpdatedAt.After(localPC.Entries[idx].UpdatedAt) {
				localPC.Entries[idx] = clonePasswordRecord(oe)
				stats.Updated++
			} else {
				stats.Kept++
			}
		}
		kept := make([]PasswordRecord, 0, len(localPC.Entries))
		for _, e := range localPC.Entries {
			if tombAt, dead := tombMap[e.Name]; dead {
				if e.UpdatedAt.After(tombAt) {
					delete(tombMap, e.Name)
					kept = append(kept, e)
				} else if localHad[e.Name] {
					stats.Deleted++
				}
				continue
			}
			kept = append(kept, e)
		}
		localPC.Entries = kept
		localPC.Tombstones = mapToSortedTombstones(tombMap)
		return stats
	}

	for _, t := range localVC.Tombstones {
		addTomb(t)
	}
	for _, t := range otherTombs {
		addTomb(t)
	}
	localHad := make(map[string]bool, len(localVC.Credentials))
	for _, c := range localVC.Credentials {
		localHad[hex.EncodeToString(c.ID)] = true
	}
	credEffectiveAt := func(c StoredCredential) time.Time {
		if !c.UpdatedAt.IsZero() && c.UpdatedAt.After(c.CreatedAt) {
			return c.UpdatedAt
		}
		return c.CreatedAt
	}
	for _, oc := range otherCreds {
		key := hex.EncodeToString(oc.ID)
		if tombAt, dead := tombMap[key]; dead && !credEffectiveAt(oc).After(tombAt) {
			continue
		}
		idx := -1
		for i, c := range localVC.Credentials {
			if bytes.Equal(c.ID, oc.ID) {
				idx = i
				break
			}
		}
		if idx < 0 {
			localVC.Credentials = append(localVC.Credentials, cloneCredential(oc))
			stats.Added++
			continue
		}
		cur := &localVC.Credentials[idx]
		changed := false
		maxSign := cur.SignCount
		if oc.SignCount > maxSign {
			maxSign = oc.SignCount
			changed = true
		}
		curAt := credEffectiveAt(*cur)
		ocAt := credEffectiveAt(oc)
		if ocAt.After(curAt) {
			*cur = cloneCredential(oc)
			cur.SignCount = maxSign
			changed = true
		} else {
			cur.SignCount = maxSign
			if cur.Group == "" && oc.Group != "" {
				cur.Group = oc.Group
				changed = true
			}
		}
		if changed {
			stats.Updated++
		} else {
			stats.Kept++
		}
	}
	kept := make([]StoredCredential, 0, len(localVC.Credentials))
	for _, c := range localVC.Credentials {
		key := hex.EncodeToString(c.ID)
		if tombAt, dead := tombMap[key]; dead {
			if credEffectiveAt(c).After(tombAt) {
				delete(tombMap, key)
				kept = append(kept, c)
			} else if localHad[key] {
				stats.Deleted++
			}
			continue
		}
		kept = append(kept, c)
	}
	localVC.Credentials = kept
	localVC.Tombstones = mapToSortedTombstones(tombMap)
	return stats
}

func mapToSortedTombstones(m map[string]time.Time) []Tombstone {
	if len(m) == 0 {
		return nil
	}
	out := make([]Tombstone, 0, len(m))
	for k, at := range m {
		out = append(out, Tombstone{Key: k, DeletedAt: at})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}
