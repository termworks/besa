package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/termworks/besa/src/pkg/agevault"
	"github.com/termworks/besa/src/pkg/tpm"
)

type simTPM struct {
	key []byte
}

func newSimTPM(t *testing.T) *simTPM {
	t.Helper()
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return &simTPM{key: k}
}

func (m *simTPM) Available() error { return nil }
func (m *simTPM) Seal(secret []byte) ([]byte, error) {
	blk, _ := aes.NewCipher(m.key)
	gcm, _ := cipher.NewGCM(blk)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return append(nonce, gcm.Seal(nil, nonce, secret, nil)...), nil
}
func (m *simTPM) Unseal(blob []byte) ([]byte, error) {
	blk, _ := aes.NewCipher(m.key)
	gcm, _ := cipher.NewGCM(blk)
	return gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], nil)
}

func TestAgeVaultByteLevelIsolationAndMultiPCEnroll(t *testing.T) {
	pc1TPM := newSimTPM(t)
	restore := tpm.SetProvider(pc1TPM)
	defer restore()

	ykID, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ykRec := ykID.Recipient().String()

	pc1Dir := t.TempDir()
	pwPath := filepath.Join(pc1Dir, "vault.pkv.password")

	v, err := CreateAge(pwPath, KindPassword, AgeCreateOptions{
		HostLabel: "core",
		ExtraRecipients: []RecipientRecord{
			{Label: "yubikey", Role: agevault.RoleYubiKey, Recipient: ykRec},
		},
	})
	if err != nil {
		t.Fatalf("CreateAge: %v", err)
	}

	// Verify file on disk is standard age-encryption.org/v1 and directly decryptable by YubiKey!
	rawOnDisk, err := os.ReadFile(pwPath)
	if err != nil {
		t.Fatal(err)
	}
	if !agevault.IsAgeFile(rawOnDisk) {
		t.Fatal("vault file is not standard age v1 format")
	}
	if _, err := agevault.Decrypt(rawOnDisk, ykID); err != nil {
		t.Fatalf("plain age decrypt with YubiKey failed: %v", err)
	}

	// Store level 0, level 1 (PolicySigned L1 + YubiKey), and level 3 (YubiKey-only)
	if err := v.AddPassword(PasswordRecord{Name: "api/l0", Password: []byte("sec-l0"), Level: LevelTPMOnly}, false); err != nil {
		t.Fatal(err)
	}
	l1Locked, err := v.SealLevel1Secret([]byte("sec-l1"))
	if err != nil {
		t.Fatalf("SealLevel1Secret: %v", err)
	}
	if err := v.AddPassword(PasswordRecord{Name: "bank/l1", LockedSecret: l1Locked, Level: LevelTPMPAM}, false); err != nil {
		t.Fatal(err)
	}
	l3Locked, err := v.SealLevel3Secret([]byte("sec-l3"))
	if err != nil {
		t.Fatalf("SealLevel3Secret: %v", err)
	}
	if err := v.AddPassword(PasswordRecord{Name: "seed/l3", LockedSecret: l3Locked, Level: LevelYubiKey}, false); err != nil {
		t.Fatal(err)
	}

	// Prove byte-level isolation: L0 TPM cannot decrypt L1 or L3!
	l0Sealed, err := agevault.LoadSealedIdentity(agevault.MachineIdentityPath(pc1Dir, agevault.RoleTPML0))
	if err != nil {
		t.Fatal(err)
	}
	l0ID, err := l0Sealed.Unseal(tpm.UnsealAuth{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agevault.Decrypt(l1Locked, l0ID); err == nil {
		t.Fatal("L0 TPM decrypted Level-1 LockedSecret!")
	}
	if _, err := agevault.Decrypt(l3Locked, l0ID); err == nil {
		t.Fatal("L0 TPM decrypted Level-3 LockedSecret!")
	}

	// Prove L1 PolicySigned TPM unseals L1, but CANNOT decrypt L3!
	gotL1, err := v.UnsealLevel1Secret(l1Locked, nil)
	if err != nil || string(gotL1) != "sec-l1" {
		t.Fatalf("UnsealLevel1Secret = (%q, %v)", gotL1, err)
	}
	l1Sealed, _ := agevault.LoadSealedIdentity(agevault.MachineIdentityPath(pc1Dir, agevault.RoleTPML1))
	signer, _ := agevault.LoadPolkitSigner(pc1Dir)
	l1ID, _ := l1Sealed.Unseal(tpm.UnsealAuth{Signer: signer})
	if _, err := agevault.Decrypt(l3Locked, l1ID); err == nil {
		t.Fatal("L1 TPM decrypted Level-3 LockedSecret!")
	}

	// Prove L3 unseals ONLY with YubiKey!
	if _, err := v.UnsealLevel3Secret(l3Locked, nil); err == nil {
		t.Fatal("expected Level-3 unseal without YubiKey to fail")
	}
	gotL3, err := v.UnsealLevel3Secret(l3Locked, []age.Identity{ykID})
	if err != nil || string(gotL3) != "sec-l3" {
		t.Fatalf("UnsealLevel3Secret = (%q, %v)", gotL3, err)
	}
	v.Close()

	// Simulate copying ONLY vault.pkv.password (no .tpm files!) to PC #2 with a DIFFERENT TPM!
	pc2Dir := t.TempDir()
	pc2Vault := filepath.Join(pc2Dir, "vault.pkv.password")
	syncedBytes, err := os.ReadFile(pwPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pc2Vault, syncedBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	pc2TPM := newSimTPM(t)
	tpm.SetProvider(pc2TPM)

	// Before enrollment, PC2 cannot open without YubiKey
	if _, err := OpenAge(pc2Vault, KindPassword, nil); err == nil {
		t.Fatal("PC2 opened vault before enrollment without YubiKey")
	}

	// Enroll PC2 using YubiKey (one tap!)
	if _, _, err := EnrollMachine(pc2Vault, KindPassword, []age.Identity{ykID}, "tron", nil); err != nil {
		t.Fatalf("EnrollMachine on PC2: %v", err)
	}

	// Now PC2 opens tap-free via its OWN TPM and unlocks BOTH Level 0 and Level 1!
	v2, err := OpenAge(pc2Vault, KindPassword, nil)
	if err != nil {
		t.Fatalf("PC2 OpenAge via TPM after enroll: %v", err)
	}
	defer v2.Close()

	r0, err := v2.GetPassword("api/l0")
	if err != nil || string(r0.Password) != "sec-l0" {
		t.Fatalf("PC2 L0 = (%+v, %v)", r0, err)
	}
	r1, err := v2.GetPassword("bank/l1")
	if err != nil {
		t.Fatal(err)
	}
	p1, err := v2.UnsealLevel1Secret(r1.LockedSecret, nil)
	if err != nil || string(p1) != "sec-l1" {
		t.Fatalf("PC2 L1 = (%q, %v)", p1, err)
	}

	// And PC1 can STILL open the vault synced back from PC2!
	syncedBack, _ := os.ReadFile(pc2Vault)
	_ = os.WriteFile(pwPath, syncedBack, 0o600)
	tpm.SetProvider(pc1TPM)
	v1Back, err := OpenAge(pwPath, KindPassword, nil)
	if err != nil {
		t.Fatalf("PC1 OpenAge after PC2 enroll: %v", err)
	}
	defer v1Back.Close()
}

func TestAgeVaultMergeAndRekeyFromLegacy(t *testing.T) {
	t.Cleanup(tpm.SetProvider(newSimTPM(t)))
	ykID, _ := age.GenerateHybridIdentity()
	ykRec := ykID.Recipient().String()

	dir := t.TempDir()
	p1 := filepath.Join(dir, "a.pkv.password")
	p2 := filepath.Join(dir, "b.pkv.password")

	// Start with legacy passphrase vault and rekey to ModeAge
	legacy, err := CreateTyped(p1, KindPassword, ModePassphrase, []byte("old-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	tOld := time.Now().UTC().Add(-time.Hour)
	tNew := time.Now().UTC()
	_ = legacy.AddPassword(PasswordRecord{Name: "shared/item", Password: []byte("old-val"), CreatedAt: tOld, UpdatedAt: tOld}, false)
	_ = legacy.AddPassword(PasswordRecord{Name: "bank/secret", Password: []byte("l1-val"), Level: LevelTPMPAM, CreatedAt: tOld, UpdatedAt: tOld}, false)

	bak, err := legacy.RekeyToAge(AgeCreateOptions{
		HostLabel: "core",
		ExtraRecipients: []RecipientRecord{
			{Label: "yubikey", Role: agevault.RoleYubiKey, Recipient: ykRec},
		},
	}, "")
	if err != nil || bak == "" {
		t.Fatalf("RekeyToAge = (%q, %v)", bak, err)
	}
	// Verify L1 entry was automatically upgraded to byte-level LockedSecret!
	l1Rec, err := legacy.GetPassword("bank/secret")
	if err != nil || len(l1Rec.Password) != 0 || len(l1Rec.LockedSecret) == 0 {
		t.Fatalf("expected rekeyed L1 record to have LockedSecret, got %+v", l1Rec)
	}
	gotL1, err := legacy.UnsealLevel1Secret(l1Rec.LockedSecret, nil)
	if err != nil || !bytes.Equal(gotL1, []byte("l1-val")) {
		t.Fatalf("unseal rekeyed L1 = (%q, %v)", gotL1, err)
	}

	// Create second diverged vault and merge into p1
	v2, err := CreateAge(p2, KindPassword, AgeCreateOptions{
		HostLabel: "core",
		ExtraRecipients: []RecipientRecord{
			{Label: "yubikey", Role: agevault.RoleYubiKey, Recipient: ykRec},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = v2.AddPassword(PasswordRecord{Name: "shared/item", Password: []byte("newer-val"), CreatedAt: tNew, UpdatedAt: tNew}, false)
	_ = v2.AddPassword(PasswordRecord{Name: "only/on-b", Password: []byte("b-val"), CreatedAt: tNew, UpdatedAt: tNew}, false)

	stats, err := legacy.MergeFrom(v2)
	if err != nil {
		t.Fatalf("MergeFrom: %v", err)
	}
	if stats.Added != 1 || stats.Updated != 1 {
		t.Fatalf("unexpected merge stats: %+v", stats)
	}
	mergedShared, _ := legacy.GetPassword("shared/item")
	if string(mergedShared.Password) != "newer-val" {
		t.Fatalf("merged shared/item = %q, want newer-val", mergedShared.Password)
	}
	if _, err := legacy.GetPassword("only/on-b"); err != nil {
		t.Fatalf("missing merged entry only/on-b: %v", err)
	}
	v2.Close()
	legacy.Close()
}

func TestAgeVaultLevel2RecoveryAndRotation(t *testing.T) {
	t.Cleanup(tpm.SetProvider(newSimTPM(t)))
	yk1, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	yk2, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	pwPath := filepath.Join(dir, "vault.pkv.password")
	v, err := CreateAge(pwPath, KindPassword, AgeCreateOptions{
		HostLabel: "core",
		ExtraRecipients: []RecipientRecord{
			{Label: "yk-primary", Role: agevault.RoleYubiKey, Recipient: yk1.Recipient().String()},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	plain := []byte("top-secret-l2")
	locked, err := SealEntrySecret(KindPassword, "vault/master", []byte("pass-1"), plain)
	if err != nil {
		t.Fatal(err)
	}
	recov, err := v.SealLevel2Recovery(plain)
	if err != nil || len(recov) == 0 {
		t.Fatalf("SealLevel2Recovery = (%d, %v)", len(recov), err)
	}
	if err := v.AddPassword(PasswordRecord{
		Name:           "vault/master",
		Level:          LevelTPMPAMPhrase,
		LockedSecret:   locked,
		RecoverySecret: recov,
	}, false); err != nil {
		t.Fatal(err)
	}

	// Verify TPM L0 and L1 keys cannot decrypt Level 2 recovery ciphertext.
	l0Sealed, _ := agevault.LoadSealedIdentity(agevault.MachineIdentityPath(dir, agevault.RoleTPML0))
	l0ID, _ := l0Sealed.Unseal(tpm.UnsealAuth{})
	if _, err := agevault.Decrypt(recov, l0ID); err == nil {
		t.Fatal("L0 TPM decrypted Level-2 recovery ciphertext")
	}
	l1Sealed, _ := agevault.LoadSealedIdentity(agevault.MachineIdentityPath(dir, agevault.RoleTPML1))
	signer, _ := agevault.LoadPolkitSigner(dir)
	l1ID, _ := l1Sealed.Unseal(tpm.UnsealAuth{Signer: signer})
	if _, err := agevault.Decrypt(recov, l1ID); err == nil {
		t.Fatal("L1 TPM decrypted Level-2 recovery ciphertext")
	}

	got, err := v.UnsealLevel2Recovery(recov, []age.Identity{yk1})
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("UnsealLevel2Recovery(yk1) = (%q, %v)", got, err)
	}

	// Add second YubiKey and rotate Level 2 recovery ciphertext.
	if err := v.AddRecipient(RecipientRecord{
		Label:     "yk-backup",
		Role:      agevault.RoleYubiKey,
		Recipient: yk2.Recipient().String(),
	}, []age.Identity{yk1}); err != nil {
		t.Fatalf("AddRecipient yk2: %v", err)
	}
	rec, err := v.GetPassword("vault/master")
	if err != nil {
		t.Fatal(err)
	}
	got2, err := v.UnsealLevel2Recovery(rec.RecoverySecret, []age.Identity{yk2})
	if err != nil || !bytes.Equal(got2, plain) {
		t.Fatalf("UnsealLevel2Recovery(yk2) = (%q, %v)", got2, err)
	}

	// Remove yk1 and verify yk1 can no longer recover while yk2 still can.
	if _, err := v.RemoveRecipient("yk-primary", []age.Identity{yk2}); err != nil {
		t.Fatalf("RemoveRecipient yk1: %v", err)
	}
	rec, err = v.GetPassword("vault/master")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.UnsealLevel2Recovery(rec.RecoverySecret, []age.Identity{yk1}); err == nil {
		t.Fatal("removed yk1 still decrypted Level-2 recovery ciphertext")
	}
	got2, err = v.UnsealLevel2Recovery(rec.RecoverySecret, []age.Identity{yk2})
	if err != nil || !bytes.Equal(got2, plain) {
		t.Fatalf("UnsealLevel2Recovery(yk2 after remove) = (%q, %v)", got2, err)
	}
}

func TestAgeVaultMergeTombstonesAndInMemoryBytes(t *testing.T) {
	t.Cleanup(tpm.SetProvider(newSimTPM(t)))
	ykID, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ykRec := ykID.Recipient().String()

	dirA := t.TempDir()
	dirB := t.TempDir()
	pA := filepath.Join(dirA, "vault.pkv.password")
	pB := filepath.Join(dirB, "vault.pkv.password")

	vA, err := CreateAge(pA, KindPassword, AgeCreateOptions{
		HostLabel: "pc-a",
		ExtraRecipients: []RecipientRecord{
			{Label: "yubikey", Role: agevault.RoleYubiKey, Recipient: ykRec},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vA.Close()

	tOld := time.Now().UTC().Add(-2 * time.Hour)
	tMid := time.Now().UTC().Add(-1 * time.Hour)
	tNew := time.Now().UTC().Add(1 * time.Minute)

	_ = vA.AddPassword(PasswordRecord{Name: "keep/a", Password: []byte("a-old"), CreatedAt: tOld, UpdatedAt: tOld}, false)
	_ = vA.AddPassword(PasswordRecord{Name: "drop/me", Password: []byte("gone"), CreatedAt: tOld, UpdatedAt: tOld}, false)
	_ = vA.AddPassword(PasswordRecord{Name: "recreate/me", Password: []byte("v1"), CreatedAt: tOld, UpdatedAt: tOld}, false)
	_ = vA.AddPassword(PasswordRecord{Name: "move/old", Password: []byte("moved-val"), CreatedAt: tOld, UpdatedAt: tOld}, false)

	// Clone vault A to vault B.
	rawInit, err := os.ReadFile(pA)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pB, rawInit, 0o600); err != nil {
		t.Fatal(err)
	}
	vB, err := OpenAge(pB, KindPassword, []age.Identity{ykID})
	if err != nil {
		t.Fatal(err)
	}
	defer vB.Close()

	// On A: delete drop/me, delete recreate/me, rename move/old -> move/new.
	if _, err := vA.RemovePasswords(func(r PasswordRecord) bool {
		return r.Name == "drop/me" || r.Name == "recreate/me"
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := vA.MovePasswordFolder("move/old", "move/new", false); err != nil {
		t.Fatal(err)
	}

	// On B: update keep/a and re-create recreate/me with a newer timestamp after A's deletion.
	_ = vB.AddPassword(PasswordRecord{Name: "keep/a", Password: []byte("a-new"), CreatedAt: tOld, UpdatedAt: tMid}, true)
	_ = vB.AddPassword(PasswordRecord{Name: "recreate/me", Password: []byte("v2-reborn"), CreatedAt: tNew, UpdatedAt: tNew}, true)

	rawA, _ := os.ReadFile(pA)
	rawB, _ := os.ReadFile(pB)

	// Test MergeAgeBytes in both directions (A<-B and B<-A) for symmetry.
	mergedAB, statsAB, err := MergeAgeBytes(rawA, rawB, KindPassword, dirA, []age.Identity{ykID})
	if err != nil {
		t.Fatalf("MergeAgeBytes A<-B: %v", err)
	}
	if statsAB.Updated != 1 || statsAB.Added != 1 || statsAB.Deleted != 0 {
		t.Fatalf("unexpected A<-B stats: %+v", statsAB)
	}

	mergedBA, statsBA, err := MergeAgeBytes(rawB, rawA, KindPassword, dirA, []age.Identity{ykID})
	if err != nil {
		t.Fatalf("MergeAgeBytes B<-A: %v", err)
	}
	if statsBA.Deleted != 2 || statsBA.Added != 1 {
		t.Fatalf("unexpected B<-A stats (expected drop/me + move/old deleted, move/new added): %+v", statsBA)
	}

	for label, blob := range map[string][]byte{"A<-B": mergedAB, "B<-A": mergedBA} {
		outPath := filepath.Join(t.TempDir(), "merged.pkv.password")
		if err := os.WriteFile(outPath, blob, 0o600); err != nil {
			t.Fatal(err)
		}
		mv, err := OpenAge(outPath, KindPassword, []age.Identity{ykID})
		if err != nil {
			t.Fatalf("%s open merged: %v", label, err)
		}
		if rec, err := mv.GetPassword("keep/a"); err != nil || string(rec.Password) != "a-new" {
			t.Fatalf("%s keep/a = (%q, %v)", label, rec.Password, err)
		}
		if _, err := mv.GetPassword("drop/me"); err == nil {
			t.Fatalf("%s drop/me should stay deleted", label)
		}
		if rec, err := mv.GetPassword("recreate/me"); err != nil || string(rec.Password) != "v2-reborn" {
			t.Fatalf("%s recreate/me = (%q, %v)", label, rec.Password, err)
		}
		if _, err := mv.GetPassword("move/old"); err == nil {
			t.Fatalf("%s move/old should stay deleted after rename", label)
		}
		if rec, err := mv.GetPassword("move/new"); err != nil || string(rec.Password) != "moved-val" {
			t.Fatalf("%s move/new = (%q, %v)", label, rec.Password, err)
		}
		mv.Close()
	}
}

func TestAgeVaultPasskeyMergeTombstoneAndSignCount(t *testing.T) {
	t.Cleanup(tpm.SetProvider(newSimTPM(t)))
	ykID, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ykRec := ykID.Recipient().String()

	dirA := t.TempDir()
	dirB := t.TempDir()
	pA := filepath.Join(dirA, "vault.pkv.passkey")
	pB := filepath.Join(dirB, "vault.pkv.passkey")

	vA, err := CreateAge(pA, KindPasskey, AgeCreateOptions{
		HostLabel: "pc-a",
		ExtraRecipients: []RecipientRecord{
			{Label: "yubikey", Role: agevault.RoleYubiKey, Recipient: ykRec},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vA.Close()

	cKeep, _, err := vA.AddCredential(RPEntity{ID: "keep.example"}, UserEntity{ID: []byte("u1"), Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	cDrop, _, err := vA.AddCredential(RPEntity{ID: "drop.example"}, UserEntity{ID: []byte("u2"), Name: "bob"})
	if err != nil {
		t.Fatal(err)
	}

	rawInit, _ := os.ReadFile(pA)
	_ = os.WriteFile(pB, rawInit, 0o600)
	vB, err := OpenAge(pB, KindPasskey, []age.Identity{ykID})
	if err != nil {
		t.Fatal(err)
	}
	defer vB.Close()

	// PC A deletes drop.example; PC B increments SignCount on keep.example.
	if _, err := vA.Remove(func(c StoredCredential) bool { return bytes.Equal(c.ID, cDrop.ID) }); err != nil {
		t.Fatal(err)
	}
	if _, err := vB.BumpSignCount(cKeep.ID); err != nil {
		t.Fatal(err)
	}

	stats, err := vB.MergeFrom(vA)
	if err != nil {
		t.Fatalf("MergeFrom passkeys: %v", err)
	}
	if stats.Deleted != 1 {
		t.Fatalf("expected 1 deleted passkey, got %+v", stats)
	}
	creds := vB.List()
	if len(creds) != 1 || !bytes.Equal(creds[0].ID, cKeep.ID) || creds[0].SignCount != 1 {
		t.Fatalf("unexpected merged passkeys: %+v", creds)
	}
}
