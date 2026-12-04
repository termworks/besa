package main

// Encrypted credential store supporting passkey and password vaults.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	vaultMagic      = "PKV1"
	vaultVersion1   = 1
	vaultVersion2   = 2
	kdfIterations   = 600_000
	saltLen         = 16
	nonceLen        = 12
	headerLenV1     = 4 + 1 + saltLen + nonceLen     // 33
	headerLenV2     = 4 + 1 + 1 + saltLen + nonceLen // 34
	credentialIDLen = 32

	passwordVaultPurpose       = "secy-passwords/v1"
	legacyPasswordVaultPurpose = "llavero-passwords/v1"
)

type vaultKind string

const (
	kindPasskey  vaultKind = "passkey"
	kindPassword vaultKind = "password"
)

type unlockMode byte

const (
	modePassphrase unlockMode = 0
	modeTPM        unlockMode = 1
	modeTPMPass    unlockMode = 2
)

func (m unlockMode) String() string {
	switch m {
	case modePassphrase:
		return "passphrase"
	case modeTPM:
		return "tpm"
	case modeTPMPass:
		return "tpm+passphrase"
	default:
		return fmt.Sprintf("unknown(%d)", byte(m))
	}
}

func parseUnlockMode(s string) (unlockMode, error) {
	switch s {
	case "passphrase":
		return modePassphrase, nil
	case "tpm":
		return modeTPM, nil
	case "tpm+passphrase":
		return modeTPMPass, nil
	default:
		return 0, fmt.Errorf("unknown unlock mode %q (want passphrase, tpm, or tpm+passphrase)", s)
	}
}

func (m unlockMode) needsPassphrase() bool { return m == modePassphrase || m == modeTPMPass }
func (m unlockMode) needsTPM() bool        { return m == modeTPM || m == modeTPMPass }

var (
	errBadPassphrase = errors.New("wrong passphrase, or vault file is corrupt")
	errVaultRekeyed  = errors.New("vault was rekeyed externally; restart secy serve to unlock with the new credentials")
)

type storedCredential struct {
	ID           []byte    `json:"id"`
	RPID         string    `json:"rp_id"`
	RPName       string    `json:"rp_name,omitempty"`
	UserID       []byte    `json:"user_id"`
	UserName     string    `json:"user_name,omitempty"`
	UserDisplay  string    `json:"user_display,omitempty"`
	PrivateKey   []byte    `json:"private_key,omitempty"` // PKCS#8 (empty when level == 2)
	Level        uint8     `json:"level,omitempty"`
	LockedSecret []byte    `json:"locked_secret,omitempty"` // passphrase-wrapped PKCS#8 when level == 2
	SignCount    uint32    `json:"sign_count"`
	CreatedAt    time.Time `json:"created_at"`
}

type vaultContents struct {
	Credentials []storedCredential `json:"credentials"`
}

type passwordRecord struct {
	Name         string    `json:"name"`
	Username     string    `json:"username,omitempty"`
	URL          string    `json:"url,omitempty"`
	Password     []byte    `json:"password,omitempty"` // empty when level == 2
	Level        uint8     `json:"level,omitempty"`
	LockedSecret []byte    `json:"locked_secret,omitempty"` // passphrase-wrapped password when level == 2
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type passwordVaultContents struct {
	Purpose string           `json:"purpose"`
	Entries []passwordRecord `json:"entries"`
}

type vault struct {
	mu             sync.Mutex
	path           string
	kind           vaultKind
	key            []byte
	salt           []byte
	mode           unlockMode
	blobDigest     [32]byte
	hasBlobDigest  bool
	upgradedFromV1 bool
	contents       vaultContents
	passwords      passwordVaultContents
}

func defaultVaultPath() string {
	return defaultVaultPathFor(kindPasskey)
}

func defaultPasswordVaultPath() string {
	return defaultVaultPathFor(kindPassword)
}

func defaultVaultPathFor(kind vaultKind) string {
	dir := os.Getenv("XDG_DATA_HOME")
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".local", "share")
	}
	if kind == kindPassword {
		return filepath.Join(dir, "secy", "vault.pkv.passwords")
	}
	return filepath.Join(dir, "secy", "vault.pkv")
}

func tpmBlobPath(vaultPath string) string { return vaultPath + ".tpm" }

// deriveVaultKey derives the 32-byte AES-GCM vault key for v1 or v2 vaults.
func deriveVaultKey(mode unlockMode, salt, passphrase, tpmSecret []byte, legacyV1 bool) ([]byte, error) {
	if legacyV1 {
		if mode != modePassphrase {
			return nil, errors.New("version 1 vaults are passphrase-only")
		}
		return pbkdf2.Key(sha256.New, string(passphrase), salt, kdfIterations, 32)
	}

	var ikm []byte
	if mode.needsPassphrase() {
		stretched, err := pbkdf2.Key(sha256.New, string(passphrase), salt, kdfIterations, 32)
		if err != nil {
			return nil, err
		}
		ikm = append(ikm, stretched...)
	}
	if mode.needsTPM() {
		if len(tpmSecret) != tpmSecretLen {
			return nil, errors.New("TPM secret missing or wrong size")
		}
		ikm = append(ikm, tpmSecret...)
	}
	if len(ikm) == 0 {
		return nil, errors.New("no unlock factors available")
	}
	defer zero(ikm)

	// Cryptographic HKDF info literal for v2 vault compatibility.
	info := "passkey-vault/v2/" + mode.String()
	return hkdf.Key(sha256.New, ikm, salt, info, 32)
}

func parseVaultHeaderBytes(raw []byte) (unlockMode, error) {
	if len(raw) < headerLenV1 || string(raw[0:4]) != vaultMagic {
		return 0, errors.New("not a secy vault file")
	}
	switch raw[4] {
	case vaultVersion1:
		return modePassphrase, nil
	case vaultVersion2:
		if len(raw) < headerLenV2 {
			return 0, errors.New("vault file is truncated")
		}
		mode := unlockMode(raw[5])
		if mode != modePassphrase && mode != modeTPM && mode != modeTPMPass {
			return 0, fmt.Errorf("unsupported unlock mode %d", raw[5])
		}
		return mode, nil
	default:
		return 0, fmt.Errorf("unsupported vault version %d", raw[4])
	}
}

func readVaultHeader(path string) (unlockMode, error) {
	canonical, err := canonicalVaultPath(path)
	if err != nil {
		return 0, err
	}
	lock, err := acquireVaultLock(canonical)
	if err != nil {
		return 0, err
	}
	defer lock.release()
	if err := recoverVaultTx(canonical); err != nil {
		return 0, err
	}
	raw, err := os.ReadFile(canonical)
	if err != nil {
		return 0, err
	}
	return parseVaultHeaderBytes(raw)
}

func decryptVaultBytes(raw, tpmBlob, passphrase []byte) (plain []byte, mode unlockMode, key, salt []byte, legacyV1 bool, err error) {
	if len(raw) < headerLenV1 || string(raw[0:4]) != vaultMagic {
		return nil, 0, nil, nil, false, errors.New("not a secy vault file")
	}

	var headerLen int
	switch raw[4] {
	case vaultVersion1:
		mode, headerLen, legacyV1 = modePassphrase, headerLenV1, true
	case vaultVersion2:
		if len(raw) < headerLenV2 {
			return nil, 0, nil, nil, false, errors.New("vault file is truncated")
		}
		mode = unlockMode(raw[5])
		if mode != modePassphrase && mode != modeTPM && mode != modeTPMPass {
			return nil, 0, nil, nil, false, fmt.Errorf("unsupported unlock mode %d", raw[5])
		}
		headerLen = headerLenV2
	default:
		return nil, 0, nil, nil, false, fmt.Errorf("unsupported vault version %d", raw[4])
	}

	saltOff := headerLen - nonceLen - saltLen
	salt = append([]byte{}, raw[saltOff:saltOff+saltLen]...)
	nonce := raw[saltOff+saltLen : headerLen]
	ciphertext := raw[headerLen:]

	var tpmSecret []byte
	if mode.needsTPM() {
		if len(tpmBlob) == 0 {
			return nil, 0, nil, nil, false, errors.New("this vault is TPM-bound but its sealed blob is missing")
		}
		tpmSecret, err = unsealFromTPM(tpmBlob)
		if err != nil {
			return nil, 0, nil, nil, false, err
		}
		defer zero(tpmSecret)
	}

	key, err = deriveVaultKey(mode, salt, passphrase, tpmSecret, legacyV1)
	if err != nil {
		return nil, 0, nil, nil, false, err
	}
	plain, err = decrypt(key, nonce, raw[:headerLen], ciphertext)
	if err != nil {
		zero(key)
		if mode.needsTPM() && !mode.needsPassphrase() {
			return nil, 0, nil, nil, false, errors.New("vault will not decrypt; the sealed blob and the vault file may be from different installs")
		}
		return nil, 0, nil, nil, false, errBadPassphrase
	}

	if legacyV1 {
		upgraded, err := deriveVaultKey(mode, salt, passphrase, nil, false)
		if err != nil {
			zero(key)
			return nil, 0, nil, nil, false, err
		}
		zero(key)
		key = upgraded
	}
	return plain, mode, key, salt, legacyV1, nil
}

func encryptVaultBytesWithKey(key, salt []byte, mode unlockMode, plain []byte) ([]byte, error) {
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	header := make([]byte, 0, headerLenV2)
	header = append(header, vaultMagic...)
	header = append(header, vaultVersion2)
	header = append(header, byte(mode))
	header = append(header, salt...)
	header = append(header, nonce...)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plain, header)
	return append(header, ciphertext...), nil
}

func sealNewVaultMaterial(mode unlockMode, passphrase, plain []byte) (vaultBytes, tpmBlob, key, salt []byte, err error) {
	salt = make([]byte, saltLen)
	if _, err = rand.Read(salt); err != nil {
		return nil, nil, nil, nil, err
	}
	var tpmSecret []byte
	if mode.needsTPM() {
		tpmSecret = make([]byte, tpmSecretLen)
		if _, err = rand.Read(tpmSecret); err != nil {
			return nil, nil, nil, nil, err
		}
		defer zero(tpmSecret)
		tpmBlob, err = sealToTPM(tpmSecret)
		if err != nil {
			return nil, nil, nil, nil, err
		}
	}
	key, err = deriveVaultKey(mode, salt, passphrase, tpmSecret, false)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	vaultBytes, err = encryptVaultBytesWithKey(key, salt, mode, plain)
	if err != nil {
		zero(key)
		return nil, nil, nil, nil, err
	}
	return vaultBytes, tpmBlob, key, salt, nil
}

// decodeTypedPayload validates the vault kind marker and decodes into the typed struct.
func decodeTypedPayload(plain []byte, expectedKind vaultKind) (vaultContents, passwordVaultContents, error) {
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(plain, &rawMap); err != nil {
		return vaultContents{}, passwordVaultContents{}, fmt.Errorf("vault contents are malformed: %w", err)
	}

	var purpose string
	if rawPurpose, ok := rawMap["purpose"]; ok {
		if err := json.Unmarshal(rawPurpose, &purpose); err != nil {
			return vaultContents{}, passwordVaultContents{}, fmt.Errorf("vault purpose marker is malformed: %w", err)
		}
	}

	isPasswordPayload := purpose == passwordVaultPurpose || purpose == legacyPasswordVaultPurpose
	if purpose != "" && !isPasswordPayload {
		return vaultContents{}, passwordVaultContents{}, fmt.Errorf("unsupported vault purpose %q", purpose)
	}

	switch expectedKind {
	case kindPasskey:
		if isPasswordPayload {
			return vaultContents{}, passwordVaultContents{}, errors.New("this is a password vault, not a passkey vault")
		}
		if _, hasEntries := rawMap["entries"]; hasEntries {
			if _, hasCreds := rawMap["credentials"]; !hasCreds {
				return vaultContents{}, passwordVaultContents{}, errors.New("this is not a passkey vault")
			}
		}
		var vc vaultContents
		if err := json.Unmarshal(plain, &vc); err != nil {
			return vaultContents{}, passwordVaultContents{}, fmt.Errorf("passkey vault contents are malformed: %w", err)
		}
		return vc, passwordVaultContents{}, nil

	case kindPassword:
		if !isPasswordPayload {
			return vaultContents{}, passwordVaultContents{}, errors.New("this is a passkey vault, not a password vault")
		}
		var pc passwordVaultContents
		if err := json.Unmarshal(plain, &pc); err != nil {
			return vaultContents{}, passwordVaultContents{}, fmt.Errorf("password vault contents are malformed: %w", err)
		}
		if pc.Entries == nil {
			pc.Entries = []passwordRecord{}
		}
		pc.Purpose = passwordVaultPurpose
		return vaultContents{}, pc, nil

	default:
		return vaultContents{}, passwordVaultContents{}, fmt.Errorf("unknown vault kind %q", expectedKind)
	}
}

func (v *vault) marshalPayloadLocked() ([]byte, error) {
	if v.kind == kindPassword {
		p := v.passwords
		p.Purpose = passwordVaultPurpose
		if p.Entries == nil {
			p.Entries = []passwordRecord{}
		}
		return json.Marshal(p)
	}
	return json.Marshal(v.contents)
}

func openVault(path string, passphrase []byte) (*vault, error) {
	return openTypedVault(path, kindPasskey, passphrase)
}

func openTypedVault(path string, kind vaultKind, passphrase []byte) (*vault, error) {
	canonical, err := canonicalVaultPath(path)
	if err != nil {
		return nil, err
	}
	lock, err := acquireVaultLock(canonical)
	if err != nil {
		return nil, err
	}
	defer lock.release()
	if err := recoverVaultTx(canonical); err != nil {
		return nil, err
	}
	return openTypedVaultLocked(canonical, kind, passphrase)
}

func openTypedVaultLocked(canonical string, kind vaultKind, passphrase []byte) (*vault, error) {
	raw, err := os.ReadFile(canonical)
	if err != nil {
		return nil, err
	}
	mode, err := parseVaultHeaderBytes(raw)
	if err != nil {
		return nil, err
	}
	var tpmBlob []byte
	if mode.needsTPM() {
		tpmBlob, err = os.ReadFile(tpmBlobPath(canonical))
		if err != nil {
			return nil, fmt.Errorf("this vault is TPM-bound but its sealed blob is unreadable: %w", err)
		}
	}
	return openTypedVaultFromBytes(canonical, kind, raw, tpmBlob, passphrase)
}

func openTypedVaultFromBytes(canonical string, kind vaultKind, raw, tpmBlob, passphrase []byte) (*vault, error) {
	plain, mode, key, salt, legacyV1, err := decryptVaultBytes(raw, tpmBlob, passphrase)
	if err != nil {
		return nil, err
	}
	defer zero(plain)

	vc, pc, err := decodeTypedPayload(plain, kind)
	if err != nil {
		zero(key)
		return nil, err
	}
	v := &vault{
		path:           canonical,
		kind:           kind,
		key:            key,
		salt:           salt,
		mode:           mode,
		upgradedFromV1: legacyV1,
		contents:       vc,
		passwords:      pc,
	}
	if len(tpmBlob) > 0 {
		v.blobDigest = sha256.Sum256(tpmBlob)
		v.hasBlobDigest = true
	}
	return v, nil
}

func createVault(path string, mode unlockMode, passphrase []byte) (*vault, error) {
	return createTypedVault(path, kindPasskey, mode, passphrase)
}

func createTypedVault(path string, kind vaultKind, mode unlockMode, passphrase []byte) (*vault, error) {
	canonical, err := canonicalVaultPath(path)
	if err != nil {
		return nil, err
	}
	lock, err := acquireVaultLock(canonical)
	if err != nil {
		return nil, err
	}
	defer lock.release()
	if err := recoverVaultTx(canonical); err != nil {
		return nil, err
	}
	if _, err := os.Stat(canonical); err == nil {
		return nil, fmt.Errorf("vault already exists at %s", canonical)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	v := &vault{path: canonical, kind: kind, mode: mode}
	if kind == kindPassword {
		v.passwords = passwordVaultContents{
			Purpose: passwordVaultPurpose,
			Entries: []passwordRecord{},
		}
	}
	plain, err := v.marshalPayloadLocked()
	if err != nil {
		return nil, err
	}
	defer zero(plain)

	vaultBytes, tpmBlob, key, salt, err := sealNewVaultMaterial(mode, passphrase, plain)
	if err != nil {
		return nil, err
	}
	if err := commitVaultPair(canonical, vaultBytes, tpmBlob); err != nil {
		zero(key)
		return nil, err
	}
	v.key = key
	v.salt = salt
	if len(tpmBlob) > 0 {
		v.blobDigest = sha256.Sum256(tpmBlob)
		v.hasBlobDigest = true
	}
	return v, nil
}

// refreshFromDiskLocked reloads the latest encrypted vault state under the held OS lock.
func (v *vault) refreshFromDiskLocked() error {
	if err := recoverVaultTx(v.path); err != nil {
		return err
	}
	raw, err := os.ReadFile(v.path)
	if err != nil {
		return err
	}
	if len(raw) < headerLenV1 || string(raw[0:4]) != vaultMagic {
		return errors.New("not a secy vault file")
	}

	var (
		diskMode  unlockMode
		headerLen int
		diskV1    bool
	)
	switch raw[4] {
	case vaultVersion1:
		diskMode, headerLen, diskV1 = modePassphrase, headerLenV1, true
	case vaultVersion2:
		if len(raw) < headerLenV2 {
			return errors.New("vault file is truncated")
		}
		diskMode, headerLen = unlockMode(raw[5]), headerLenV2
	default:
		return fmt.Errorf("unsupported vault version %d", raw[4])
	}

	saltOff := headerLen - nonceLen - saltLen
	diskSalt := raw[saltOff : saltOff+saltLen]
	nonce := raw[saltOff+saltLen : headerLen]
	ciphertext := raw[headerLen:]

	rekeyed := diskMode != v.mode || !bytes.Equal(diskSalt, v.salt) || diskV1 != v.upgradedFromV1 || len(v.key) == 0
	var diskBlob []byte
	if diskMode.needsTPM() {
		diskBlob, err = os.ReadFile(tpmBlobPath(v.path))
		if err != nil {
			v.clearKeyLocked()
			return fmt.Errorf("this vault is TPM-bound but its sealed blob is unreadable: %w", err)
		}
		sum := sha256.Sum256(diskBlob)
		if !v.hasBlobDigest || sum != v.blobDigest {
			rekeyed = true
		}
	} else if v.hasBlobDigest {
		rekeyed = true
	}

	if rekeyed {
		v.clearKeyLocked()
		if diskMode == modeTPM {
			reopened, err := openTypedVaultFromBytes(v.path, v.kind, raw, diskBlob, nil)
			if err != nil {
				return fmt.Errorf("%w: %v", errVaultRekeyed, err)
			}
			v.key = reopened.key
			v.salt = reopened.salt
			v.mode = reopened.mode
			v.blobDigest = reopened.blobDigest
			v.hasBlobDigest = reopened.hasBlobDigest
			v.upgradedFromV1 = reopened.upgradedFromV1
			v.contents = reopened.contents
			v.passwords = reopened.passwords
			return nil
		}
		return errVaultRekeyed
	}

	// Decrypt using the cached key. If disk is still v1, wait — v.key was upgraded in memory.
	if diskV1 {
		// Re-reading a v1 file whose contents have not been rewritten yet; keep current snapshot.
		return nil
	}
	plain, err := decrypt(v.key, nonce, raw[:headerLen], ciphertext)
	if err != nil {
		v.clearKeyLocked()
		return errVaultRekeyed
	}
	defer zero(plain)

	vc, pc, err := decodeTypedPayload(plain, v.kind)
	if err != nil {
		return err
	}
	v.contents = vc
	v.passwords = pc
	return nil
}

func (v *vault) clearKeyLocked() {
	zero(v.key)
	v.key = nil
	v.hasBlobDigest = false
}

func (v *vault) close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.clearKeyLocked()
}

// withExclusiveTx runs fn while holding the in-process mutex, interprocess OS lock, and fresh disk state.
func (v *vault) withExclusiveTx(fn func() error) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	lock, err := acquireVaultLock(v.path)
	if err != nil {
		return err
	}
	defer lock.release()
	if err := v.refreshFromDiskLocked(); err != nil {
		return err
	}
	return fn()
}

func (v *vault) save() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	lock, err := acquireVaultLock(v.path)
	if err != nil {
		return err
	}
	defer lock.release()
	return v.saveLocked()
}

// saveLocked persists the current contents under the already-held mutex and OS lock.
func (v *vault) saveLocked() error {
	plain, err := v.marshalPayloadLocked()
	if err != nil {
		return err
	}
	defer zero(plain)

	out, err := encryptVaultBytesWithKey(v.key, v.salt, v.mode, plain)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(v.path, out, 0o600); err != nil {
		return err
	}
	v.upgradedFromV1 = false
	return nil
}

// rekey rewrites the vault under a new unlock mode/passphrase using staged verification and atomic commit.
func (v *vault) rekey(mode unlockMode, passphrase []byte) error {
	return v.withExclusiveTx(func() error {
		plain, err := v.marshalPayloadLocked()
		if err != nil {
			return err
		}
		defer zero(plain)

		newVaultBytes, newTPMBlob, newKey, newSalt, err := sealNewVaultMaterial(mode, passphrase, plain)
		if err != nil {
			return err
		}
		// Verify staged bytes decrypt cleanly and preserve every field before committing.
		check, err := openTypedVaultFromBytes(v.path, v.kind, newVaultBytes, newTPMBlob, passphrase)
		if err != nil {
			zero(newKey)
			return fmt.Errorf("staged rekey verification failed: %w", err)
		}
		defer check.close()
		if !v.equalRecordsLocked(check) {
			zero(newKey)
			return errors.New("staged rekey verification detected record mismatch")
		}

		if err := commitVaultPair(v.path, newVaultBytes, newTPMBlob); err != nil {
			zero(newKey)
			return err
		}
		zero(v.key)
		v.key = newKey
		v.salt = newSalt
		v.mode = mode
		v.upgradedFromV1 = false
		if len(newTPMBlob) > 0 {
			v.blobDigest = sha256.Sum256(newTPMBlob)
			v.hasBlobDigest = true
		} else {
			v.hasBlobDigest = false
		}
		return nil
	})
}

func (v *vault) equalRecordsLocked(other *vault) bool {
	if v.kind != other.kind {
		return false
	}
	if v.kind == kindPassword {
		return equalPasswordSlices(v.passwords.Entries, other.passwords.Entries)
	}
	return equalCredentialSlices(v.contents.Credentials, other.contents.Credentials)
}

func equalCredentialSlices(a, b []storedCredential) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i].ID, b[i].ID) ||
			a[i].RPID != b[i].RPID ||
			a[i].RPName != b[i].RPName ||
			!bytes.Equal(a[i].UserID, b[i].UserID) ||
			a[i].UserName != b[i].UserName ||
			a[i].UserDisplay != b[i].UserDisplay ||
			!bytes.Equal(a[i].PrivateKey, b[i].PrivateKey) ||
			a[i].Level != b[i].Level ||
			!bytes.Equal(a[i].LockedSecret, b[i].LockedSecret) ||
			a[i].SignCount != b[i].SignCount ||
			!a[i].CreatedAt.Equal(b[i].CreatedAt) {
			return false
		}
	}
	return true
}

func equalPasswordSlices(a, b []passwordRecord) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name ||
			a[i].Username != b[i].Username ||
			a[i].URL != b[i].URL ||
			!bytes.Equal(a[i].Password, b[i].Password) ||
			a[i].Level != b[i].Level ||
			!bytes.Equal(a[i].LockedSecret, b[i].LockedSecret) ||
			!a[i].CreatedAt.Equal(b[i].CreatedAt) ||
			!a[i].UpdatedAt.Equal(b[i].UpdatedAt) {
			return false
		}
	}
	return true
}

func decrypt(key, nonce, aad, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}

func (v *vault) addCredential(rp rpEntity, user userEntity) (*storedCredential, *ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	id := make([]byte, credentialIDLen)
	if _, err := rand.Read(id); err != nil {
		return nil, nil, err
	}

	cred := storedCredential{
		ID:          id,
		RPID:        rp.ID,
		RPName:      rp.Name,
		UserID:      user.ID,
		UserName:    user.Name,
		UserDisplay: user.DisplayName,
		PrivateKey:  pkcs8,
		SignCount:   0,
		CreatedAt:   time.Now().UTC(),
	}

	err = v.withExclusiveTx(func() error {
		replaced := false
		for i := range v.contents.Credentials {
			c := &v.contents.Credentials[i]
			if c.RPID == rp.ID && bytes.Equal(c.UserID, user.ID) {
				v.contents.Credentials[i] = cred
				replaced = true
				break
			}
		}
		if !replaced {
			v.contents.Credentials = append(v.contents.Credentials, cred)
		}
		return v.saveLocked()
	})
	if err != nil {
		return nil, nil, err
	}
	return &cred, priv, nil
}

// addCredentialIfNotExcluded rechecks excludeList under the write lock before persisting.
func (v *vault) addCredentialIfNotExcluded(rp rpEntity, user userEntity, exclude []credentialDescriptor) (*storedCredential, *ecdsa.PrivateKey, bool, error) {
	return v.addCredentialWithLevel(rp, user, exclude, levelTPMOnly)
}

func (v *vault) addCredentialWithLevel(rp rpEntity, user userEntity, exclude []credentialDescriptor, level uint8) (*storedCredential, *ecdsa.PrivateKey, bool, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, false, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, false, err
	}
	id := make([]byte, credentialIDLen)
	if _, err := rand.Read(id); err != nil {
		return nil, nil, false, err
	}

	cred := storedCredential{
		ID:          id,
		RPID:        rp.ID,
		RPName:      rp.Name,
		UserID:      user.ID,
		UserName:    user.Name,
		UserDisplay: user.DisplayName,
		PrivateKey:  pkcs8,
		Level:       level,
		SignCount:   0,
		CreatedAt:   time.Now().UTC(),
	}

	excluded := false
	err = v.withExclusiveTx(func() error {
		for _, c := range v.contents.Credentials {
			if c.RPID == rp.ID && matchesAllowList(c.ID, exclude) {
				excluded = true
				return nil
			}
		}
		replaced := false
		for i := range v.contents.Credentials {
			c := &v.contents.Credentials[i]
			if c.RPID == rp.ID && bytes.Equal(c.UserID, user.ID) {
				v.contents.Credentials[i] = cred
				replaced = true
				break
			}
		}
		if !replaced {
			v.contents.Credentials = append(v.contents.Credentials, cred)
		}
		return v.saveLocked()
	})
	if err != nil || excluded {
		return nil, nil, excluded, err
	}
	return &cred, priv, false, nil
}

func (v *vault) findForRP(rpID string, allow []credentialDescriptor) []storedCredential {
	var out []storedCredential
	if err := v.withExclusiveTx(func() error {
		for _, c := range v.contents.Credentials {
			if c.RPID != rpID {
				continue
			}
			if len(allow) > 0 && !matchesAllowList(c.ID, allow) {
				continue
			}
			out = append(out, cloneCredential(c))
		}
		return nil
	}); err != nil {
		return nil
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func matchesAllowList(id []byte, allow []credentialDescriptor) bool {
	for _, d := range allow {
		if bytes.Equal(d.ID, id) {
			return true
		}
	}
	return false
}

func (v *vault) hasCredentialFor(rpID string, exclude []credentialDescriptor) bool {
	found := false
	_ = v.withExclusiveTx(func() error {
		for _, c := range v.contents.Credentials {
			if c.RPID == rpID && matchesAllowList(c.ID, exclude) {
				found = true
				return nil
			}
		}
		return nil
	})
	return found
}

func (v *vault) bumpSignCount(id []byte) (uint32, error) {
	var count uint32
	err := v.withExclusiveTx(func() error {
		for i := range v.contents.Credentials {
			if bytes.Equal(v.contents.Credentials[i].ID, id) {
				v.contents.Credentials[i].SignCount++
				count = v.contents.Credentials[i].SignCount
				return v.saveLocked()
			}
		}
		return errors.New("credential not found")
	})
	return count, err
}

// signAssertionTx revalidates the chosen credential, persists its bumped counter, and signs atomically under lock.
func (v *vault) signAssertionTx(rpID string, credID []byte, allow []credentialDescriptor, clientDataHash []byte) (storedCredential, uint32, []byte, []byte, error) {
	return v.signAssertionTxWithKey(rpID, credID, allow, clientDataHash, nil)
}

func (v *vault) signAssertionTxWithKey(rpID string, credID []byte, allow []credentialDescriptor, clientDataHash []byte, entryPassphrase []byte) (storedCredential, uint32, []byte, []byte, error) {
	var (
		chosen   storedCredential
		count    uint32
		authData []byte
		sig      []byte
	)
	err := v.withExclusiveTx(func() error {
		idx := -1
		for i := range v.contents.Credentials {
			c := v.contents.Credentials[i]
			if c.RPID == rpID && bytes.Equal(c.ID, credID) {
				if len(allow) > 0 && !matchesAllowList(c.ID, allow) {
					continue
				}
				idx = i
				break
			}
		}
		if idx < 0 {
			return errors.New("credential no longer present in vault")
		}
		c := v.contents.Credentials[idx]
		rawKey := c.PrivateKey
		if c.Level == levelTPMPAMPhrase {
			unwrapped, uErr := unsealEntrySecret(kindPasskey, passkeyEntryIdentity(c.ID), entryPassphrase, c.LockedSecret)
			if uErr != nil {
				return fmt.Errorf("unlocking level-2 passkey: %w", uErr)
			}
			defer zero(unwrapped)
			rawKey = unwrapped
		}
		priv, err := parsePrivateKey(rawKey)
		if err != nil {
			return fmt.Errorf("stored key unusable: %w", err)
		}

		v.contents.Credentials[idx].SignCount++
		count = v.contents.Credentials[idx].SignCount
		chosen = cloneCredential(v.contents.Credentials[idx])
		if err := v.saveLocked(); err != nil {
			return fmt.Errorf("persisting sign count: %w", err)
		}

		authData = buildAuthData(rpID, flagUserPresent|flagUserVerified, count, nil)
		signed := append(append([]byte{}, authData...), clientDataHash...)
		digest := sha256.Sum256(signed)
		sig, err = ecdsa.SignASN1(rand.Reader, priv, digest[:])
		if err != nil {
			return fmt.Errorf("signing assertion: %w", err)
		}
		return nil
	})
	return chosen, count, authData, sig, err
}

func (v *vault) list() []storedCredential {
	var out []storedCredential
	_ = v.withExclusiveTx(func() error {
		out = make([]storedCredential, len(v.contents.Credentials))
		for i, c := range v.contents.Credentials {
			out[i] = cloneCredential(c)
		}
		return nil
	})
	return out
}

func (v *vault) remove(pred func(storedCredential) bool) ([]storedCredential, error) {
	var gone []storedCredential
	err := v.withExclusiveTx(func() error {
		var kept []storedCredential
		for _, c := range v.contents.Credentials {
			if pred(c) {
				gone = append(gone, cloneCredential(c))
			} else {
				kept = append(kept, c)
			}
		}
		if len(gone) == 0 {
			return nil
		}
		v.contents.Credentials = kept
		return v.saveLocked()
	})
	if err != nil {
		return nil, err
	}
	return gone, nil
}

func (v *vault) count() int {
	n := 0
	_ = v.withExclusiveTx(func() error {
		if v.kind == kindPassword {
			n = len(v.passwords.Entries)
		} else {
			n = len(v.contents.Credentials)
		}
		return nil
	})
	return n
}

func (v *vault) maxLevelLocked() uint8 {
	var maxL uint8
	if v.kind == kindPassword {
		for _, e := range v.passwords.Entries {
			if e.Level > maxL {
				maxL = e.Level
			}
		}
	} else {
		for _, c := range v.contents.Credentials {
			if c.Level > maxL {
				maxL = c.Level
			}
		}
	}
	return maxL
}

func (v *vault) maxLevel() uint8 {
	var maxL uint8
	if err := v.withExclusiveTx(func() error {
		maxL = v.maxLevelLocked()
		return nil
	}); err != nil {
		v.mu.Lock()
		maxL = v.maxLevelLocked()
		v.mu.Unlock()
	}
	return maxL
}

func cloneCredential(c storedCredential) storedCredential {
	out := c
	out.ID = append([]byte(nil), c.ID...)
	out.UserID = append([]byte(nil), c.UserID...)
	out.PrivateKey = append([]byte(nil), c.PrivateKey...)
	out.LockedSecret = append([]byte(nil), c.LockedSecret...)
	return out
}

func clonePasswordRecord(r passwordRecord) passwordRecord {
	out := r
	out.Password = append([]byte(nil), r.Password...)
	out.LockedSecret = append([]byte(nil), r.LockedSecret...)
	return out
}

func parsePrivateKey(pkcs8 []byte) (*ecdsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("stored key is not ECDSA")
	}
	if priv.Curve != elliptic.P256() {
		return nil, errors.New("stored key is not P-256")
	}
	if _, err := priv.ECDH(); err != nil {
		return nil, fmt.Errorf("stored key is invalid: %w", err)
	}
	return priv, nil
}
