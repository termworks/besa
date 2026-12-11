package vault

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
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"filippo.io/age"

	"github.com/termworks/besa/src/pkg/agevault"
	"github.com/termworks/besa/src/pkg/harden"
	"github.com/termworks/besa/src/pkg/tpm"
)

const (
	vaultMagic      = "PKV1"
	vaultVersion1   = 1
	vaultVersion2   = 2
	kdfIterations   = 600_000
	saltLen         = 16
	nonceLen        = 12
	headerLenV1     = 4 + 1 + saltLen + nonceLen
	headerLenV2     = 4 + 1 + 1 + saltLen + nonceLen
	credentialIDLen = 32

	passwordVaultPurpose           = "besa-passwords/v1"
	legacySecyPasswordVaultPurpose = "secy-passwords/v1"
	legacyPasswordVaultPurpose     = "llavero-passwords/v1"

	FlagUserPresent  = 0x01
	FlagUserVerified = 0x04
	FlagAttestedData = 0x40
)

// Kind identifies whether a vault stores passkeys or passwords.
type Kind string

const (
	KindPasskey  Kind = "passkey"
	KindPassword Kind = "password"
)

// UnlockMode selects the factors required to derive the vault encryption key.
type UnlockMode byte

const (
	ModePassphrase UnlockMode = 0
	ModeTPM        UnlockMode = 1
	ModeTPMPass    UnlockMode = 2
	ModeAge        UnlockMode = 3
)

func (m UnlockMode) String() string {
	switch m {
	case ModePassphrase:
		return "passphrase"
	case ModeTPM:
		return "tpm"
	case ModeTPMPass:
		return "tpm+passphrase"
	case ModeAge:
		return "age"
	default:
		return fmt.Sprintf("unknown(%d)", byte(m))
	}
}

// ParseUnlockMode parses passphrase, tpm, tpm+passphrase, or age.
func ParseUnlockMode(s string) (UnlockMode, error) {
	switch s {
	case "passphrase":
		return ModePassphrase, nil
	case "tpm":
		return ModeTPM, nil
	case "tpm+passphrase":
		return ModeTPMPass, nil
	case "age":
		return ModeAge, nil
	default:
		return 0, fmt.Errorf("unknown unlock mode %q (want passphrase, tpm, tpm+passphrase, or age)", s)
	}
}

func (m UnlockMode) NeedsPassphrase() bool { return m == ModePassphrase || m == ModeTPMPass }
func (m UnlockMode) NeedsTPM() bool        { return m == ModeTPM || m == ModeTPMPass }
func (m UnlockMode) IsAge() bool           { return m == ModeAge }

var (
	ErrBadPassphrase = errors.New("wrong passphrase, or vault file is corrupt")
	ErrVaultRekeyed  = errors.New("vault was rekeyed externally; restart besa serve to unlock with the new credentials")
)

// RPEntity describes a WebAuthn relying party.
type RPEntity struct {
	ID   string `cbor:"id"`
	Name string `cbor:"name,omitempty"`
}

// UserEntity describes a WebAuthn user account.
type UserEntity struct {
	ID          []byte `cbor:"id"`
	Name        string `cbor:"name,omitempty"`
	DisplayName string `cbor:"displayName,omitempty"`
}

// CredentialDescriptor identifies a WebAuthn credential in allow/exclude lists.
type CredentialDescriptor struct {
	Type string `cbor:"type"`
	ID   []byte `cbor:"id"`
}

// StoredCredential holds one passkey record inside the passkey vault.
type StoredCredential struct {
	ID             []byte    `json:"id"`
	Group          string    `json:"group,omitempty"`
	RPID           string    `json:"rp_id"`
	RPName         string    `json:"rp_name,omitempty"`
	UserID         []byte    `json:"user_id"`
	UserName       string    `json:"user_name,omitempty"`
	UserDisplay    string    `json:"user_display,omitempty"`
	PrivateKey     []byte    `json:"private_key,omitempty"`
	Level          uint8     `json:"level,omitempty"`
	LockedSecret   []byte    `json:"locked_secret,omitempty"`
	RecoverySecret []byte    `json:"recovery_secret,omitempty"`
	SignCount      uint32    `json:"sign_count"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at,omitempty"`
}

// RecipientRecord describes one age recipient configured on a ModeAge vault.
type RecipientRecord struct {
	Label     string    `json:"label"`
	Role      string    `json:"role"`
	Recipient string    `json:"recipient"`
	PCRs      []int     `json:"pcrs,omitempty"`
	AddedAt   time.Time `json:"added_at"`
}

// Tombstone records a deleted entry so multi-machine merges propagate deletions.
type Tombstone struct {
	Key       string    `json:"key"`
	DeletedAt time.Time `json:"deleted_at"`
}

type vaultContents struct {
	Recipients          []RecipientRecord  `json:"recipients,omitempty"`
	RecipientTombstones []Tombstone        `json:"recipient_tombstones,omitempty"`
	Credentials         []StoredCredential `json:"credentials"`
	Tombstones          []Tombstone        `json:"tombstones,omitempty"`
}

// PasswordRecord holds one password entry inside the password vault.
type PasswordRecord struct {
	Name           string            `json:"name"`
	Username       string            `json:"username,omitempty"`
	URL            string            `json:"url,omitempty"`
	Attributes     map[string]string `json:"attributes,omitempty"`
	ContentType    string            `json:"content_type,omitempty"`
	Password       []byte            `json:"password,omitempty"`
	Level          uint8             `json:"level,omitempty"`
	LockedSecret   []byte            `json:"locked_secret,omitempty"`
	RecoverySecret []byte            `json:"recovery_secret,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

type passwordVaultContents struct {
	Purpose             string            `json:"purpose"`
	Recipients          []RecipientRecord `json:"recipients,omitempty"`
	RecipientTombstones []Tombstone       `json:"recipient_tombstones,omitempty"`
	Entries             []PasswordRecord  `json:"entries"`
	Tombstones          []Tombstone       `json:"tombstones,omitempty"`
}

// Vault manages an encrypted passkey or password file on disk.
type Vault struct {
	mu             sync.Mutex
	path           string
	kind           Kind
	key            []byte
	salt           []byte
	mode           UnlockMode
	ageIDs         []age.Identity
	ageDir         string
	blobDigest     [32]byte
	hasBlobDigest  bool
	upgradedFromV1 bool
	contents       vaultContents
	passwords      passwordVaultContents
}

func DefaultPath() string         { return DefaultPathFor(KindPasskey) }
func DefaultPasswordPath() string { return DefaultPathFor(KindPassword) }

// DefaultPathFor returns the XDG data path for a passkey or password vault.
func DefaultPathFor(kind Kind) string {
	dir := os.Getenv("XDG_DATA_HOME")
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".local", "share")
	}
	if kind == KindPassword {
		return filepath.Join(dir, "besa", "vault.pkv.password")
	}
	return filepath.Join(dir, "besa", "vault.pkv.passkey")
}

// TPMBlobPath returns the companion TPM blob path for vaultPath.
func TPMBlobPath(vaultPath string) string { return vaultPath + ".tpm" }

// CredIDPrefix returns the first 8 bytes of a credential ID as lowercase hex.
func CredIDPrefix(id []byte) string {
	n := 8
	if len(id) < n {
		n = len(id)
	}
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%x", id[:n])
}

// IsPlausibleRPID rejects sentinel RP IDs such as ".dummy" or paths.
func IsPlausibleRPID(id string) bool {
	if id == "" || strings.HasPrefix(id, ".") || strings.HasSuffix(id, ".") {
		return false
	}
	if strings.Contains(id, "..") || strings.ContainsAny(id, " /\\:") {
		return false
	}
	return true
}

// BuildAuthData constructs WebAuthn authenticatorData bytes.
func BuildAuthData(rpID string, flags byte, signCount uint32, attested []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := make([]byte, 0, 37+len(attested))
	out = append(out, h[:]...)
	out = append(out, flags)
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], signCount)
	out = append(out, c[:]...)
	out = append(out, attested...)
	return out
}

func deriveVaultKey(mode UnlockMode, salt, passphrase, tpmSecret []byte, legacyV1 bool) ([]byte, error) {
	if legacyV1 {
		if mode != ModePassphrase {
			return nil, errors.New("version 1 vaults are passphrase-only")
		}
		return pbkdf2.Key(sha256.New, string(passphrase), salt, kdfIterations, 32)
	}

	var ikm []byte
	if mode.NeedsPassphrase() {
		stretched, err := pbkdf2.Key(sha256.New, string(passphrase), salt, kdfIterations, 32)
		if err != nil {
			return nil, err
		}
		ikm = append(ikm, stretched...)
	}
	if mode.NeedsTPM() {
		if len(tpmSecret) != tpm.SecretLen {
			return nil, errors.New("TPM secret missing or wrong size")
		}
		ikm = append(ikm, tpmSecret...)
	}
	if len(ikm) == 0 {
		return nil, errors.New("no unlock factors available")
	}
	defer harden.Zero(ikm)

	info := "passkey-vault/v2/" + mode.String()
	return hkdf.Key(sha256.New, ikm, salt, info, 32)
}

// ParseHeaderBytes parses the unlock mode from raw vault file bytes.
func ParseHeaderBytes(raw []byte) (UnlockMode, error) {
	if agevault.IsAgeFile(raw) {
		return ModeAge, nil
	}
	if len(raw) < headerLenV1 || string(raw[0:4]) != vaultMagic {
		return 0, errors.New("not a besa vault file")
	}
	switch raw[4] {
	case vaultVersion1:
		return ModePassphrase, nil
	case vaultVersion2:
		if len(raw) < headerLenV2 {
			return 0, errors.New("vault file is truncated")
		}
		mode := UnlockMode(raw[5])
		if mode != ModePassphrase && mode != ModeTPM && mode != ModeTPMPass {
			return 0, fmt.Errorf("unsupported unlock mode %d", raw[5])
		}
		return mode, nil
	default:
		return 0, fmt.Errorf("unsupported vault version %d", raw[4])
	}
}

// ReadHeader recovers any pending transaction and returns the vault unlock mode.
func ReadHeader(path string) (UnlockMode, error) {
	canonical, err := CanonicalPath(path)
	if err != nil {
		return 0, err
	}
	lock, err := AcquireLock(canonical)
	if err != nil {
		return 0, err
	}
	defer lock.Release()
	if err := RecoverTx(canonical); err != nil {
		return 0, err
	}
	raw, err := os.ReadFile(canonical)
	if err != nil {
		return 0, err
	}
	return ParseHeaderBytes(raw)
}

func decryptVaultBytes(raw, tpmBlob, passphrase []byte) (plain []byte, mode UnlockMode, key, salt []byte, legacyV1 bool, err error) {
	if len(raw) < headerLenV1 || string(raw[0:4]) != vaultMagic {
		return nil, 0, nil, nil, false, errors.New("not a besa vault file")
	}

	var headerLen int
	switch raw[4] {
	case vaultVersion1:
		mode, headerLen, legacyV1 = ModePassphrase, headerLenV1, true
	case vaultVersion2:
		if len(raw) < headerLenV2 {
			return nil, 0, nil, nil, false, errors.New("vault file is truncated")
		}
		mode = UnlockMode(raw[5])
		if mode != ModePassphrase && mode != ModeTPM && mode != ModeTPMPass {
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
	if mode.NeedsTPM() {
		if len(tpmBlob) == 0 {
			return nil, 0, nil, nil, false, errors.New("this vault is TPM-bound but its sealed blob is missing")
		}
		tpmSecret, err = tpm.Unseal(tpmBlob)
		if err != nil {
			return nil, 0, nil, nil, false, err
		}
		defer harden.Zero(tpmSecret)
	}

	key, err = deriveVaultKey(mode, salt, passphrase, tpmSecret, legacyV1)
	if err != nil {
		return nil, 0, nil, nil, false, err
	}
	plain, err = decrypt(key, nonce, raw[:headerLen], ciphertext)
	if err != nil {
		harden.Zero(key)
		if mode.NeedsTPM() && !mode.NeedsPassphrase() {
			return nil, 0, nil, nil, false, errors.New("vault will not decrypt; the sealed blob and the vault file may be from different installs")
		}
		return nil, 0, nil, nil, false, ErrBadPassphrase
	}

	if legacyV1 {
		upgraded, err := deriveVaultKey(mode, salt, passphrase, nil, false)
		if err != nil {
			harden.Zero(key)
			return nil, 0, nil, nil, false, err
		}
		harden.Zero(key)
		key = upgraded
	}
	return plain, mode, key, salt, legacyV1, nil
}

func encryptVaultBytesWithKey(key, salt []byte, mode UnlockMode, plain []byte) ([]byte, error) {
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

// SealNewMaterial creates fresh vault bytes and optional TPM blob for plain JSON.
func SealNewMaterial(mode UnlockMode, passphrase, plain []byte) (vaultBytes, tpmBlob, key, salt []byte, err error) {
	salt = make([]byte, saltLen)
	if _, err = rand.Read(salt); err != nil {
		return nil, nil, nil, nil, err
	}
	var tpmSecret []byte
	if mode.NeedsTPM() {
		tpmSecret = make([]byte, tpm.SecretLen)
		if _, err = rand.Read(tpmSecret); err != nil {
			return nil, nil, nil, nil, err
		}
		defer harden.Zero(tpmSecret)
		tpmBlob, err = tpm.Seal(tpmSecret)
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
		harden.Zero(key)
		return nil, nil, nil, nil, err
	}
	return vaultBytes, tpmBlob, key, salt, nil
}

func decodeTypedPayload(plain []byte, expectedKind Kind) (vaultContents, passwordVaultContents, error) {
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

	isPasswordPayload := purpose == passwordVaultPurpose || purpose == legacySecyPasswordVaultPurpose || purpose == legacyPasswordVaultPurpose
	if purpose != "" && !isPasswordPayload {
		return vaultContents{}, passwordVaultContents{}, fmt.Errorf("unsupported vault purpose %q", purpose)
	}

	switch expectedKind {
	case KindPasskey:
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

	case KindPassword:
		if !isPasswordPayload {
			return vaultContents{}, passwordVaultContents{}, errors.New("this is a passkey vault, not a password vault")
		}
		var pc passwordVaultContents
		if err := json.Unmarshal(plain, &pc); err != nil {
			return vaultContents{}, passwordVaultContents{}, fmt.Errorf("password vault contents are malformed: %w", err)
		}
		if pc.Entries == nil {
			pc.Entries = []PasswordRecord{}
		}
		pc.Purpose = passwordVaultPurpose
		return vaultContents{}, pc, nil

	default:
		return vaultContents{}, passwordVaultContents{}, fmt.Errorf("unknown vault kind %q", expectedKind)
	}
}

func (v *Vault) marshalPayloadLocked() ([]byte, error) {
	if v.kind == KindPassword {
		p := v.passwords
		p.Purpose = passwordVaultPurpose
		if p.Entries == nil {
			p.Entries = []PasswordRecord{}
		}
		return json.Marshal(p)
	}
	return json.Marshal(v.contents)
}

// Open opens a passkey vault at path.
func Open(path string, passphrase []byte) (*Vault, error) {
	return OpenTyped(path, KindPasskey, passphrase)
}

// OpenTyped opens a vault of kind at path under lock, recovering interrupted transactions first.
func OpenTyped(path string, kind Kind, passphrase []byte) (*Vault, error) {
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
	return OpenTypedLocked(canonical, kind, passphrase)
}

// OpenTypedLocked opens a vault assuming the caller holds its lock.
func OpenTypedLocked(canonical string, kind Kind, passphrase []byte) (*Vault, error) {
	raw, err := os.ReadFile(canonical)
	if err != nil {
		return nil, err
	}
	mode, err := ParseHeaderBytes(raw)
	if err != nil {
		return nil, err
	}
	var tpmBlob []byte
	if mode.NeedsTPM() {
		tpmBlob, err = os.ReadFile(TPMBlobPath(canonical))
		if err != nil {
			return nil, fmt.Errorf("this vault is TPM-bound but its sealed blob is unreadable: %w", err)
		}
	}
	return OpenTypedFromBytes(canonical, kind, raw, tpmBlob, passphrase)
}

// OpenTypedFromBytes decrypts and validates a vault directly from raw bytes in memory.
func OpenTypedFromBytes(canonical string, kind Kind, raw, tpmBlob, passphrase []byte) (*Vault, error) {
	plain, mode, key, salt, legacyV1, err := decryptVaultBytes(raw, tpmBlob, passphrase)
	if err != nil {
		return nil, err
	}
	defer harden.Zero(plain)

	vc, pc, err := decodeTypedPayload(plain, kind)
	if err != nil {
		harden.Zero(key)
		return nil, err
	}
	v := &Vault{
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

// Create creates a new passkey vault at path.
func Create(path string, mode UnlockMode, passphrase []byte) (*Vault, error) {
	return CreateTyped(path, KindPasskey, mode, passphrase)
}

// CreateTyped creates a new empty vault of kind at path.
func CreateTyped(path string, kind Kind, mode UnlockMode, passphrase []byte) (*Vault, error) {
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

	v := &Vault{path: canonical, kind: kind, mode: mode}
	if kind == KindPassword {
		v.passwords = passwordVaultContents{
			Purpose: passwordVaultPurpose,
			Entries: []PasswordRecord{},
		}
	}
	plain, err := v.marshalPayloadLocked()
	if err != nil {
		return nil, err
	}
	defer harden.Zero(plain)

	vaultBytes, tpmBlob, key, salt, err := SealNewMaterial(mode, passphrase, plain)
	if err != nil {
		return nil, err
	}
	if err := CommitPair(canonical, vaultBytes, tpmBlob); err != nil {
		harden.Zero(key)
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

func (v *Vault) Mode() UnlockMode {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.mode
}

func (v *Vault) HasKey() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.key) > 0 || len(v.ageIDs) > 0
}

// SetCredentials replaces the passkey list in memory and saves to disk.
func (v *Vault) SetCredentials(creds []StoredCredential) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	lock, err := AcquireLock(v.path)
	if err != nil {
		return err
	}
	defer lock.Release()
	v.contents.Credentials = append([]StoredCredential(nil), creds...)
	return v.saveLocked()
}

func (v *Vault) refreshFromDiskLocked() error {
	if err := RecoverTx(v.path); err != nil {
		return err
	}
	raw, err := os.ReadFile(v.path)
	if err != nil {
		return err
	}
	if agevault.IsAgeFile(raw) {
		return v.refreshAgeFromDiskLocked(raw)
	}
	if len(raw) < headerLenV1 || string(raw[0:4]) != vaultMagic {
		return errors.New("not a besa vault file")
	}

	var (
		diskMode  UnlockMode
		headerLen int
		diskV1    bool
	)
	switch raw[4] {
	case vaultVersion1:
		diskMode, headerLen, diskV1 = ModePassphrase, headerLenV1, true
	case vaultVersion2:
		if len(raw) < headerLenV2 {
			return errors.New("vault file is truncated")
		}
		diskMode, headerLen = UnlockMode(raw[5]), headerLenV2
	default:
		return fmt.Errorf("unsupported vault version %d", raw[4])
	}

	saltOff := headerLen - nonceLen - saltLen
	diskSalt := raw[saltOff : saltOff+saltLen]
	nonce := raw[saltOff+saltLen : headerLen]
	ciphertext := raw[headerLen:]

	rekeyed := diskMode != v.mode || !bytes.Equal(diskSalt, v.salt) || diskV1 != v.upgradedFromV1 || len(v.key) == 0
	var diskBlob []byte
	if diskMode.NeedsTPM() {
		diskBlob, err = os.ReadFile(TPMBlobPath(v.path))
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
		if diskMode == ModeTPM {
			reopened, err := OpenTypedFromBytes(v.path, v.kind, raw, diskBlob, nil)
			if err != nil {
				return fmt.Errorf("%w: %v", ErrVaultRekeyed, err)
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
		return ErrVaultRekeyed
	}

	if diskV1 {
		return nil
	}
	plain, err := decrypt(v.key, nonce, raw[:headerLen], ciphertext)
	if err != nil {
		v.clearKeyLocked()
		return ErrVaultRekeyed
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

func (v *Vault) clearKeyLocked() {
	harden.Zero(v.key)
	v.key = nil
	v.ageIDs = nil
	v.hasBlobDigest = false
}

// Close zeros cached key material in memory.
func (v *Vault) Close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.clearKeyLocked()
}

// WithExclusiveTx executes fn under the in-process mutex, OS lock, and refreshed disk state.
func (v *Vault) WithExclusiveTx(fn func() error) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	lock, err := AcquireLock(v.path)
	if err != nil {
		return err
	}
	defer lock.Release()
	if err := v.refreshFromDiskLocked(); err != nil {
		return err
	}
	return fn()
}

func (v *Vault) saveLocked() error {
	plain, err := v.marshalPayloadLocked()
	if err != nil {
		return err
	}
	defer harden.Zero(plain)

	if v.mode == ModeAge {
		recs := v.outerRecipientStringsLocked()
		out, err := agevault.Encrypt(plain, recs)
		if err != nil {
			return err
		}
		if err := WriteFileAtomic(v.path, out, 0o600); err != nil {
			return err
		}
		v.upgradedFromV1 = false
		return nil
	}

	out, err := encryptVaultBytesWithKey(v.key, v.salt, v.mode, plain)
	if err != nil {
		return err
	}
	if err := WriteFileAtomic(v.path, out, 0o600); err != nil {
		return err
	}
	v.upgradedFromV1 = false
	return nil
}

// Rekey re-encrypts the vault under a new unlock mode and optional passphrase.
func (v *Vault) Rekey(mode UnlockMode, passphrase []byte) error {
	_, err := v.rekeyInternal(mode, passphrase, false, "")
	return err
}

// RekeyWithBackup writes a recovery backup and re-encrypts the vault atomically.
func (v *Vault) RekeyWithBackup(mode UnlockMode, passphrase []byte, backupPath string) (string, error) {
	return v.rekeyInternal(mode, passphrase, true, backupPath)
}

func (v *Vault) rekeyInternal(mode UnlockMode, passphrase []byte, writeBackup bool, backupPath string) (string, error) {
	var backupWritten string
	err := v.WithExclusiveTx(func() error {
		plain, err := v.marshalPayloadLocked()
		if err != nil {
			return err
		}
		defer harden.Zero(plain)

		newVaultBytes, newTPMBlob, newKey, newSalt, err := SealNewMaterial(mode, passphrase, plain)
		if err != nil {
			return err
		}
		defer harden.Zero(newKey)

		check, err := OpenTypedFromBytes(v.path, v.kind, newVaultBytes, newTPMBlob, passphrase)
		if err != nil {
			return fmt.Errorf("staged rekey verification failed: %w", err)
		}
		stagedMatch := v.EqualRecords(check)
		check.Close()
		if !stagedMatch {
			return errors.New("staged rekey verification detected record mismatch")
		}

		if writeBackup {
			backupWritten, err = WriteBackupFromLiveLocked(v.path, v.kind, backupPath)
			if err != nil {
				return fmt.Errorf("creating pre-rekey recovery backup: %w", err)
			}
		}

		if err := CommitPair(v.path, newVaultBytes, newTPMBlob); err != nil {
			if backupWritten != "" {
				return fmt.Errorf("committing rekeyed vault (recovery backup at %s): %w", backupWritten, err)
			}
			return err
		}

		if writeBackup {
			liveCheck, err := OpenTypedLocked(v.path, v.kind, passphrase)
			if err != nil {
				return fmt.Errorf("verifying committed rekeyed vault (restore from %s): %w", backupWritten, err)
			}
			liveMatch := v.EqualRecords(liveCheck)
			liveCheck.Close()
			if !liveMatch {
				return fmt.Errorf("committed rekeyed vault record mismatch (restore from %s)", backupWritten)
			}
		}

		v.clearKeyLocked()
		v.key = append([]byte(nil), newKey...)
		v.salt = newSalt
		v.mode = mode
		v.upgradedFromV1 = false
		if len(newTPMBlob) > 0 {
			v.blobDigest = sha256.Sum256(newTPMBlob)
			v.hasBlobDigest = true
		}
		return nil
	})
	return backupWritten, err
}

// SnapshotBackupBytes returns a consistent encrypted backup bundle under lock.
func (v *Vault) SnapshotBackupBytes() ([]byte, UnlockMode, error) {
	var (
		bundleBytes []byte
		mode        UnlockMode
	)
	err := v.WithExclusiveTx(func() error {
		vaultBytes, rErr := os.ReadFile(v.path)
		if rErr != nil {
			return fmt.Errorf("reading live vault for backup: %w", rErr)
		}
		m, hErr := ParseHeaderBytes(vaultBytes)
		if hErr != nil {
			return hErr
		}
		mode = m
		var tpmBlob []byte
		if mode.NeedsTPM() {
			tpmBlob, rErr = os.ReadFile(TPMBlobPath(v.path))
			if rErr != nil {
				return fmt.Errorf("reading TPM blob for backup: %w", rErr)
			}
		}
		bundleBytes, rErr = BuildBackupBytes(v.kind, mode, vaultBytes, tpmBlob)
		return rErr
	})
	return bundleBytes, mode, err
}

// EqualRecords compares in-memory records of two vaults of the same kind.
func (v *Vault) EqualRecords(other *Vault) bool {
	if v.kind != other.kind {
		return false
	}
	if v.kind == KindPassword {
		return equalPasswordSlices(v.passwords.Entries, other.passwords.Entries)
	}
	return equalCredentialSlices(v.contents.Credentials, other.contents.Credentials)
}

func equalCredentialSlices(a, b []StoredCredential) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i].ID, b[i].ID) ||
			a[i].Group != b[i].Group ||
			a[i].RPID != b[i].RPID ||
			a[i].RPName != b[i].RPName ||
			!bytes.Equal(a[i].UserID, b[i].UserID) ||
			a[i].UserName != b[i].UserName ||
			a[i].UserDisplay != b[i].UserDisplay ||
			!bytes.Equal(a[i].PrivateKey, b[i].PrivateKey) ||
			a[i].Level != b[i].Level ||
			!bytes.Equal(a[i].LockedSecret, b[i].LockedSecret) ||
			!bytes.Equal(a[i].RecoverySecret, b[i].RecoverySecret) ||
			a[i].SignCount != b[i].SignCount ||
			!a[i].CreatedAt.Equal(b[i].CreatedAt) {
			return false
		}
	}
	return true
}

func equalPasswordSlices(a, b []PasswordRecord) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name ||
			a[i].Username != b[i].Username ||
			a[i].URL != b[i].URL ||
			a[i].ContentType != b[i].ContentType ||
			!equalStringMaps(a[i].Attributes, b[i].Attributes) ||
			!bytes.Equal(a[i].Password, b[i].Password) ||
			a[i].Level != b[i].Level ||
			!bytes.Equal(a[i].LockedSecret, b[i].LockedSecret) ||
			!bytes.Equal(a[i].RecoverySecret, b[i].RecoverySecret) ||
			!a[i].CreatedAt.Equal(b[i].CreatedAt) ||
			!a[i].UpdatedAt.Equal(b[i].UpdatedAt) {
			return false
		}
	}
	return true
}

func equalStringMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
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

// AddCredential generates a new P-256 passkey at level 0 and persists it.
func (v *Vault) AddCredential(rp RPEntity, user UserEntity) (*StoredCredential, *ecdsa.PrivateKey, error) {
	cred, priv, _, err := v.AddCredentialWithLevel(rp, user, nil, LevelTPMOnly)
	return cred, priv, err
}

// AddCredentialWithLevel generates a new P-256 passkey with security level after rechecking excludeList.
func (v *Vault) AddCredentialWithLevel(rp RPEntity, user UserEntity, exclude []CredentialDescriptor, level uint8) (*StoredCredential, *ecdsa.PrivateKey, bool, error) {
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

	cred := StoredCredential{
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
	err = v.WithExclusiveTx(func() error {
		for _, c := range v.contents.Credentials {
			if c.RPID == rp.ID && matchesAllowList(c.ID, exclude) {
				excluded = true
				return nil
			}
		}
		storedCred := cred
		if storedCred.Level == LevelTPMPAM && v.mode == ModeAge {
			locked, sErr := v.sealLevel1Locked(pkcs8)
			if sErr != nil {
				return sErr
			}
			storedCred.PrivateKey = nil
			storedCred.LockedSecret = locked
		} else if storedCred.Level == LevelYubiKey {
			locked, sErr := v.sealLevel3Locked(pkcs8)
			if sErr != nil {
				return sErr
			}
			storedCred.PrivateKey = nil
			storedCred.LockedSecret = locked
		}
		replaced := false
		for i := range v.contents.Credentials {
			c := &v.contents.Credentials[i]
			if c.RPID == rp.ID && bytes.Equal(c.UserID, user.ID) {
				oldID := hex.EncodeToString(c.ID)
				newID := hex.EncodeToString(storedCred.ID)
				if oldID != newID {
					v.contents.Tombstones = upsertTombstone(v.contents.Tombstones, oldID, storedCred.CreatedAt)
				}
				v.contents.Credentials[i] = storedCred
				replaced = true
				break
			}
		}
		if !replaced {
			v.contents.Credentials = append(v.contents.Credentials, storedCred)
		}
		v.contents.Tombstones = clearTombstone(v.contents.Tombstones, hex.EncodeToString(storedCred.ID))
		return v.saveLocked()
	})
	if err != nil || excluded {
		return nil, nil, excluded, err
	}
	return &cred, priv, false, nil
}

// FindForRP returns matching credentials newest-first.
func (v *Vault) FindForRP(rpID string, allow []CredentialDescriptor) []StoredCredential {
	var out []StoredCredential
	if err := v.WithExclusiveTx(func() error {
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

func matchesAllowList(id []byte, allow []CredentialDescriptor) bool {
	for _, d := range allow {
		if bytes.Equal(d.ID, id) {
			return true
		}
	}
	return false
}

// HasCredentialFor reports whether the vault holds any credential listed in exclude for rpID.
func (v *Vault) HasCredentialFor(rpID string, exclude []CredentialDescriptor) bool {
	found := false
	_ = v.WithExclusiveTx(func() error {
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

// BumpSignCount increments and persists the sign counter for id.
func (v *Vault) BumpSignCount(id []byte) (uint32, error) {
	var count uint32
	err := v.WithExclusiveTx(func() error {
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

// SignAssertionTx revalidates, increments sign count, and signs an assertion for a level 0/1 key.
func (v *Vault) SignAssertionTx(rpID string, credID []byte, allow []CredentialDescriptor, clientDataHash []byte) (StoredCredential, uint32, []byte, []byte, error) {
	return v.SignAssertionTxWithKey(rpID, credID, allow, clientDataHash, nil)
}

// SignAssertionTxWithKey signs an assertion, unlocking a level-2 private key with entryPassphrase when needed.
func (v *Vault) SignAssertionTxWithKey(rpID string, credID []byte, allow []CredentialDescriptor, clientDataHash []byte, entryPassphrase []byte) (StoredCredential, uint32, []byte, []byte, error) {
	var (
		chosen   StoredCredential
		count    uint32
		authData []byte
		sig      []byte
	)
	err := v.WithExclusiveTx(func() error {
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
		if c.Level == LevelTPMPAM && len(c.LockedSecret) > 0 {
			unwrapped, uErr := v.unsealLevel1Locked(c.LockedSecret, nil)
			if uErr != nil {
				return fmt.Errorf("unlocking level-1 passkey: %w", uErr)
			}
			defer harden.Zero(unwrapped)
			rawKey = unwrapped
		} else if c.Level == LevelTPMPAMPhrase {
			unwrapped, uErr := UnsealEntrySecret(KindPasskey, PasskeyEntryIdentity(c.ID), entryPassphrase, c.LockedSecret)
			if uErr != nil {
				return fmt.Errorf("unlocking level-2 passkey: %w", uErr)
			}
			defer harden.Zero(unwrapped)
			rawKey = unwrapped
		} else if c.Level == LevelYubiKey && len(c.LockedSecret) > 0 {
			unwrapped, uErr := v.unsealLevel3Locked(c.LockedSecret, nil)
			if uErr != nil {
				return fmt.Errorf("unlocking level-3 passkey: %w", uErr)
			}
			defer harden.Zero(unwrapped)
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

		authData = BuildAuthData(rpID, FlagUserPresent|FlagUserVerified, count, nil)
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

// SignAssertionSilent signs a CTAP2 silent probe (up=false) for a level-0 credential without mutating SignCount.
func (v *Vault) SignAssertionSilent(rpID string, credID []byte, allow []CredentialDescriptor, clientDataHash []byte) (StoredCredential, []byte, []byte, error) {
	var (
		chosen   StoredCredential
		authData []byte
		sig      []byte
	)
	err := v.WithExclusiveTx(func() error {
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
		if c.Level != LevelTPMOnly || len(c.PrivateKey) == 0 {
			return errors.New("silent assertion not allowed for protected credential")
		}
		priv, err := parsePrivateKey(c.PrivateKey)
		if err != nil {
			return fmt.Errorf("stored key unusable: %w", err)
		}
		chosen = cloneCredential(c)
		authData = BuildAuthData(rpID, 0, c.SignCount, nil)
		signed := append(append([]byte{}, authData...), clientDataHash...)
		digest := sha256.Sum256(signed)
		sig, err = ecdsa.SignASN1(rand.Reader, priv, digest[:])
		if err != nil {
			return fmt.Errorf("signing silent assertion: %w", err)
		}
		return nil
	})
	return chosen, authData, sig, err
}

// List returns cloned passkey records refreshed from disk.
func (v *Vault) List() []StoredCredential {
	var out []StoredCredential
	_ = v.WithExclusiveTx(func() error {
		out = make([]StoredCredential, len(v.contents.Credentials))
		for i, c := range v.contents.Credentials {
			out[i] = cloneCredential(c)
		}
		return nil
	})
	return out
}

// Remove deletes passkeys matching pred and persists the vault.
func (v *Vault) Remove(pred func(StoredCredential) bool) ([]StoredCredential, error) {
	var gone []StoredCredential
	err := v.WithExclusiveTx(func() error {
		var kept []StoredCredential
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
		now := time.Now().UTC()
		for _, c := range gone {
			v.contents.Tombstones = upsertTombstone(v.contents.Tombstones, hex.EncodeToString(c.ID), now)
		}
		v.contents.Credentials = kept
		return v.saveLocked()
	})
	if err != nil {
		return nil, err
	}
	return gone, nil
}

// Count returns the number of stored entries refreshed from disk.
func (v *Vault) Count() int {
	n := 0
	_ = v.WithExclusiveTx(func() error {
		if v.kind == KindPassword {
			n = len(v.passwords.Entries)
		} else {
			n = len(v.contents.Credentials)
		}
		return nil
	})
	return n
}

// MaxLevelInMemory returns the highest entry security level from the loaded snapshot.
func (v *Vault) MaxLevelInMemory() uint8 {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.maxLevelLocked()
}

func (v *Vault) maxLevelLocked() uint8 {
	var maxL uint8
	if v.kind == KindPassword {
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

// MaxLevel returns the highest entry security level across the vault.
func (v *Vault) MaxLevel() uint8 {
	var maxL uint8
	if err := v.WithExclusiveTx(func() error {
		maxL = v.maxLevelLocked()
		return nil
	}); err != nil {
		v.mu.Lock()
		maxL = v.maxLevelLocked()
		v.mu.Unlock()
	}
	return maxL
}

// Tombstones returns a cloned copy of recorded deletion tombstones refreshed from disk.
func (v *Vault) Tombstones() ([]Tombstone, error) {
	var out []Tombstone
	err := v.WithExclusiveTx(func() error {
		var src []Tombstone
		if v.kind == KindPassword {
			src = v.passwords.Tombstones
		} else {
			src = v.contents.Tombstones
		}
		out = make([]Tombstone, len(src))
		copy(out, src)
		return nil
	})
	return out, err
}

func upsertTombstone(list []Tombstone, key string, at time.Time) []Tombstone {
	if key == "" {
		return list
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	for i := range list {
		if list[i].Key == key {
			if at.After(list[i].DeletedAt) {
				list[i].DeletedAt = at
			}
			return list
		}
	}
	list = append(list, Tombstone{Key: key, DeletedAt: at})
	sort.Slice(list, func(i, j int) bool { return list[i].Key < list[j].Key })
	return list
}

func clearTombstone(list []Tombstone, key string) []Tombstone {
	if len(list) == 0 || key == "" {
		return list
	}
	out := list[:0]
	for _, t := range list {
		if t.Key != key {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func cloneCredential(c StoredCredential) StoredCredential {
	out := c
	out.ID = append([]byte(nil), c.ID...)
	out.UserID = append([]byte(nil), c.UserID...)
	out.PrivateKey = append([]byte(nil), c.PrivateKey...)
	out.LockedSecret = append([]byte(nil), c.LockedSecret...)
	out.RecoverySecret = append([]byte(nil), c.RecoverySecret...)
	return out
}

func clonePasswordRecord(r PasswordRecord) PasswordRecord {
	out := r
	out.Password = append([]byte(nil), r.Password...)
	out.LockedSecret = append([]byte(nil), r.LockedSecret...)
	out.RecoverySecret = append([]byte(nil), r.RecoverySecret...)
	if len(r.Attributes) > 0 {
		out.Attributes = make(map[string]string, len(r.Attributes))
		for k, v := range r.Attributes {
			out.Attributes[k] = v
		}
	} else {
		out.Attributes = nil
	}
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
