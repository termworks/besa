package agevault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"filippo.io/age"

	"github.com/termworks/besa/src/pkg/harden"
	"github.com/termworks/besa/src/pkg/tpm"
)

const (
	RoleTPML0    = "tpm-l0"
	RoleTPML1    = "tpm-l1"
	RoleYubiKey  = "yubikey"
	RoleRecovery = "recovery"

	polkitSignerFilename = "polkit-signer.key"
)

// SealedIdentity stores a post-quantum age identity wrapped by a TPM-sealed key.
type SealedIdentity struct {
	Version      int    `json:"version"`
	Role         string `json:"role"`
	Label        string `json:"label"`
	Recipient    string `json:"recipient"`
	PCRs         []int  `json:"pcrs,omitempty"`
	PolicySigned bool   `json:"policy_signed,omitempty"`
	TPMBlob      []byte `json:"tpm_blob"`
	WrappedKey   []byte `json:"wrapped_key"`
}

func identityWrapAAD(role, recipient string) []byte {
	return []byte("besa-age-id/v1/" + role + "/" + recipient)
}

// GenerateSealedIdentity creates a fresh PQ HybridIdentity sealed to the TPM.
func GenerateSealedIdentity(role, label string, policy tpm.SealPolicy) (*SealedIdentity, error) {
	if role != RoleTPML0 && role != RoleTPML1 {
		return nil, fmt.Errorf("invalid sealed identity role %q", role)
	}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, fmt.Errorf("generating PQ age identity: %w", err)
	}
	recipient := id.Recipient().String()

	wrapKey := make([]byte, tpm.SecretLen)
	if _, err := rand.Read(wrapKey); err != nil {
		return nil, fmt.Errorf("generating wrapping key: %w", err)
	}
	defer harden.Zero(wrapKey)

	tpmBlob, err := tpm.SealWithPolicy(wrapKey, policy)
	if err != nil {
		return nil, fmt.Errorf("sealing identity key to TPM: %w", err)
	}

	blk, err := aes.NewCipher(wrapKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	plainKey := []byte(id.String())
	defer harden.Zero(plainKey)
	ct := gcm.Seal(nonce, nonce, plainKey, identityWrapAAD(role, recipient))

	return &SealedIdentity{
		Version:      1,
		Role:         role,
		Label:        label,
		Recipient:    recipient,
		PCRs:         policy.PCRs,
		PolicySigned: policy.SignerPub != nil,
		TPMBlob:      tpmBlob,
		WrappedKey:   ct,
	}, nil
}

// Unseal recovers the PQ HybridIdentity via TPM unseal and policy verification.
func (s *SealedIdentity) Unseal(auth tpm.UnsealAuth) (*age.HybridIdentity, error) {
	if s == nil || s.Version != 1 || len(s.TPMBlob) == 0 || len(s.WrappedKey) == 0 {
		return nil, errors.New("corrupt sealed age identity")
	}
	wrapKey, err := tpm.UnsealWithPolicy(s.TPMBlob, auth)
	if err != nil {
		return nil, err
	}
	defer harden.Zero(wrapKey)

	blk, err := aes.NewCipher(wrapKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	if len(s.WrappedKey) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("wrapped age identity is truncated")
	}
	nonce, ct := s.WrappedKey[:gcm.NonceSize()], s.WrappedKey[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, identityWrapAAD(s.Role, s.Recipient))
	if err != nil {
		return nil, fmt.Errorf("decrypting wrapped age identity: %w", err)
	}
	defer harden.Zero(plain)

	id, err := age.ParseHybridIdentity(string(plain))
	if err != nil {
		return nil, fmt.Errorf("parsing unsealed PQ age identity: %w", err)
	}
	return id, nil
}

// MachineIdentityPath returns the machine-local TPM-sealed age identity path in dir.
func MachineIdentityPath(dir, role string) string {
	switch role {
	case RoleTPML1:
		return filepath.Join(dir, "machine-l1.age.tpm")
	default:
		return filepath.Join(dir, "machine-l0.age.tpm")
	}
}

// PolkitSignerPath returns the P-256 PolicySigned key path in dir.
func PolkitSignerPath(dir string) string {
	return filepath.Join(dir, polkitSignerFilename)
}

// LoadOrCreatePolkitSigner loads or generates the P-256 PolicySigned signing key in dir.
func LoadOrCreatePolkitSigner(dir string) (*ecdsa.PrivateKey, error) {
	p := PolkitSignerPath(dir)
	if raw, err := os.ReadFile(p); err == nil {
		return parseECDSAPrivateKey(raw)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer harden.Zero(der)
	if err := writePrivateFileAtomic(p, der, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// LoadPolkitSigner loads an existing PolicySigned P-256 private key from dir.
func LoadPolkitSigner(dir string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(PolkitSignerPath(dir))
	if err != nil {
		return nil, err
	}
	defer harden.Zero(raw)
	return parseECDSAPrivateKey(raw)
}

func parseECDSAPrivateKey(der []byte) (*ecdsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parsing PolicySigned key: %w", err)
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("PolicySigned key is not ECDSA P-256")
	}
	return ec, nil
}

// LoadSealedIdentity reads a SealedIdentity JSON file from path.
func LoadSealedIdentity(path string) (*SealedIdentity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s SealedIdentity
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("decoding sealed age identity %q: %w", path, err)
	}
	if s.Version != 1 || s.Recipient == "" {
		return nil, fmt.Errorf("invalid sealed age identity %q", path)
	}
	return &s, nil
}

// SaveSealedIdentity persists a SealedIdentity with mode 0600.
func SaveSealedIdentity(path string, s *SealedIdentity) error {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writePrivateFileAtomic(path, append(raw, '\n'), 0o600)
}

// EnsureMachineIdentities loads or generates both L0 and PolicySigned L1 TPM identities in dir.
func EnsureMachineIdentities(dir, hostLabel string, pcrs []int) (l0 *SealedIdentity, l1 *SealedIdentity, err error) {
	if hostLabel == "" {
		if h, hErr := os.Hostname(); hErr == nil && h != "" {
			hostLabel = h
		} else {
			hostLabel = "machine"
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}

	l0Path := MachineIdentityPath(dir, RoleTPML0)
	if existing, lErr := LoadSealedIdentity(l0Path); lErr == nil {
		l0 = existing
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return nil, nil, lErr
	} else {
		gen, gErr := GenerateSealedIdentity(RoleTPML0, hostLabel+"-l0", tpm.SealPolicy{PCRs: pcrs})
		if gErr != nil {
			return nil, nil, gErr
		}
		if err := SaveSealedIdentity(l0Path, gen); err != nil {
			return nil, nil, err
		}
		l0 = gen
	}

	l1Path := MachineIdentityPath(dir, RoleTPML1)
	if existing, lErr := LoadSealedIdentity(l1Path); lErr == nil {
		l1 = existing
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return nil, nil, lErr
	} else {
		signer, sErr := LoadOrCreatePolkitSigner(dir)
		if sErr != nil {
			return nil, nil, sErr
		}
		gen, gErr := GenerateSealedIdentity(RoleTPML1, hostLabel+"-l1", tpm.SealPolicy{
			SignerPub: &signer.PublicKey,
			PCRs:      pcrs,
		})
		if gErr != nil {
			return nil, nil, gErr
		}
		if err := SaveSealedIdentity(l1Path, gen); err != nil {
			return nil, nil, err
		}
		l1 = gen
	}

	return l0, l1, nil
}

func writePrivateFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
