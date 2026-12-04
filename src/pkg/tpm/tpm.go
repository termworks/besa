package tpm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"slices"
	"sync"
	"syscall"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

const (
	tpmDevice = "/dev/tpmrm0"
	SecretLen = 32
)

// Provider abstracts TPM 2.0 sealing operations.
type Provider interface {
	Available() error
	Seal(secret []byte) ([]byte, error)
	Unseal(blob []byte) ([]byte, error)
}

type linuxProvider struct{}

func (linuxProvider) Available() error                   { return linuxAvailable() }
func (linuxProvider) Seal(secret []byte) ([]byte, error) { return linuxSeal(secret) }
func (linuxProvider) Unseal(blob []byte) ([]byte, error) { return linuxUnseal(blob) }

var (
	providerMu sync.RWMutex
	active     Provider = linuxProvider{}
)

// SetProvider replaces the active TPM provider and returns a function to restore it.
func SetProvider(p Provider) func() {
	providerMu.Lock()
	prev := active
	if p == nil {
		active = linuxProvider{}
	} else {
		active = p
	}
	providerMu.Unlock()
	return func() {
		providerMu.Lock()
		active = prev
		providerMu.Unlock()
	}
}

func current() Provider {
	providerMu.RLock()
	p := active
	providerMu.RUnlock()
	return p
}

// Available checks whether the TPM device is reachable.
func Available() error { return current().Available() }

// Seal seals secret to the active TPM provider.
func Seal(secret []byte) ([]byte, error) { return current().Seal(secret) }

// Unseal recovers a secret from a sealed TPM blob.
func Unseal(blob []byte) ([]byte, error) { return current().Unseal(blob) }

// Selftest verifies seal, unseal, distinct re-seal, and tamper rejection.
func Selftest(stdout io.Writer, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if err := Available(); err != nil {
		return err
	}
	logf("TPM device is reachable")

	secret := make([]byte, SecretLen)
	for i := range secret {
		secret[i] = byte(i * 7)
	}

	blob, err := Seal(secret)
	if err != nil {
		return err
	}
	logf("sealed a %d-byte secret into a %d-byte blob", len(secret), len(blob))

	got, err := Unseal(blob)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, secret) {
		return errors.New("unsealed bytes do not match what was sealed")
	}
	logf("unsealed and matched")

	blob2, err := Seal(secret)
	if err != nil {
		return err
	}
	if bytes.Equal(blob, blob2) {
		return errors.New("two seals of the same secret produced identical blobs")
	}
	logf("re-sealing produced a distinct blob, as it should")

	bad := append([]byte{}, blob...)
	bad[len(bad)-1] ^= 0xFF
	if _, err := Unseal(bad); err == nil {
		return errors.New("a corrupted blob unsealed successfully, which must not happen")
	}
	logf("a corrupted blob was correctly rejected")

	fmt.Fprintln(stdout, "TPM selftest passed")
	return nil
}

var sealedObjectTemplate = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgKeyedHash,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM:     true,
		FixedParent:  true,
		UserWithAuth: true,
		NoDA:         true,
	},
}

func linuxAvailable() error {
	f, err := os.OpenFile(tpmDevice, os.O_RDWR, 0)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("no access to %s.\n       %s", tpmDevice, tssGroupAdvice())
		}
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s is missing; this machine has no usable TPM 2.0", tpmDevice)
		}
		return fmt.Errorf("opening %s: %w", tpmDevice, err)
	}
	f.Close()
	return nil
}

func withPrimary(fn func(tpm transport.TPM, srk tpm2.AuthHandle) error) error {
	dev, err := linuxtpm.Open(tpmDevice)
	if err != nil {
		return fmt.Errorf("opening TPM: %w", err)
	}
	defer dev.Close()

	createPrimary := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}
	rsp, err := createPrimary.Execute(dev)
	if err != nil {
		return fmt.Errorf("creating storage root key: %w", err)
	}
	defer func() {
		flush := tpm2.FlushContext{FlushHandle: rsp.ObjectHandle}
		_, _ = flush.Execute(dev)
	}()

	return fn(dev, tpm2.AuthHandle{
		Handle: rsp.ObjectHandle,
		Name:   rsp.Name,
		Auth:   tpm2.PasswordAuth(nil),
	})
}

func linuxSeal(secret []byte) ([]byte, error) {
	var blob []byte
	err := withPrimary(func(dev transport.TPM, srk tpm2.AuthHandle) error {
		create := tpm2.Create{
			ParentHandle: srk,
			InSensitive: tpm2.TPM2BSensitiveCreate{
				Sensitive: &tpm2.TPMSSensitiveCreate{
					Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{
						Buffer: secret,
					}),
				},
			},
			InPublic: tpm2.New2B(sealedObjectTemplate),
		}
		rsp, err := create.Execute(dev)
		if err != nil {
			return fmt.Errorf("sealing to TPM: %w", err)
		}
		blob = encodeBlob(tpm2.Marshal(rsp.OutPublic), tpm2.Marshal(rsp.OutPrivate))
		return nil
	})
	return blob, err
}

func linuxUnseal(blob []byte) ([]byte, error) {
	pubBytes, privBytes, err := decodeBlob(blob)
	if err != nil {
		return nil, err
	}
	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](pubBytes)
	if err != nil {
		return nil, fmt.Errorf("sealed blob is corrupt (public area): %w", err)
	}
	priv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](privBytes)
	if err != nil {
		return nil, fmt.Errorf("sealed blob is corrupt (private area): %w", err)
	}

	var secret []byte
	err = withPrimary(func(dev transport.TPM, srk tpm2.AuthHandle) error {
		load := tpm2.Load{
			ParentHandle: srk,
			InPrivate:    *priv,
			InPublic:     *pub,
		}
		loaded, err := load.Execute(dev)
		if err != nil {
			return fmt.Errorf("the TPM refused this sealed blob, which means it was sealed on a different machine or the TPM has been cleared: %w", err)
		}
		defer func() {
			flush := tpm2.FlushContext{FlushHandle: loaded.ObjectHandle}
			_, _ = flush.Execute(dev)
		}()

		unseal := tpm2.Unseal{
			ItemHandle: tpm2.NamedHandle{
				Handle: loaded.ObjectHandle,
				Name:   loaded.Name,
			},
		}
		rsp, err := unseal.Execute(dev)
		if err != nil {
			return fmt.Errorf("unsealing: %w", err)
		}
		secret = append([]byte{}, rsp.OutData.Buffer...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(secret) != SecretLen {
		return nil, fmt.Errorf("unsealed secret has wrong length %d", len(secret))
	}
	return secret, nil
}

func encodeBlob(pub, priv []byte) []byte {
	out := make([]byte, 0, 8+len(pub)+len(priv))
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(pub)))
	out = append(out, l[:]...)
	out = append(out, pub...)
	binary.BigEndian.PutUint32(l[:], uint32(len(priv)))
	out = append(out, l[:]...)
	out = append(out, priv...)
	return out
}

func decodeBlob(b []byte) (pub, priv []byte, err error) {
	if len(b) < 8 {
		return nil, nil, errors.New("sealed blob is truncated")
	}
	n := binary.BigEndian.Uint32(b[0:4])
	if uint64(len(b)) < 4+uint64(n)+4 {
		return nil, nil, errors.New("sealed blob is truncated (public area)")
	}
	pub = b[4 : 4+n]
	rest := b[4+n:]
	m := binary.BigEndian.Uint32(rest[0:4])
	if uint64(len(rest)) < 4+uint64(m) {
		return nil, nil, errors.New("sealed blob is truncated (private area)")
	}
	priv = rest[4 : 4+m]
	return pub, priv, nil
}

func tssGroupAdvice() string {
	grp, err := user.LookupGroup("tss")
	if err != nil {
		return "This system has no tss group, so the TPM device is not delegated to users."
	}

	inDatabase := false
	if u, err := user.Current(); err == nil {
		if ids, err := u.GroupIds(); err == nil {
			inDatabase = slices.Contains(ids, grp.Gid)
		}
	}

	inProcess := false
	if gids, err := syscall.Getgroups(); err == nil {
		for _, g := range gids {
			if fmt.Sprint(g) == grp.Gid {
				inProcess = true
				break
			}
		}
	}

	switch {
	case inDatabase && !inProcess:
		return "You ARE in the tss group, but this process is not: supplementary groups\n" +
			"       are fixed at login, so anything started before `usermod` still has the\n" +
			"       old set. Log out and back in (a full session restart, not just a new\n" +
			"       terminal), then start this again.\n" +
			"       To check without logging out:  sudo -u $USER -g tss " + os.Args[0]
	case !inDatabase:
		return "Add yourself to the tss group, then log out and back in:\n" +
			"         sudo usermod -aG tss $USER"
	default:
		return "You are in the tss group and so is this process, so the device permissions\n" +
			"       themselves are wrong. Check:  ls -l " + tpmDevice
	}
}
