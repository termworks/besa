package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/godbus/dbus/v5"

	"github.com/termworks/besa/src/pkg/vault"
)

type stubVerifier struct {
	allow bool
	err   error
	calls int
}

func (v *stubVerifier) Verify(reason string) (bool, error) {
	v.calls++
	return v.allow, v.err
}

func TestDHKeyExchangeAndPKCS7RoundTrip(t *testing.T) {
	// Client generates DH keypair using Oakley Group 2.
	privBytes := make([]byte, dhGroupBytes)
	if _, err := rand.Read(privBytes); err != nil {
		t.Fatal(err)
	}
	clientPriv := new(big.Int).SetBytes(privBytes)
	clientPub := new(big.Int).Exp(dhGen, clientPriv, dhPrime)

	serverCipher, serverPubBytes, err := newDHCipher(clientPub.Bytes())
	if err != nil {
		t.Fatalf("newDHCipher: %v", err)
	}
	defer serverCipher.close()

	// Client derives identical AES-128 key from serverPubBytes.
	serverPub := new(big.Int).SetBytes(serverPubBytes)
	shared := new(big.Int).Exp(serverPub, clientPriv, dhPrime)
	sharedPadded := make([]byte, dhGroupBytes)
	shared.FillBytes(sharedPadded)
	clientKey, err := hkdf.Key(sha256.New, sharedPadded, nil, "", 16)
	if err != nil {
		t.Fatal(err)
	}
	clientCipher := &sessionCipher{algorithm: algDH, aesKey: clientKey}
	defer clientCipher.close()

	for _, msg := range [][]byte{
		[]byte("x"),
		[]byte("exact-16-byte-pw"),
		[]byte("longer secret with spaces and unicode 🚀"),
	} {
		params, ct, err := clientCipher.encrypt(msg)
		if err != nil {
			t.Fatalf("client encrypt: %v", err)
		}
		got, err := serverCipher.decrypt(params, ct)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("server decrypt = (%q, %v), want %q", got, err, msg)
		}

		params2, ct2, err := serverCipher.encrypt(msg)
		if err != nil {
			t.Fatalf("server encrypt: %v", err)
		}
		block, _ := aes.NewCipher(clientKey)
		raw := make([]byte, len(ct2))
		cipher.NewCBCDecrypter(block, params2).CryptBlocks(raw, ct2)
		unpadded, err := pkcs7Unpad(raw, aes.BlockSize)
		if err != nil || !bytes.Equal(unpadded, msg) {
			t.Fatalf("client manual decrypt = (%q, %v), want %q", unpadded, err, msg)
		}
	}

	if _, err := pkcs7Unpad([]byte{1, 2, 3, 4}, aes.BlockSize); err == nil {
		t.Fatal("expected error for non-block-aligned PKCS#7 data")
	}
	if _, err := pkcs7Unpad(bytes.Repeat([]byte{0}, 16), aes.BlockSize); err == nil {
		t.Fatal("expected error for zero PKCS#7 pad byte")
	}
}

func TestSecretServiceCRUDLevelsAndCLISync(t *testing.T) {
	pwPath := filepath.Join(t.TempDir(), "vault.pkv.passwords")
	v, err := vault.CreateTyped(pwPath, vault.KindPassword, vault.ModePassphrase, []byte("master-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	// Seed CLI entries at levels 0, 1, and 2.
	if err := v.AddPassword(vault.PasswordRecord{
		Name:     "cli/api",
		Username: "bot",
		URL:      "https://api.test",
		Password: []byte("cli-l0-secret"),
		Level:    vault.LevelTPMOnly,
	}, false); err != nil {
		t.Fatal(err)
	}
	if err := v.AddPassword(vault.PasswordRecord{
		Name:     "cli/bank",
		Username: "alice",
		Password: []byte("cli-l1-secret"),
		Level:    vault.LevelTPMPAM,
	}, false); err != nil {
		t.Fatal(err)
	}
	l2Blob, err := vault.SealEntrySecret(vault.KindPassword, "cli/root", []byte("entry-pass-99"), []byte("cli-l2-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.AddPassword(vault.PasswordRecord{
		Name:         "cli/root",
		Level:        vault.LevelTPMPAMPhrase,
		LockedSecret: l2Blob,
	}, false); err != nil {
		t.Fatal(err)
	}

	bio := &stubVerifier{allow: true}
	srv := newTestServer(Config{
		Vault:        v,
		Verifier:     bio,
		DefaultLevel: vault.LevelTPMOnly,
	})
	svc := &serviceObj{srv: srv}
	col := &collectionObj{srv: srv}

	// Open a plain session for sender :1.10.
	_, sessPath, derr := svc.OpenSession(algPlain, dbus.MakeVariant(""), ":1.10")
	if derr != nil {
		t.Fatalf("OpenSession plain: %v", derr)
	}

	// Sender isolation: :1.99 cannot use :1.10's session.
	if _, derr := srv.lookupSession(sessPath, ":1.99"); derr == nil {
		t.Fatal("other sender accessed session")
	}

	// Search CLI-created level-0 item by synthesized username attribute.
	unlocked, _, derr := svc.SearchItems(map[string]string{"username": "bot"})
	if derr != nil || len(unlocked) != 1 {
		t.Fatalf("SearchItems(username=bot) = (%v, %v)", unlocked, derr)
	}
	sec, derr := srv.getItemSecret(unlocked[0], sessPath, ":1.10")
	if derr != nil || string(sec.Value) != "cli-l0-secret" || bio.calls != 0 {
		t.Fatalf("level-0 GetSecret = (%q, %v) calls=%d", sec.Value, derr, bio.calls)
	}

	// Level-1 CLI item requires PAM; succeeds when allowed, fails closed when denied.
	l1Path := itemPathForName("cli/bank")
	sec, derr = srv.getItemSecret(l1Path, sessPath, ":1.10")
	if derr != nil || string(sec.Value) != "cli-l1-secret" || bio.calls != 1 {
		t.Fatalf("level-1 GetSecret = (%q, %v) calls=%d", sec.Value, derr, bio.calls)
	}
	bio.allow = false
	if _, derr := srv.getItemSecret(l1Path, sessPath, ":1.10"); derr == nil {
		t.Fatal("level-1 GetSecret succeeded when PAM denied")
	}

	// Level-2 CLI item fails closed without passphrase prompter.
	bio.allow = true
	l2Path := itemPathForName("cli/root")
	if _, derr := srv.getItemSecret(l2Path, sessPath, ":1.10"); derr == nil {
		t.Fatal("level-2 GetSecret succeeded without EntryPassPrompt")
	}

	// CreateItem via Secret Service writes straight into the shared password vault (visible to CLI!).
	props := map[string]dbus.Variant{
		ItemIface + ".Label":      dbus.MakeVariant("Chrome Safe Storage"),
		ItemIface + ".Attributes": dbus.MakeVariant(map[string]string{"application": "chrome", "xdg:schema": "chrome_libsecret_os_crypt_password_v2"}),
	}
	createdPath, promptPath, derr := col.CreateItem(props, Secret{
		Session:     sessPath,
		Parameters:  []byte{},
		Value:       []byte("chrome-master-key-xyz"),
		ContentType: "text/plain",
	}, true, ":1.10")
	if derr != nil || promptPath != EmptyPromptPath {
		t.Fatalf("CreateItem = (%q, %q, %v)", createdPath, promptPath, derr)
	}

	// Verify CLI can read the item created over Secret Service.
	cliRec, err := v.GetPassword("Chrome Safe Storage")
	if err != nil || string(cliRec.Password) != "chrome-master-key-xyz" {
		t.Fatalf("CLI GetPassword after CreateItem = (%+v, %v)", cliRec, err)
	}

	// Replace with same attributes updates the secret in place.
	_, _, derr = col.CreateItem(props, Secret{
		Session:     sessPath,
		Parameters:  []byte{},
		Value:       []byte("chrome-master-key-v2"),
		ContentType: "text/plain",
	}, true, ":1.10")
	if derr != nil {
		t.Fatalf("CreateItem replace: %v", derr)
	}
	cliRec, err = v.GetPassword("Chrome Safe Storage")
	if err != nil || string(cliRec.Password) != "chrome-master-key-v2" {
		t.Fatalf("CLI GetPassword after replace = (%q, %v)", cliRec.Password, err)
	}

	// GetSecrets batch retrieval works.
	batch, derr := svc.GetSecrets([]dbus.ObjectPath{createdPath}, sessPath, ":1.10")
	if derr != nil || string(batch[createdPath].Value) != "chrome-master-key-v2" {
		t.Fatalf("GetSecrets = (%+v, %v)", batch, derr)
	}

	// Delete via Secret Service removes it from the vault.
	if _, derr := srv.deleteItem(createdPath); derr != nil {
		t.Fatalf("deleteItem: %v", derr)
	}
	if _, err := v.GetPassword("Chrome Safe Storage"); err == nil {
		t.Fatal("deleted Secret Service item still present in vault")
	}

	if derr := srv.closeSession(sessPath, ":1.10"); derr != nil {
		t.Fatalf("closeSession: %v", derr)
	}
}

func TestSecretServiceGopassMultilineSync(t *testing.T) {
	pwPath := filepath.Join(t.TempDir(), "vault.pkv.password")
	v, err := vault.CreateTyped(pwPath, vault.KindPassword, vault.ModePassphrase, []byte("vault-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	rec := vault.PasswordRecord{
		Name:     "work/aws/prod",
		Password: []byte("aws-secret-line1\nusername: ops\nurl: https://aws.example.com"),
		Level:    vault.LevelTPMOnly,
	}
	vault.SyncMetadataFromBody(&rec)
	if err := v.AddPassword(rec, false); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(Config{Vault: v})
	svc := &serviceObj{srv: srv}
	_, sessPath, derr := svc.OpenSession("plain", dbus.MakeVariant(""), ":1.20")
	if derr != nil {
		t.Fatalf("OpenSession: %v", derr)
	}

	unlocked, _, derr := svc.SearchItems(map[string]string{"username": "ops"})
	if derr != nil || len(unlocked) != 1 {
		t.Fatalf("SearchItems by synced username = (%v, %v)", unlocked, derr)
	}
	sec, derr := srv.getItemSecret(unlocked[0], sessPath, ":1.20")
	if derr != nil {
		t.Fatalf("getItemSecret: %v", derr)
	}
	if string(sec.Value) != "aws-secret-line1" {
		t.Fatalf("expected line-1 secret %q, got %q", "aws-secret-line1", string(sec.Value))
	}
}
