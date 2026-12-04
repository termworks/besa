package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"

	"github.com/termworks/secy/src/pkg/harden"
)

const (
	algPlain = "plain"
	algDH    = "dh-ietf1024-sha256-aes128-cbc-pkcs7"

	dhGroupBytes = 128
)

// RFC 2409 Second Oakley Group (1024-bit MODP) prime and generator 2.
var (
	dhPrime = mustHexBigInt(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381" +
			"FFFFFFFFFFFFFFFF",
	)
	dhGen = big.NewInt(2)
)

func mustHexBigInt(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("invalid DH prime constant")
	}
	return n
}

type sessionCipher struct {
	algorithm string
	aesKey    []byte
}

func newPlainCipher() *sessionCipher {
	return &sessionCipher{algorithm: algPlain}
}

// newDHCipher derives the 16-byte AES-128 transport key and returns the server DH public key.
func newDHCipher(clientPubBytes []byte) (*sessionCipher, []byte, error) {
	if len(clientPubBytes) == 0 || len(clientPubBytes) > dhGroupBytes {
		return nil, nil, errors.New("invalid DH client public key length")
	}
	clientPub := new(big.Int).SetBytes(clientPubBytes)
	one := big.NewInt(1)
	pMinusOne := new(big.Int).Sub(dhPrime, one)
	if clientPub.Cmp(one) <= 0 || clientPub.Cmp(pMinusOne) >= 0 {
		return nil, nil, errors.New("DH client public key out of range")
	}

	privBytes := make([]byte, dhGroupBytes)
	if _, err := rand.Read(privBytes); err != nil {
		return nil, nil, err
	}
	defer harden.Zero(privBytes)
	priv := new(big.Int).SetBytes(privBytes)
	priv.Mod(priv, new(big.Int).Sub(dhPrime, big.NewInt(2)))
	priv.Add(priv, big.NewInt(2))

	serverPub := new(big.Int).Exp(dhGen, priv, dhPrime)
	shared := new(big.Int).Exp(clientPub, priv, dhPrime)
	sharedPadded := make([]byte, dhGroupBytes)
	shared.FillBytes(sharedPadded)
	defer harden.Zero(sharedPadded)

	aesKey, err := hkdf.Key(sha256.New, sharedPadded, nil, "", 16)
	if err != nil {
		return nil, nil, fmt.Errorf("deriving session key: %w", err)
	}
	return &sessionCipher{
		algorithm: algDH,
		aesKey:    aesKey,
	}, serverPub.Bytes(), nil
}

func (c *sessionCipher) close() {
	harden.Zero(c.aesKey)
	c.aesKey = nil
}

func (c *sessionCipher) encrypt(plain []byte) (params, value []byte, err error) {
	if c.algorithm == algPlain {
		return []byte{}, append([]byte(nil), plain...), nil
	}
	block, err := aes.NewCipher(c.aesKey)
	if err != nil {
		return nil, nil, err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, nil, err
	}
	padded := pkcs7Pad(plain, aes.BlockSize)
	defer harden.Zero(padded)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	return iv, ct, nil
}

func (c *sessionCipher) decrypt(params, value []byte) ([]byte, error) {
	if c.algorithm == algPlain {
		return append([]byte(nil), value...), nil
	}
	if len(params) != aes.BlockSize {
		return nil, errors.New("invalid AES-CBC IV length")
	}
	if len(value) == 0 || len(value)%aes.BlockSize != 0 {
		return nil, errors.New("invalid AES-CBC ciphertext length")
	}
	block, err := aes.NewCipher(c.aesKey)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(value))
	cipher.NewCBCDecrypter(block, params).CryptBlocks(out, value)
	plain, err := pkcs7Unpad(out, aes.BlockSize)
	if err != nil {
		harden.Zero(out)
		return nil, err
	}
	res := append([]byte(nil), plain...)
	harden.Zero(out)
	return res, nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+padLen)
	copy(out, data)
	copy(out[len(data):], bytes.Repeat([]byte{byte(padLen)}, padLen))
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid PKCS#7 padded length")
	}
	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(data) {
		return nil, errors.New("invalid PKCS#7 padding")
	}
	for i := len(data) - padLen; i < len(data); i++ {
		if data[i] != byte(padLen) {
			return nil, errors.New("invalid PKCS#7 padding")
		}
	}
	return data[:len(data)-padLen], nil
}
