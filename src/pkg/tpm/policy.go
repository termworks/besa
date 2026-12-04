package tpm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	MaxSealLen = 128
	maxPCRIdx  = 23
)

// SealPolicy configures optional TPM 2.0 PolicySigned and PolicyPCR constraints.
type SealPolicy struct {
	SignerPub *ecdsa.PublicKey
	PCRs      []int
}

// UnsealAuth supplies authorization credentials for policy-bound TPM blobs.
type UnsealAuth struct {
	Signer *ecdsa.PrivateKey
}

// PolicyProvider extends Provider with TPM 2.0 policy-bound sealing.
type PolicyProvider interface {
	Provider
	SealWithPolicy(secret []byte, policy SealPolicy) ([]byte, error)
	UnsealWithPolicy(blob []byte, auth UnsealAuth) ([]byte, error)
}

type policyBlobEnvelope struct {
	Version   int    `json:"version"`
	PCRs      []int  `json:"pcrs,omitempty"`
	SignerPub []byte `json:"signer_pub,omitempty"`
	TPMBlob   []byte `json:"tpm_blob"`
}

// SealWithPolicy seals secret to the active TPM with optional PolicySigned and PolicyPCR.
func SealWithPolicy(secret []byte, policy SealPolicy) ([]byte, error) {
	if len(secret) == 0 || len(secret) > MaxSealLen {
		return nil, fmt.Errorf("secret length %d out of range (want 1..%d)", len(secret), MaxSealLen)
	}
	pcrs, err := normalizePCRs(policy.PCRs)
	if err != nil {
		return nil, err
	}
	policy.PCRs = pcrs
	if policy.SignerPub != nil && policy.SignerPub.Curve != elliptic.P256() {
		return nil, errors.New("PolicySigned requires a P-256 ECDSA public key")
	}

	p := current()
	if pp, ok := p.(PolicyProvider); ok {
		return pp.SealWithPolicy(secret, policy)
	}
	return sealWithFallbackProvider(p, secret, policy)
}

// UnsealWithPolicy unseals a blob created by SealWithPolicy or Seal.
func UnsealWithPolicy(blob []byte, auth UnsealAuth) ([]byte, error) {
	p := current()
	if pp, ok := p.(PolicyProvider); ok {
		return pp.UnsealWithPolicy(blob, auth)
	}
	return unsealWithFallbackProvider(p, blob, auth)
}

func (linuxProvider) SealWithPolicy(secret []byte, policy SealPolicy) ([]byte, error) {
	return linuxSealWithPolicy(secret, policy)
}

func (linuxProvider) UnsealWithPolicy(blob []byte, auth UnsealAuth) ([]byte, error) {
	return linuxUnsealWithPolicy(blob, auth)
}

func normalizePCRs(pcrs []int) ([]int, error) {
	if len(pcrs) == 0 {
		return nil, nil
	}
	out := make([]int, 0, len(pcrs))
	for _, idx := range pcrs {
		if idx < 0 || idx > maxPCRIdx {
			return nil, fmt.Errorf("PCR index %d out of range (want 0..%d)", idx, maxPCRIdx)
		}
		if !slices.Contains(out, idx) {
			out = append(out, idx)
		}
	}
	slices.Sort(out)
	return out, nil
}

func pcrSelectionBytes(pcrs []int) []byte {
	mask := make([]byte, 3)
	for _, p := range pcrs {
		mask[p/8] |= 1 << uint(p%8)
	}
	return mask
}

func ecdsaPubToTPMTPublic(pub *ecdsa.PublicKey) tpm2.TPMTPublic {
	xBytes := pub.X.FillBytes(make([]byte, 32))
	yBytes := pub.Y.FillBytes(make([]byte, 32))
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			SignEncrypt:  true,
			UserWithAuth: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Scheme: tpm2.TPMTECCScheme{
				Scheme: tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{
					HashAlg: tpm2.TPMAlgSHA256,
				}),
			},
			CurveID: tpm2.TPMECCNistP256,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: xBytes},
			Y: tpm2.TPM2BECCParameter{Buffer: yBytes},
		}),
	}
}

func policySignedDigest(nonceTPM []byte, expiration int32) [32]byte {
	var exp [4]byte
	binary.BigEndian.PutUint32(exp[:], uint32(expiration))
	h := sha256.New()
	h.Write(nonceTPM)
	h.Write(exp[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func signPolicyNonce(signer *ecdsa.PrivateKey, nonceTPM []byte) (tpm2.TPMTSignature, error) {
	if signer == nil {
		return tpm2.TPMTSignature{}, errors.New("PolicySigned authorization requires a signing key")
	}
	digest := policySignedDigest(nonceTPM, 0)
	r, s, err := ecdsa.Sign(rand.Reader, signer, digest[:])
	if err != nil {
		return tpm2.TPMTSignature{}, fmt.Errorf("signing TPM policy nonce: %w", err)
	}
	return tpm2.TPMTSignature{
		SigAlg: tpm2.TPMAlgECDSA,
		Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{
			Hash:       tpm2.TPMAlgSHA256,
			SignatureR: tpm2.TPM2BECCParameter{Buffer: r.FillBytes(make([]byte, 32))},
			SignatureS: tpm2.TPM2BECCParameter{Buffer: s.FillBytes(make([]byte, 32))},
		}),
	}, nil
}

func readPCRDigest(dev transport.TPM, pcrs []int) (tpm2.TPM2BDigest, tpm2.TPMLPCRSelection, error) {
	sel := tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{{
			Hash:      tpm2.TPMAlgSHA256,
			PCRSelect: pcrSelectionBytes(pcrs),
		}},
	}
	rsp, err := (tpm2.PCRRead{PCRSelectionIn: sel}).Execute(dev)
	if err != nil {
		return tpm2.TPM2BDigest{}, tpm2.TPMLPCRSelection{}, fmt.Errorf("reading TPM PCRs: %w", err)
	}
	h := sha256.New()
	for _, d := range rsp.PCRValues.Digests {
		h.Write(d.Buffer)
	}
	return tpm2.TPM2BDigest{Buffer: h.Sum(nil)}, sel, nil
}

func linuxSealWithPolicy(secret []byte, policy SealPolicy) ([]byte, error) {
	if policy.SignerPub == nil && len(policy.PCRs) == 0 && len(secret) == SecretLen {
		raw, err := linuxSeal(secret)
		if err != nil {
			return nil, err
		}
		return json.Marshal(policyBlobEnvelope{Version: 1, TPMBlob: raw})
	}

	var signerPubDER []byte
	var pubArea tpm2.TPMTPublic
	if policy.SignerPub != nil {
		var err error
		signerPubDER, err = x509.MarshalPKIXPublicKey(policy.SignerPub)
		if err != nil {
			return nil, fmt.Errorf("marshaling signer public key: %w", err)
		}
		pubArea = ecdsaPubToTPMTPublic(policy.SignerPub)
	}

	var rawBlob []byte
	err := withPrimary(func(dev transport.TPM, srk tpm2.AuthHandle) error {
		tmpl := sealedObjectTemplate
		if len(policy.PCRs) > 0 || policy.SignerPub != nil {
			calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
			if err != nil {
				return err
			}
			if len(policy.PCRs) > 0 {
				digest, sel, err := readPCRDigest(dev, policy.PCRs)
				if err != nil {
					return err
				}
				if err := (tpm2.PolicyPCR{
					PcrDigest: digest,
					Pcrs:      sel,
				}).Update(calc); err != nil {
					return fmt.Errorf("computing PolicyPCR digest: %w", err)
				}
			}
			if policy.SignerPub != nil {
				keyName, err := tpm2.ObjectName(&pubArea)
				if err != nil {
					return fmt.Errorf("computing signer object name: %w", err)
				}
				if err := (tpm2.PolicySigned{
					AuthObject: tpm2.NamedHandle{Name: *keyName},
				}).Update(calc); err != nil {
					return fmt.Errorf("computing PolicySigned digest: %w", err)
				}
			}
			tmpl.AuthPolicy = tpm2.TPM2BDigest{Buffer: calc.Hash().Digest}
			tmpl.ObjectAttributes.UserWithAuth = false
		}

		create := tpm2.Create{
			ParentHandle: srk,
			InSensitive: tpm2.TPM2BSensitiveCreate{
				Sensitive: &tpm2.TPMSSensitiveCreate{
					Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{
						Buffer: secret,
					}),
				},
			},
			InPublic: tpm2.New2B(tmpl),
		}
		rsp, err := create.Execute(dev)
		if err != nil {
			return fmt.Errorf("sealing policy object to TPM: %w", err)
		}
		rawBlob = encodeBlob(tpm2.Marshal(rsp.OutPublic), tpm2.Marshal(rsp.OutPrivate))
		return nil
	})
	if err != nil {
		return nil, err
	}

	return json.Marshal(policyBlobEnvelope{
		Version:   1,
		PCRs:      policy.PCRs,
		SignerPub: signerPubDER,
		TPMBlob:   rawBlob,
	})
}

func linuxUnsealWithPolicy(blob []byte, auth UnsealAuth) ([]byte, error) {
	var env policyBlobEnvelope
	if err := json.Unmarshal(blob, &env); err != nil || env.Version != 1 || len(env.TPMBlob) == 0 {
		return linuxUnseal(blob)
	}

	pubBytes, privBytes, err := decodeBlob(env.TPMBlob)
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

	var expectedPub *ecdsa.PublicKey
	if len(env.SignerPub) > 0 {
		k, err := x509.ParsePKIXPublicKey(env.SignerPub)
		if err != nil {
			return nil, fmt.Errorf("parsing policy signer public key: %w", err)
		}
		ecPub, ok := k.(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("policy signer key is not ECDSA")
		}
		expectedPub = ecPub
	}

	var secret []byte
	err = withPrimary(func(dev transport.TPM, srk tpm2.AuthHandle) error {
		loaded, err := (tpm2.Load{
			ParentHandle: srk,
			InPrivate:    *priv,
			InPublic:     *pub,
		}).Execute(dev)
		if err != nil {
			return fmt.Errorf("the TPM refused this sealed blob: %w", err)
		}
		defer func() {
			_, _ = (tpm2.FlushContext{FlushHandle: loaded.ObjectHandle}).Execute(dev)
		}()

		var session tpm2.Session
		if len(env.PCRs) > 0 || expectedPub != nil {
			var authObjHandle tpm2.TPMHandle
			var authObjName tpm2.TPM2BName
			if expectedPub != nil {
				ext, err := (tpm2.LoadExternal{
					InPublic:  tpm2.New2B(ecdsaPubToTPMTPublic(expectedPub)),
					Hierarchy: tpm2.TPMRHOwner,
				}).Execute(dev)
				if err != nil {
					return fmt.Errorf("loading policy signer public key into TPM: %w", err)
				}
				defer func() {
					_, _ = (tpm2.FlushContext{FlushHandle: ext.ObjectHandle}).Execute(dev)
				}()
				authObjHandle = ext.ObjectHandle
				authObjName = ext.Name
			}

			session = tpm2.Policy(tpm2.TPMAlgSHA256, 16, func(t transport.TPM, handle tpm2.TPMISHPolicy, nonceTPM tpm2.TPM2BNonce) error {
				if len(env.PCRs) > 0 {
					sel := tpm2.TPMLPCRSelection{
						PCRSelections: []tpm2.TPMSPCRSelection{{
							Hash:      tpm2.TPMAlgSHA256,
							PCRSelect: pcrSelectionBytes(env.PCRs),
						}},
					}
					if _, err := (tpm2.PolicyPCR{
						PolicySession: handle,
						Pcrs:          sel,
					}).Execute(t); err != nil {
						return fmt.Errorf("TPM PolicyPCR failed (boot state changed): %w", err)
					}
				}
				if expectedPub != nil {
					sig, err := signPolicyNonce(auth.Signer, nonceTPM.Buffer)
					if err != nil {
						return err
					}
					if _, err := (tpm2.PolicySigned{
						AuthObject: tpm2.NamedHandle{
							Handle: authObjHandle,
							Name:   authObjName,
						},
						PolicySession: handle,
						NonceTPM:      nonceTPM,
						Auth:          sig,
					}).Execute(t); err != nil {
						return fmt.Errorf("TPM PolicySigned authorization failed: %w", err)
					}
				}
				return nil
			})
		}

		unsealCmd := tpm2.Unseal{
			ItemHandle: tpm2.AuthHandle{
				Handle: loaded.ObjectHandle,
				Name:   loaded.Name,
				Auth:   session,
			},
		}
		if session == nil {
			unsealCmd.ItemHandle = tpm2.NamedHandle{
				Handle: loaded.ObjectHandle,
				Name:   loaded.Name,
			}
		}
		rsp, err := unsealCmd.Execute(dev)
		if err != nil {
			return fmt.Errorf("unsealing policy object: %w", err)
		}
		secret = append([]byte{}, rsp.OutData.Buffer...)
		return nil
	})
	return secret, err
}

// Fallback policy sealing for test providers that only implement Provider.
func sealWithFallbackProvider(p Provider, secret []byte, policy SealPolicy) ([]byte, error) {
	var signerPubDER []byte
	if policy.SignerPub != nil {
		var err error
		signerPubDER, err = x509.MarshalPKIXPublicKey(policy.SignerPub)
		if err != nil {
			return nil, err
		}
	}
	raw, err := p.Seal(secret)
	if err != nil {
		return nil, err
	}
	return json.Marshal(policyBlobEnvelope{
		Version:   1,
		PCRs:      policy.PCRs,
		SignerPub: signerPubDER,
		TPMBlob:   raw,
	})
}

func unsealWithFallbackProvider(p Provider, blob []byte, auth UnsealAuth) ([]byte, error) {
	var env policyBlobEnvelope
	if err := json.Unmarshal(blob, &env); err != nil || env.Version != 1 || len(env.TPMBlob) == 0 {
		return p.Unseal(blob)
	}
	if len(env.SignerPub) > 0 {
		k, err := x509.ParsePKIXPublicKey(env.SignerPub)
		if err != nil {
			return nil, fmt.Errorf("parsing policy signer key: %w", err)
		}
		expectedPub, ok := k.(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("policy signer key is not ECDSA")
		}
		if auth.Signer == nil {
			return nil, errors.New("PolicySigned authorization denied: missing signing key")
		}
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
		digest := policySignedDigest(nonce, 0)
		r, s, err := ecdsa.Sign(rand.Reader, auth.Signer, digest[:])
		if err != nil {
			return nil, err
		}
		if !verifyP256Signature(expectedPub, digest[:], r, s) {
			return nil, errors.New("TPM PolicySigned authorization failed: invalid signature")
		}
	}
	return p.Unseal(env.TPMBlob)
}

func verifyP256Signature(pub *ecdsa.PublicKey, digest []byte, r, s *big.Int) bool {
	if pub == nil || r == nil || s == nil {
		return false
	}
	return ecdsa.Verify(pub, digest, r, s)
}
