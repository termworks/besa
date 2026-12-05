package fido

import (
	"github.com/fxamacker/cbor/v2"

	"github.com/termworks/besa/src/pkg/vault"
)

// DefaultAAGUID identifies the Besa virtual FIDO2 authenticator.
var DefaultAAGUID = [16]byte{
	0x9d, 0x3a, 0x5b, 0x71, 0x2c, 0x84, 0x4e, 0x1f,
	0xa7, 0x60, 0xc3, 0x18, 0xe5, 0x02, 0xbb, 0x46,
}

const (
	CtapMakeCredential = 0x01
	CtapGetAssertion   = 0x02
	CtapGetInfo        = 0x04
	CtapClientPIN      = 0x06
	CtapReset          = 0x07
	CtapGetNextAssert  = 0x08
	CtapSelection      = 0x0B

	StatusOK                 = 0x00
	StatusInvalidParameter   = 0x02
	StatusInvalidLength      = 0x03
	StatusCredentialExcluded = 0x19
	StatusUnsupportedAlgo    = 0x26
	StatusOperationDenied    = 0x27
	StatusUnsupportedOption  = 0x2B
	StatusKeepaliveCancel    = 0x2D
	StatusNoCredentials      = 0x2E
	StatusUserActionTimeout  = 0x2F
	StatusNotAllowed         = 0x30
	StatusPinInvalid         = 0x31
	StatusPinNotSet          = 0x35
	StatusOther              = 0x7F

	algES256 = -7
)

type pubKeyCredParam struct {
	Type string `cbor:"type"`
	Alg  int    `cbor:"alg"`
}

type makeCredentialRequest struct {
	ClientDataHash   []byte                       `cbor:"1,keyasint"`
	RP               vault.RPEntity               `cbor:"2,keyasint"`
	User             vault.UserEntity             `cbor:"3,keyasint"`
	PubKeyCredParams []pubKeyCredParam            `cbor:"4,keyasint"`
	ExcludeList      []vault.CredentialDescriptor `cbor:"5,keyasint,omitempty"`
	Extensions       map[string]any               `cbor:"6,keyasint,omitempty"`
	Options          map[string]bool              `cbor:"7,keyasint,omitempty"`
	PinUvAuthParam   *[]byte                      `cbor:"8,keyasint,omitempty"`
	PinUvAuthProto   uint                         `cbor:"9,keyasint,omitempty"`
}

type makeCredentialResponse struct {
	Fmt      string         `cbor:"1,keyasint"`
	AuthData []byte         `cbor:"2,keyasint"`
	AttStmt  map[string]any `cbor:"3,keyasint"`
}

// GetAssertionRequest is the CTAP2 authenticatorGetAssertion CBOR payload.
type GetAssertionRequest struct {
	RPID           string                       `cbor:"1,keyasint"`
	ClientDataHash []byte                       `cbor:"2,keyasint"`
	AllowList      []vault.CredentialDescriptor `cbor:"3,keyasint,omitempty"`
	Extensions     map[string]any               `cbor:"4,keyasint,omitempty"`
	Options        map[string]bool              `cbor:"5,keyasint,omitempty"`
	PinUvAuthParam []byte                       `cbor:"6,keyasint,omitempty"`
	PinUvAuthProto uint                         `cbor:"7,keyasint,omitempty"`
}

// GetAssertionResponse is the CTAP2 authenticatorGetAssertion CBOR response.
type GetAssertionResponse struct {
	Credential          vault.CredentialDescriptor `cbor:"1,keyasint"`
	AuthData            []byte                     `cbor:"2,keyasint"`
	Signature           []byte                     `cbor:"3,keyasint"`
	User                *vault.UserEntity          `cbor:"4,keyasint,omitempty"`
	NumberOfCredentials int                        `cbor:"5,keyasint,omitempty"`
}

type coseKey struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

type authenticatorInfo struct {
	Versions   []string        `cbor:"1,keyasint"`
	AAGUID     []byte          `cbor:"3,keyasint"`
	Options    map[string]bool `cbor:"4,keyasint"`
	MaxMsgSize uint            `cbor:"5,keyasint"`
}

var (
	ctapEncMode cbor.EncMode
	ctapDecMode cbor.DecMode
)

func init() {
	var err error
	ctapEncMode, err = cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	opts := cbor.DecOptions{
		DupMapKey:       cbor.DupMapKeyEnforcedAPF,
		IndefLength:     cbor.IndefLengthForbidden,
		MaxNestedLevels: 16,
		UTF8:            cbor.UTF8RejectInvalid,
	}
	ctapDecMode, err = opts.DecMode()
	if err != nil {
		panic(err)
	}
}

// MarshalCBOR encodes v using canonical CTAP2 CBOR encoding.
func MarshalCBOR(v any) ([]byte, error) {
	return ctapEncMode.Marshal(v)
}

// UnmarshalCBOR decodes strict CTAP2 CBOR into dst.
func UnmarshalCBOR(raw []byte, dst any) error {
	return ctapDecMode.Unmarshal(raw, dst)
}
