package syncmesh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	RosterDomain = "tw-roster/1"
	AuthDomain   = "tw-auth/2"
)

// NodeKey holds a machine-local Ed25519 identity keypair.
type NodeKey struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
	PubB64  string
	NodeID  string
}

// NodeIDFromPub derives the 16-hex-char cryptographic node ID from an Ed25519 public key.
func NodeIDFromPub(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// DecodePubKey decodes a base64 Ed25519 public key and validates its length.
func DecodePubKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("decoding public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length %d", len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// LoadOrCreateNodeKey loads `<stateDir>/node.key` or generates a new 0600 Ed25519 keypair.
func LoadOrCreateNodeKey(stateDir string) (*NodeKey, error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("creating state directory: %w", err)
	}
	keyPath := filepath.Join(stateDir, "node.key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		seed, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if decErr != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("corrupt node key at %s", keyPath)
		}
		priv := ed25519.NewKeyFromSeed(seed)
		pub := priv.Public().(ed25519.PublicKey)
		return &NodeKey{
			Private: priv,
			Public:  pub,
			PubB64:  base64.StdEncoding.EncodeToString(pub),
			NodeID:  NodeIDFromPub(pub),
		}, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("reading %s: %w", keyPath, err)
	}

	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("generating node key: %w", err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	encoded := base64.StdEncoding.EncodeToString(seed) + "\n"
	tmp := fmt.Sprintf("%s.tmp.%d", keyPath, os.Getpid())
	if err := os.WriteFile(tmp, []byte(encoded), 0o600); err != nil {
		return nil, fmt.Errorf("writing %s: %w", keyPath, err)
	}
	if err := os.Rename(tmp, keyPath); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("committing %s: %w", keyPath, err)
	}
	return &NodeKey{
		Private: priv,
		Public:  pub,
		PubB64:  base64.StdEncoding.EncodeToString(pub),
		NodeID:  NodeIDFromPub(pub),
	}, nil
}

// RandomNonce returns a fresh 32-byte random nonce encoded as standard base64.
func RandomNonce() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func authPreimage(peerNonce, localNonce, peerID, localID string) []byte {
	return []byte(strings.Join([]string{AuthDomain, peerNonce, localNonce, peerID, localID}, "\n"))
}

// SignAuthChallenge signs a mutual tw-sync/2 session challenge.
func (k *NodeKey) SignAuthChallenge(peerNonce, localNonce, peerID string) string {
	sig := ed25519.Sign(k.Private, authPreimage(peerNonce, localNonce, peerID, k.NodeID))
	return base64.StdEncoding.EncodeToString(sig)
}

// VerifyAuthChallenge verifies a remote peer's tw-sync/2 challenge signature.
func VerifyAuthChallenge(remotePubB64, localNonce, remoteNonce, localID, remoteID, sigB64 string) error {
	pub, err := DecodePubKey(remotePubB64)
	if err != nil {
		return err
	}
	if NodeIDFromPub(pub) != remoteID {
		return errors.New("remote node_id does not match public key")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid auth signature encoding")
	}
	if !ed25519.Verify(pub, authPreimage(localNonce, remoteNonce, localID, remoteID), sig) {
		return errors.New("auth challenge signature verification failed")
	}
	return nil
}

// RosterEntry is a cryptographically signed trust or revocation attestation.
type RosterEntry struct {
	IssuerID    string   `json:"issuer_id"`
	IssuerPub   string   `json:"issuer_pub"`
	SubjectID   string   `json:"subject_id"`
	SubjectName string   `json:"subject_name"`
	SubjectHost string   `json:"subject_host"`
	SubjectPort int      `json:"subject_port"`
	SubjectUser string   `json:"subject_user"`
	SubjectPub  string   `json:"subject_pub"`
	SubjectRole PeerRole `json:"subject_role"`
	Action      string   `json:"action"`
	Seq         int64    `json:"seq"`
	Sig         string   `json:"sig"`
}

func (e RosterEntry) signingPreimage() []byte {
	return []byte(strings.Join([]string{
		RosterDomain,
		e.IssuerID,
		e.SubjectID,
		e.SubjectName,
		e.SubjectHost,
		strconv.Itoa(e.SubjectPort),
		e.SubjectUser,
		e.SubjectPub,
		string(e.SubjectRole),
		e.Action,
		strconv.FormatInt(e.Seq, 10),
	}, "\n"))
}

// SignRosterEntry creates a signed trust or revocation entry issued by k.
func (k *NodeKey) SignRosterEntry(
	subjectID, subjectName, subjectHost string,
	subjectPort int,
	subjectUser, subjectPub string,
	subjectRole PeerRole,
	action string,
	seq int64,
) RosterEntry {
	if subjectRole != RoleRelay {
		subjectRole = RolePeer
	}
	e := RosterEntry{
		IssuerID:    k.NodeID,
		IssuerPub:   k.PubB64,
		SubjectID:   subjectID,
		SubjectName: subjectName,
		SubjectHost: subjectHost,
		SubjectPort: subjectPort,
		SubjectUser: subjectUser,
		SubjectPub:  subjectPub,
		SubjectRole: subjectRole,
		Action:      action,
		Seq:         seq,
	}
	sig := ed25519.Sign(k.Private, e.signingPreimage())
	e.Sig = base64.StdEncoding.EncodeToString(sig)
	return e
}

// Verify validates the issuer/subject node IDs, fields, and Ed25519 signature.
func (e RosterEntry) Verify() error {
	if e.Action != "trust" && e.Action != "revoke" {
		return fmt.Errorf("invalid roster action %q", e.Action)
	}
	if e.SubjectRole != RolePeer && e.SubjectRole != RoleRelay {
		return fmt.Errorf("invalid roster role %q", e.SubjectRole)
	}
	issuerPub, err := DecodePubKey(e.IssuerPub)
	if err != nil {
		return fmt.Errorf("issuer pubkey: %w", err)
	}
	if NodeIDFromPub(issuerPub) != e.IssuerID {
		return errors.New("issuer_id does not match issuer_pub")
	}
	subjectPub, err := DecodePubKey(e.SubjectPub)
	if err != nil {
		return fmt.Errorf("subject pubkey: %w", err)
	}
	if NodeIDFromPub(subjectPub) != e.SubjectID {
		return errors.New("subject_id does not match subject_pub")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(e.Sig))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid roster signature")
	}
	if !ed25519.Verify(issuerPub, e.signingPreimage(), sig) {
		return errors.New("roster signature verification failed")
	}
	return nil
}
