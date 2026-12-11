package syncmesh

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/termworks/besa/src/pkg/vault"
)

type PeerRole string

const (
	RolePeer  PeerRole = "peer"
	RoleRelay PeerRole = "relay"
)

type Direction int

const (
	DirBoth Direction = iota
	DirPull
	DirPush
)

// PeerSpec describes an SSH target and optional pinned peer identity.
type PeerSpec struct {
	NodeID string
	Name   string
	Host   string
	User   string
	Port   int
	Key    string
	Role   PeerRole
	Bin    string
	PubKey string
}

func ParsePeerTarget(target string) PeerSpec {
	user := ""
	rest := strings.TrimSpace(target)
	if u, h, ok := strings.Cut(rest, "@"); ok {
		user = u
		rest = h
	}
	host := rest
	port := 0
	if strings.HasPrefix(rest, "[") {
		if h, p, ok := strings.Cut(rest[1:], "]:"); ok {
			host = h
			port, _ = strconv.Atoi(p)
		} else {
			host = strings.Trim(rest, "[]")
		}
	} else if strings.Count(rest, ":") == 1 {
		h, p, _ := strings.Cut(rest, ":")
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			host = h
			port = n
		}
	}
	return PeerSpec{
		Name: host,
		Host: host,
		User: user,
		Port: port,
		Role: RolePeer,
	}
}

func (p PeerSpec) SSHDestination() string {
	if p.User != "" {
		return p.User + "@" + p.Host
	}
	return p.Host
}

// NodeStore describes one local besa node (either a workstation or a keyless blind relay).
type NodeStore struct {
	Lock       *SyncLock
	DataDir    string
	ExtraIDs   []age.Identity
	AutoTrust  bool
	AutoEnroll bool
}

func (n *NodeStore) Identity() string { return n.Lock.Self.Name }
func (n *NodeStore) Role() PeerRole   { return n.Lock.Self.Role }

func (n *NodeStore) VaultPath(scope string) (string, vault.Kind, error) {
	switch scope {
	case "passwords":
		return filepath.Join(n.DataDir, "vault.pkv.password"), vault.KindPassword, nil
	case "passkeys":
		return filepath.Join(n.DataDir, "vault.pkv.passkey"), vault.KindPasskey, nil
	default:
		return "", "", fmt.Errorf("unknown besa sync scope %q (want passwords or passkeys)", scope)
	}
}

var DefaultScopes = []string{"passwords", "passkeys"}

type ScopeOutcome struct {
	Scope         string
	Pulled        int
	Pushed        int
	Merged        bool
	Enrolled      bool
	NeedsEnroll   bool
	NeedsYubiKey  bool
	UnmergedHeads int
}

type SessionOutcome struct {
	RemoteID   string
	RemotePeer string
	RemoteRole PeerRole
	Scopes     []ScopeOutcome
}

func (s SessionOutcome) PulledTotal() int {
	n := 0
	for _, sc := range s.Scopes {
		n += sc.Pulled
	}
	return n
}

func (s SessionOutcome) PushedTotal() int {
	n := 0
	for _, sc := range s.Scopes {
		n += sc.Pushed
	}
	return n
}

func asString(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func asStringSlice(m map[string]any, key string) []string {
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, el := range raw {
		if s, ok := el.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func decodeRosterEntries(raw any) []RosterEntry {
	if raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var out []RosterEntry
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	return out
}

func encodeBlobMap(b DAGBlob) map[string]any {
	return map[string]any{
		"hash":       b.Hash,
		"parents":    b.Parents,
		"author":     b.Author,
		"created_at": b.CreatedAt,
		"data":       base64.StdEncoding.EncodeToString(b.Data),
	}
}

func decodeBlobMap(raw any) (DAGBlob, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return DAGBlob{}, errors.New("invalid blob object")
	}
	data, err := base64.StdEncoding.DecodeString(asString(m, "data"))
	if err != nil {
		return DAGBlob{}, fmt.Errorf("invalid base64 blob data: %w", err)
	}
	return DAGBlob{
		Hash:      asString(m, "hash"),
		Parents:   asStringSlice(m, "parents"),
		Author:    asString(m, "author"),
		CreatedAt: asString(m, "created_at"),
		Data:      data,
	}, nil
}

func encodeNodesMeta(nodes map[string]DAGNodeMeta) map[string]any {
	out := make(map[string]any, len(nodes))
	for h, m := range nodes {
		out[h] = map[string]any{
			"parents":    m.Parents,
			"author":     m.Author,
			"created_at": m.CreatedAt,
		}
	}
	return out
}

func decodeNodesMeta(raw any) map[string]DAGNodeMeta {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]DAGNodeMeta, len(m))
	for h, v := range m {
		vm, ok := v.(map[string]any)
		if !ok {
			continue
		}
		out[h] = DAGNodeMeta{
			Parents:   asStringSlice(vm, "parents"),
			Author:    asString(vm, "author"),
			CreatedAt: asString(vm, "created_at"),
		}
	}
	return out
}

func computeMissing(remoteHeads, localKnown []string) []string {
	known := make(map[string]bool, len(localKnown))
	for _, h := range localKnown {
		known[h] = true
	}
	var want []string
	for _, h := range remoteHeads {
		if !known[h] {
			want = append(want, h)
		}
	}
	return want
}

// RunPairInitiator executes mutual Ed25519 pairing with a remote peer and pins both sides.
func RunPairInitiator(
	r io.Reader,
	w io.Writer,
	node *NodeStore,
	target PeerSpec,
) (*LockedPeer, error) {
	node.Lock.EnsureSelfAttestation()
	nonceA, err := RandomNonce()
	if err != nil {
		return nil, err
	}
	wantRole := target.Role
	if wantRole != RoleRelay {
		wantRole = RolePeer
	}
	if err := WriteFrame(w, map[string]any{
		"t":                "hello",
		"proto":            ProtoVersion,
		"tool":             "besa",
		"schema":           SchemaVersion,
		"mode":             "pair",
		"node_id":          node.Lock.Self.NodeID,
		"name":             node.Lock.Self.Name,
		"pubkey":           node.Lock.Self.PubKey,
		"role":             string(node.Lock.Self.Role),
		"want_remote_role": string(wantRole),
		"nonce":            nonceA,
	}); err != nil {
		return nil, err
	}

	ack, err := ReadFrame(r)
	if err != nil {
		return nil, fmt.Errorf("remote peer did not answer besa pair handshake: %w", err)
	}
	if asString(ack, "t") == "error" {
		return nil, errors.New(asString(ack, "msg"))
	}
	if asString(ack, "t") != "hello_ack" || asString(ack, "proto") != ProtoVersion || asString(ack, "tool") != "besa" {
		return nil, errors.New("remote peer does not speak tw-sync/2 for besa")
	}

	remoteID := asString(ack, "node_id")
	remoteName := asString(ack, "name")
	remotePub := asString(ack, "pubkey")
	remoteNonce := asString(ack, "nonce")
	remoteSig := asString(ack, "sig")
	remoteRole := RolePeer
	if asString(ack, "role") == string(RoleRelay) || target.Role == RoleRelay {
		remoteRole = RoleRelay
	}
	if err := VerifyAuthChallenge(remotePub, nonceA, remoteNonce, node.Lock.Self.NodeID, remoteID, remoteSig); err != nil {
		return nil, fmt.Errorf("verifying remote peer identity: %w", err)
	}

	peerName := remoteName
	if target.Name != "" && target.Name != target.Host {
		peerName = target.Name
	}
	if peerName == "" {
		peerName = target.Host
	}
	pinned, err := node.Lock.PinTrustedPeer(
		remoteID, peerName, target.Host, target.Port, target.User, target.Key, target.Bin, remotePub, remoteRole,
	)
	if err != nil {
		return nil, err
	}

	sigA := node.Lock.Key().SignAuthChallenge(remoteNonce, nonceA, remoteID)
	if err := WriteFrame(w, map[string]any{
		"t":      "auth_finish",
		"sig":    sigA,
		"roster": node.Lock.Roster,
	}); err != nil {
		return nil, err
	}

	done, err := ReadFrame(r)
	if err != nil {
		return nil, err
	}
	if asString(done, "t") == "error" {
		return nil, errors.New(asString(done, "msg"))
	}
	node.Lock.MergeRoster(decodeRosterEntries(done["roster"]), node.AutoTrust)
	if err := node.Lock.Save(); err != nil {
		return nil, err
	}
	return pinned, nil
}

// RunInitiator runs the client half of a `tw-sync/2` session with mutual Ed25519 auth & roster sync.
func RunInitiator(
	r io.Reader,
	w io.Writer,
	node *NodeStore,
	expected *PeerSpec,
	scopes []string,
	dir Direction,
	dryRun bool,
) (SessionOutcome, error) {
	var outcome SessionOutcome
	node.Lock.EnsureSelfAttestation()

	nonceA, err := RandomNonce()
	if err != nil {
		return outcome, err
	}
	if err := WriteFrame(w, map[string]any{
		"t":       "hello",
		"proto":   ProtoVersion,
		"tool":    "besa",
		"schema":  SchemaVersion,
		"mode":    "sync",
		"node_id": node.Lock.Self.NodeID,
		"name":    node.Lock.Self.Name,
		"pubkey":  node.Lock.Self.PubKey,
		"role":    string(node.Role()),
		"nonce":   nonceA,
		"scopes":  scopes,
	}); err != nil {
		return outcome, err
	}

	ack, err := ReadFrame(r)
	if err != nil {
		return outcome, fmt.Errorf("remote peer did not answer as besa sync: %w", err)
	}
	if asString(ack, "t") == "error" {
		return outcome, errors.New(asString(ack, "msg"))
	}
	if asString(ack, "t") != "hello_ack" || asString(ack, "proto") != ProtoVersion || asString(ack, "tool") != "besa" {
		return outcome, errors.New("remote peer does not speak tw-sync/2 for besa")
	}

	remoteID := asString(ack, "node_id")
	remoteName := asString(ack, "name")
	remotePub := asString(ack, "pubkey")
	remoteNonce := asString(ack, "nonce")
	remoteSig := asString(ack, "sig")

	if err := VerifyAuthChallenge(remotePub, nonceA, remoteNonce, node.Lock.Self.NodeID, remoteID, remoteSig); err != nil {
		return outcome, fmt.Errorf("remote peer authentication failed: %w", err)
	}

	// Enforce pinned public key against sync.lock (MITM protection).
	if expected != nil && expected.NodeID != "" && expected.NodeID != remoteID {
		return outcome, fmt.Errorf("pubkey mismatch for %s (expected node %s, got %s) — run `besa sync untrust %s && besa sync trust %s` to re-pin",
			expected.Name, expected.NodeID, remoteID, expected.Name, expected.Host)
	}
	if expected != nil && expected.PubKey != "" && expected.PubKey != remotePub {
		return outcome, fmt.Errorf("pubkey mismatch for %s — run `besa sync untrust %s && besa sync trust %s` to re-pin",
			expected.Name, expected.Name, expected.Host)
	}
	pinned := node.Lock.Peers[remoteID]
	if pinned == nil || pinned.State != StateTrusted {
		return outcome, fmt.Errorf("remote peer %s (%s) is not trusted — run `besa sync trust` first", remoteName, remoteID)
	}
	if pinned.PubKey != remotePub {
		return outcome, fmt.Errorf("pubkey mismatch for %s — run `besa sync untrust %s && besa sync trust %s` to re-pin",
			pinned.Name, pinned.Name, pinned.Host)
	}

	sigA := node.Lock.Key().SignAuthChallenge(remoteNonce, nonceA, remoteID)
	if err := WriteFrame(w, map[string]any{
		"t":   "auth_finish",
		"sig": sigA,
	}); err != nil {
		return outcome, err
	}

	// Exchange signed mesh roster before data sync.
	if err := WriteFrame(w, map[string]any{
		"t":       "roster_sync",
		"dry_run": dryRun,
		"entries": node.Lock.Roster,
	}); err != nil {
		return outcome, err
	}
	rosterAck, err := ReadFrame(r)
	if err != nil {
		return outcome, err
	}
	if asString(rosterAck, "t") == "error" {
		return outcome, errors.New(asString(rosterAck, "msg"))
	}
	if !dryRun {
		node.Lock.MergeRoster(decodeRosterEntries(rosterAck["entries"]), node.AutoTrust)
		if lp := node.Lock.Peers[remoteID]; lp != nil {
			lp.LastSync = time.Now().Unix()
		}
		_ = node.Lock.Save()
	}

	outcome.RemoteID = remoteID
	outcome.RemotePeer = remoteName
	outcome.RemoteRole = RolePeer
	if asString(ack, "role") == string(RoleRelay) {
		outcome.RemoteRole = RoleRelay
	}
	remoteScopes := map[string]bool{}
	for _, s := range asStringSlice(ack, "scopes") {
		remoteScopes[s] = true
	}

	for _, scope := range scopes {
		if !remoteScopes[scope] {
			continue
		}
		vPath, kind, err := node.VaultPath(scope)
		if err != nil {
			return outcome, err
		}
		dag := OpenDAGStore(node.DataDir, scope)
		var st *DAGState
		if node.Role() == RoleRelay {
			st, err = dag.LoadState()
		} else {
			st, err = dag.ObserveLocalVault(vPath, node.Identity())
		}
		if err != nil {
			return outcome, err
		}

		localHeads := dag.LiveHeads(st)
		if err := WriteFrame(w, map[string]any{
			"t":     "dag_heads",
			"scope": scope,
			"heads": localHeads,
			"known": dag.KnownHashesWithBlobs(st),
		}); err != nil {
			return outcome, err
		}

		resp, err := ReadFrame(r)
		if err != nil {
			return outcome, err
		}
		if asString(resp, "t") == "error" {
			return outcome, errors.New(asString(resp, "msg"))
		}
		remoteHeads := asStringSlice(resp, "heads")
		remoteWant := asStringSlice(resp, "want")
		localWant := computeMissing(remoteHeads, dag.KnownHashesWithBlobs(st))

		if dir == DirPull {
			remoteWant = nil
		}
		if dir == DirPush {
			localWant = nil
		}

		scOut := ScopeOutcome{Scope: scope}
		if dryRun {
			scOut.Pulled = len(localWant)
			scOut.Pushed = len(remoteWant)
			outcome.Scopes = append(outcome.Scopes, scOut)
			continue
		}

		if len(localWant) > 0 || len(remoteWant) > 0 {
			pushBlobs := make([]any, 0, len(remoteWant))
			for _, h := range remoteWant {
				raw, err := dag.ReadBlob(h)
				if err != nil {
					continue
				}
				meta := st.Nodes[h]
				pushBlobs = append(pushBlobs, encodeBlobMap(DAGBlob{
					Hash:      h,
					Parents:   meta.Parents,
					Author:    meta.Author,
					CreatedAt: meta.CreatedAt,
					Data:      raw,
				}))
			}

			if err := WriteFrame(w, map[string]any{
				"t":       "dag_sync",
				"scope":   scope,
				"dry_run": false,
				"want":    localWant,
				"push":    pushBlobs,
				"nodes":   encodeNodesMeta(st.Nodes),
			}); err != nil {
				return outcome, err
			}

			syncRes, err := ReadFrame(r)
			if err != nil {
				return outcome, err
			}
			if asString(syncRes, "t") == "error" {
				return outcome, errors.New(asString(syncRes, "msg"))
			}
			if f, ok := syncRes["applied"].(float64); ok {
				scOut.Pushed = int(f)
			}

			if rawList, ok := syncRes["blobs"].([]any); ok {
				for _, item := range rawList {
					blob, err := decodeBlobMap(item)
					if err != nil {
						return outcome, err
					}
					added, err := dag.IngestBlob(blob, false)
					if err != nil {
						return outcome, err
					}
					if added {
						scOut.Pulled++
					}
				}
			}
			if remoteNodes := decodeNodesMeta(syncRes["nodes"]); len(remoteNodes) > 0 && dir != DirPush {
				if _, err := dag.MergeNodesMeta(remoteNodes, false); err != nil {
					return outcome, err
				}
			}
		}

		// Converge local frontier (merging concurrent heads and/or auto-enrolling local TPM via YubiKey),
		// even when no new blobs moved (e.g. user just plugged in YubiKey to resolve staged heads or enroll).
		if node.Role() != RoleRelay {
			conv, err := dag.ConvergeFrontier(vPath, kind, node.DataDir, node.ExtraIDs, node.Identity(), node.AutoEnroll)
			if err != nil {
				return outcome, fmt.Errorf("converging %s vault: %w", scope, err)
			}
			scOut.Enrolled = conv.Enrolled
			scOut.NeedsEnroll = conv.NeedsEnroll
			scOut.NeedsYubiKey = conv.NeedsYubiKey
			scOut.UnmergedHeads = conv.UnmergedHeads
			if conv.MergedBlob != nil && dir != DirPull {
				scOut.Merged = !conv.Enrolled || (conv.Stats.Added+conv.Stats.Updated+conv.Stats.Deleted+conv.Stats.Kept > 0)
				if err := WriteFrame(w, map[string]any{
					"t":       "dag_sync",
					"scope":   scope,
					"dry_run": false,
					"want":    []string{},
					"push":    []any{encodeBlobMap(*conv.MergedBlob)},
				}); err != nil {
					return outcome, err
				}
				ackMerge, err := ReadFrame(r)
				if err != nil {
					return outcome, err
				}
				if asString(ackMerge, "t") == "error" {
					return outcome, errors.New(asString(ackMerge, "msg"))
				}
				scOut.Pushed++
			}
		}

		outcome.Scopes = append(outcome.Scopes, scOut)
	}

	_ = WriteFrame(w, map[string]any{"t": "done"})
	_, _ = ReadFrame(r)
	return outcome, nil
}

// RunResponder runs the server half (`besa sync --stdio [--pair] [--relay]`) of `tw-sync/2`.
func RunResponder(r io.Reader, w io.Writer, node *NodeStore, allowedScopes []string, allowPair bool) error {
	node.Lock.EnsureSelfAttestation()

	hello, err := ReadFrame(r)
	if err != nil {
		return err
	}
	if asString(hello, "t") != "hello" || asString(hello, "proto") != ProtoVersion || asString(hello, "tool") != "besa" {
		_ = WriteFrame(w, map[string]any{"t": "error", "msg": "expected tw-sync/2 hello for besa"})
		return errors.New("invalid hello")
	}

	mode := asString(hello, "mode")
	callerID := asString(hello, "node_id")
	callerName := asString(hello, "name")
	callerPub := asString(hello, "pubkey")
	callerNonce := asString(hello, "nonce")
	callerRole := RolePeer
	if asString(hello, "role") == string(RoleRelay) {
		callerRole = RoleRelay
	}

	pub, err := DecodePubKey(callerPub)
	if err != nil || NodeIDFromPub(pub) != callerID {
		_ = WriteFrame(w, map[string]any{"t": "error", "msg": "invalid caller node_id or pubkey"})
		return errors.New("invalid caller identity")
	}

	if mode == "pair" {
		if !allowPair {
			_ = WriteFrame(w, map[string]any{"t": "error", "msg": "pairing not enabled on responder"})
			return errors.New("pairing not enabled")
		}
		if asString(hello, "want_remote_role") == string(RoleRelay) {
			node.Lock.Self.Role = RoleRelay
			node.Lock.EnsureSelfAttestation()
		}
		nonceB, err := RandomNonce()
		if err != nil {
			return err
		}
		sigB := node.Lock.Key().SignAuthChallenge(callerNonce, nonceB, callerID)
		if err := WriteFrame(w, map[string]any{
			"t":       "hello_ack",
			"proto":   ProtoVersion,
			"tool":    "besa",
			"schema":  SchemaVersion,
			"node_id": node.Lock.Self.NodeID,
			"name":    node.Lock.Self.Name,
			"pubkey":  node.Lock.Self.PubKey,
			"role":    string(node.Role()),
			"nonce":   nonceB,
			"sig":     sigB,
		}); err != nil {
			return err
		}
		fin, err := ReadFrame(r)
		if err != nil {
			return err
		}
		if asString(fin, "t") != "auth_finish" {
			_ = WriteFrame(w, map[string]any{"t": "error", "msg": "expected auth_finish"})
			return errors.New("expected auth_finish")
		}
		if err := VerifyAuthChallenge(callerPub, nonceB, callerNonce, node.Lock.Self.NodeID, callerID, asString(fin, "sig")); err != nil {
			_ = WriteFrame(w, map[string]any{"t": "error", "msg": "caller signature invalid"})
			return err
		}
		if _, err := node.Lock.PinTrustedPeer(callerID, callerName, "", 0, "", "", "", callerPub, callerRole); err != nil {
			_ = WriteFrame(w, map[string]any{"t": "error", "msg": err.Error()})
			return err
		}
		node.Lock.MergeRoster(decodeRosterEntries(fin["roster"]), node.AutoTrust)
		if err := node.Lock.Save(); err != nil {
			_ = WriteFrame(w, map[string]any{"t": "error", "msg": err.Error()})
			return err
		}
		return WriteFrame(w, map[string]any{
			"t":      "pair_done",
			"roster": node.Lock.Roster,
		})
	}

	// Normal sync mode: caller MUST be trusted with matching pinned pubkey.
	pinned := node.Lock.Peers[callerID]
	if pinned == nil {
		msg := fmt.Sprintf("peer %s (%s) is not trusted — run `besa sync trust` first", callerName, callerID)
		_ = WriteFrame(w, map[string]any{"t": "error", "msg": msg})
		return errors.New(msg)
	}
	if pinned.State == StateRevoked {
		msg := fmt.Sprintf("peer %s (%s) is revoked", pinned.Name, callerID)
		_ = WriteFrame(w, map[string]any{"t": "error", "msg": msg})
		return errors.New(msg)
	}
	if pinned.State != StateTrusted {
		msg := fmt.Sprintf("peer %s (%s) is %s — approve with `besa sync trust %s`", pinned.Name, callerID, pinned.State, pinned.Name)
		_ = WriteFrame(w, map[string]any{"t": "error", "msg": msg})
		return errors.New(msg)
	}
	if pinned.PubKey != callerPub {
		msg := fmt.Sprintf("pubkey mismatch for peer %s (%s)", pinned.Name, callerID)
		_ = WriteFrame(w, map[string]any{"t": "error", "msg": msg})
		return errors.New(msg)
	}

	nonceB, err := RandomNonce()
	if err != nil {
		return err
	}
	sigB := node.Lock.Key().SignAuthChallenge(callerNonce, nonceB, callerID)
	if err := WriteFrame(w, map[string]any{
		"t":       "hello_ack",
		"proto":   ProtoVersion,
		"tool":    "besa",
		"schema":  SchemaVersion,
		"node_id": node.Lock.Self.NodeID,
		"name":    node.Lock.Self.Name,
		"pubkey":  node.Lock.Self.PubKey,
		"role":    string(node.Role()),
		"nonce":   nonceB,
		"sig":     sigB,
		"scopes":  allowedScopes,
	}); err != nil {
		return err
	}

	fin, err := ReadFrame(r)
	if err != nil {
		return err
	}
	if asString(fin, "t") != "auth_finish" {
		_ = WriteFrame(w, map[string]any{"t": "error", "msg": "expected auth_finish"})
		return errors.New("expected auth_finish")
	}
	if err := VerifyAuthChallenge(callerPub, nonceB, callerNonce, node.Lock.Self.NodeID, callerID, asString(fin, "sig")); err != nil {
		_ = WriteFrame(w, map[string]any{"t": "error", "msg": "caller signature verification failed"})
		return err
	}

	allowed := map[string]bool{}
	for _, s := range allowedScopes {
		allowed[s] = true
	}

	for {
		msg, err := ReadFrame(r)
		if err != nil {
			return err
		}
		switch asString(msg, "t") {
		case "done":
			return WriteFrame(w, map[string]any{"t": "done"})
		case "roster_sync":
			dryRun, _ := msg["dry_run"].(bool)
			if !dryRun {
				node.Lock.MergeRoster(decodeRosterEntries(msg["entries"]), node.AutoTrust)
				if lp := node.Lock.Peers[callerID]; lp != nil {
					lp.LastSync = time.Now().Unix()
				}
				_ = node.Lock.Save()
			}
			if err := WriteFrame(w, map[string]any{
				"t":       "roster_sync",
				"entries": node.Lock.Roster,
			}); err != nil {
				return err
			}
		case "dag_heads":
			scope := asString(msg, "scope")
			if !allowed[scope] {
				_ = WriteFrame(w, map[string]any{"t": "error", "msg": "scope not allowed: " + scope})
				return fmt.Errorf("scope not allowed: %s", scope)
			}
			vPath, _, err := node.VaultPath(scope)
			if err != nil {
				_ = WriteFrame(w, map[string]any{"t": "error", "msg": err.Error()})
				return err
			}
			dag := OpenDAGStore(node.DataDir, scope)
			var st *DAGState
			if node.Role() == RoleRelay {
				st, err = dag.LoadState()
			} else {
				st, err = dag.ObserveLocalVault(vPath, node.Identity())
			}
			if err != nil {
				_ = WriteFrame(w, map[string]any{"t": "error", "msg": err.Error()})
				return err
			}
			remoteHeads := asStringSlice(msg, "heads")
			want := computeMissing(remoteHeads, dag.KnownHashesWithBlobs(st))
			if err := WriteFrame(w, map[string]any{
				"t":     "dag_heads",
				"scope": scope,
				"heads": dag.LiveHeads(st),
				"want":  want,
			}); err != nil {
				return err
			}
		case "dag_sync":
			scope := asString(msg, "scope")
			if !allowed[scope] {
				_ = WriteFrame(w, map[string]any{"t": "error", "msg": "scope not allowed: " + scope})
				return fmt.Errorf("scope not allowed: %s", scope)
			}
			vPath, kind, err := node.VaultPath(scope)
			if err != nil {
				_ = WriteFrame(w, map[string]any{"t": "error", "msg": err.Error()})
				return err
			}
			dryRun, _ := msg["dry_run"].(bool)
			dag := OpenDAGStore(node.DataDir, scope)
			preState, err := dag.LoadState()
			if err != nil {
				_ = WriteFrame(w, map[string]any{"t": "error", "msg": err.Error()})
				return err
			}
			want := asStringSlice(msg, "want")
			blobs := make([]any, 0, len(want))
			for _, h := range want {
				raw, err := dag.ReadBlob(h)
				if err != nil {
					continue
				}
				meta := preState.Nodes[h]
				blobs = append(blobs, encodeBlobMap(DAGBlob{
					Hash:      h,
					Parents:   meta.Parents,
					Author:    meta.Author,
					CreatedAt: meta.CreatedAt,
					Data:      raw,
				}))
			}

			applied := 0
			if pushList, ok := msg["push"].([]any); ok {
				for _, item := range pushList {
					blob, err := decodeBlobMap(item)
					if err != nil {
						_ = WriteFrame(w, map[string]any{"t": "error", "msg": err.Error()})
						return err
					}
					added, err := dag.IngestBlob(blob, dryRun)
					if err != nil {
						_ = WriteFrame(w, map[string]any{"t": "error", "msg": err.Error()})
						return err
					}
					if added {
						applied++
					}
				}
			}
			if !dryRun {
				if remoteNodes := decodeNodesMeta(msg["nodes"]); len(remoteNodes) > 0 {
					if _, err := dag.MergeNodesMeta(remoteNodes, false); err != nil {
						_ = WriteFrame(w, map[string]any{"t": "error", "msg": err.Error()})
						return err
					}
				}
			}

			if !dryRun && applied > 0 && node.Role() != RoleRelay {
				_, _ = dag.ConvergeFrontier(vPath, kind, node.DataDir, node.ExtraIDs, node.Identity(), false)
			}

			postState, err := dag.LoadState()
			if err != nil {
				_ = WriteFrame(w, map[string]any{"t": "error", "msg": err.Error()})
				return err
			}
			if err := WriteFrame(w, map[string]any{
				"t":       "dag_sync",
				"scope":   scope,
				"applied": applied,
				"blobs":   blobs,
				"nodes":   encodeNodesMeta(postState.Nodes),
			}); err != nil {
				return err
			}
		default:
			_ = WriteFrame(w, map[string]any{"t": "error", "msg": "unexpected message"})
			return fmt.Errorf("unexpected message %q", asString(msg, "t"))
		}
	}
}

func buildSSHCommand(peer PeerSpec, timeoutMs int, remoteArgs []string) (string, []string) {
	customSSH := strings.TrimSpace(os.Getenv("BESA_SSH"))
	sshBin := "ssh"
	var args []string
	if customSSH != "" {
		fields := strings.Fields(customSSH)
		sshBin = fields[0]
		if len(fields) > 1 {
			args = append(args, fields[1:]...)
		}
	} else {
		secs := (timeoutMs + 999) / 1000
		if secs < 1 {
			secs = 1
		}
		args = append(args, "-o", "BatchMode=yes", "-o", fmt.Sprintf("ConnectTimeout=%d", secs))
		if peer.Port > 0 {
			args = append(args, "-p", strconv.Itoa(peer.Port))
		}
		if peer.Key != "" {
			key := peer.Key
			if strings.HasPrefix(key, "~/") {
				if home, err := os.UserHomeDir(); err == nil {
					key = filepath.Join(home, key[2:])
				}
			}
			args = append(args, "-i", key)
		}
	}
	remoteBin := peer.Bin
	if remoteBin == "" {
		remoteBin = strings.TrimSpace(os.Getenv("BESA_SSH_REMOTE_BIN"))
	}
	if remoteBin == "" {
		remoteBin = "besa"
	}
	args = append(args, peer.SSHDestination(), remoteBin)
	args = append(args, remoteArgs...)
	return sshBin, args
}

// PairPeerOverSSH connects to `peer` over SSH, runs mutual Ed25519 pairing, and updates sync.lock on both sides.
func PairPeerOverSSH(node *NodeStore, peer PeerSpec, timeoutMs int, trusted []string) (*LockedPeer, error) {
	if err := VerifyHostTrusted(peer.Host, trusted); err != nil {
		return nil, err
	}
	remoteArgs := []string{"sync", "--stdio", "--pair"}
	if peer.Role == RoleRelay {
		remoteArgs = append(remoteArgs, "--relay")
	}
	sshBin, args := buildSSHCommand(peer, timeoutMs, remoteArgs)
	cmd := exec.Command(sshBin, args...)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting %s for %s: %w", sshBin, peer.Host, err)
	}
	pinned, runErr := RunPairInitiator(stdout, stdin, node, peer)
	_ = stdin.Close()
	waitErr := cmd.Wait()
	if runErr != nil {
		return nil, runErr
	}
	if waitErr != nil {
		return nil, fmt.Errorf("remote `besa sync --stdio --pair` failed: %w", waitErr)
	}
	return pinned, nil
}

// SyncPeerOverSSH runs `ssh <peer> besa sync --stdio` and executes a `tw-sync/2` session.
func SyncPeerOverSSH(
	node *NodeStore,
	peer PeerSpec,
	timeoutMs int,
	trusted []string,
	scopes []string,
	dir Direction,
	dryRun bool,
) (SessionOutcome, error) {
	if err := VerifyHostTrusted(peer.Host, trusted); err != nil {
		return SessionOutcome{}, err
	}
	remoteArgs := []string{"sync", "--stdio"}
	if peer.Role == RoleRelay {
		remoteArgs = append(remoteArgs, "--relay")
	}
	for _, sc := range scopes {
		remoteArgs = append(remoteArgs, "--only", sc)
	}
	sshBin, args := buildSSHCommand(peer, timeoutMs, remoteArgs)
	cmd := exec.Command(sshBin, args...)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return SessionOutcome{}, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return SessionOutcome{}, err
	}
	if err := cmd.Start(); err != nil {
		return SessionOutcome{}, fmt.Errorf("starting %s for %s: %w", sshBin, peer.Name, err)
	}

	outcome, runErr := RunInitiator(stdout, stdin, node, &peer, scopes, dir, dryRun)
	_ = stdin.Close()
	waitErr := cmd.Wait()
	if runErr != nil {
		return outcome, runErr
	}
	if waitErr != nil {
		return outcome, fmt.Errorf("remote `besa sync --stdio` failed: %w", waitErr)
	}
	return outcome, nil
}
