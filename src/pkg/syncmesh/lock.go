package syncmesh

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const LockVersion = 2

type PeerState string

const (
	StateTrusted PeerState = "trusted"
	StatePending PeerState = "pending"
	StateRevoked PeerState = "revoked"
)

type SelfIdentity struct {
	NodeID string   `json:"node_id"`
	Name   string   `json:"name"`
	PubKey string   `json:"pubkey"`
	Role   PeerRole `json:"role"`
}

type LockedPeer struct {
	NodeID    string    `json:"node_id"`
	Name      string    `json:"name"`
	Host      string    `json:"host"`
	Port      int       `json:"port,omitempty"`
	User      string    `json:"user,omitempty"`
	Key       string    `json:"key,omitempty"`
	Bin       string    `json:"bin,omitempty"`
	PubKey    string    `json:"pubkey"`
	Role      PeerRole  `json:"role"`
	State     PeerState `json:"state"`
	TrustedAt int64     `json:"trusted_at,omitempty"`
	LastSync  int64     `json:"last_sync,omitempty"`
	VouchedBy []string  `json:"vouched_by,omitempty"`
	RevokedBy []string  `json:"revoked_by,omitempty"`
}

func (p LockedPeer) ToPeerSpec() PeerSpec {
	return PeerSpec{
		NodeID: p.NodeID,
		Name:   p.Name,
		Host:   p.Host,
		User:   p.User,
		Port:   p.Port,
		Key:    p.Key,
		Role:   p.Role,
		Bin:    p.Bin,
		PubKey: p.PubKey,
	}
}

type SyncLock struct {
	Version int                    `json:"version"`
	Self    SelfIdentity           `json:"self"`
	Peers   map[string]*LockedPeer `json:"peers"`
	Roster  []RosterEntry          `json:"roster"`

	stateDir string
	key      *NodeKey
}

// DefaultStateDir returns `$XDG_STATE_HOME/besa` (or `~/.local/state/besa`).
func DefaultStateDir() string {
	if d := strings.TrimSpace(os.Getenv("BESA_STATE_DIR")); d != "" {
		return d
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "besa")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "besa")
}

// LocalHostname returns the normalized short hostname of this machine.
func LocalHostname() string {
	if env := strings.TrimSpace(os.Getenv("BESA_NODE_NAME")); env != "" {
		return strings.ToLower(env)
	}
	host, _ := os.Hostname()
	host = strings.TrimSpace(host)
	if host == "" {
		return "local"
	}
	if short, _, ok := strings.Cut(host, "."); ok && short != "" {
		host = short
	}
	return strings.ToLower(host)
}

// LoadSyncLock loads or initializes `<stateDir>/sync.lock` and its machine-local `node.key`.
func LoadSyncLock(stateDir string) (*SyncLock, error) {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = DefaultStateDir()
	}
	key, err := LoadOrCreateNodeKey(stateDir)
	if err != nil {
		return nil, err
	}
	hostName := LocalHostname()
	lockPath := filepath.Join(stateDir, "sync.lock")

	lk := &SyncLock{
		Version:  LockVersion,
		Self:     SelfIdentity{NodeID: key.NodeID, Name: hostName, PubKey: key.PubB64, Role: RolePeer},
		Peers:    map[string]*LockedPeer{},
		stateDir: stateDir,
		key:      key,
	}
	raw, err := os.ReadFile(lockPath)
	if err == nil {
		if jErr := json.Unmarshal(raw, lk); jErr != nil {
			return nil, fmt.Errorf("parsing %s: %w", lockPath, jErr)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("reading %s: %w", lockPath, err)
	}
	lk.stateDir = stateDir
	lk.key = key
	lk.Version = LockVersion
	lk.Self.NodeID = key.NodeID
	lk.Self.Name = hostName
	lk.Self.PubKey = key.PubB64
	if lk.Self.Role != RoleRelay {
		lk.Self.Role = RolePeer
	}
	if lk.Peers == nil {
		lk.Peers = map[string]*LockedPeer{}
	}
	return lk, nil
}

func (l *SyncLock) Key() *NodeKey    { return l.key }
func (l *SyncLock) StateDir() string { return l.stateDir }
func (l *SyncLock) LockPath() string { return filepath.Join(l.stateDir, "sync.lock") }

// Save atomically writes `sync.lock` with mode 0600.
func (l *SyncLock) Save() error {
	if err := os.MkdirAll(l.stateDir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := l.LockPath()
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (l *SyncLock) nextSeq(issuerID, subjectID string) int64 {
	now := time.Now().Unix()
	var maxSeq int64
	for _, e := range l.Roster {
		if e.IssuerID == issuerID && e.SubjectID == subjectID && e.Seq > maxSeq {
			maxSeq = e.Seq
		}
	}
	if now <= maxSeq {
		return maxSeq + 1
	}
	return now
}

func (l *SyncLock) upsertRosterEntry(entry RosterEntry) bool {
	for i, existing := range l.Roster {
		if existing.IssuerID == entry.IssuerID && existing.SubjectID == entry.SubjectID {
			if entry.Seq > existing.Seq {
				l.Roster[i] = entry
				return true
			}
			return false
		}
	}
	l.Roster = append(l.Roster, entry)
	return true
}

// EnsureSelfAttestation keeps a current signed self-entry in the roster.
func (l *SyncLock) EnsureSelfAttestation() {
	for _, e := range l.Roster {
		if e.IssuerID == l.Self.NodeID && e.SubjectID == l.Self.NodeID &&
			e.SubjectName == l.Self.Name && e.SubjectRole == l.Self.Role && e.Action == "trust" {
			return
		}
	}
	seq := l.nextSeq(l.Self.NodeID, l.Self.NodeID)
	entry := l.key.SignRosterEntry(l.Self.NodeID, l.Self.Name, "", 0, "", l.Self.PubKey, l.Self.Role, "trust", seq)
	l.upsertRosterEntry(entry)
}

// FindPeer resolves a peer by node_id, exact name, or host.
func (l *SyncLock) FindPeer(query string) *LockedPeer {
	q := strings.TrimSpace(query)
	if q == "" {
		return nil
	}
	if p, ok := l.Peers[q]; ok {
		return p
	}
	low := strings.ToLower(q)
	for _, p := range l.Peers {
		if strings.ToLower(p.Name) == low {
			return p
		}
	}
	for _, p := range l.Peers {
		if p.Host != "" && strings.ToLower(p.Host) == low {
			return p
		}
	}
	return nil
}

// PinTrustedPeer pins a verified peer as trusted and signs a trust roster attestation.
func (l *SyncLock) PinTrustedPeer(
	nodeID, name, host string,
	port int,
	user, keyPath, bin, pubKey string,
	role PeerRole,
) (*LockedPeer, error) {
	if nodeID == l.Self.NodeID {
		return nil, errors.New("cannot trust self")
	}
	pub, err := DecodePubKey(pubKey)
	if err != nil {
		return nil, err
	}
	if NodeIDFromPub(pub) != nodeID {
		return nil, errors.New("peer node_id does not match pubkey")
	}
	if role != RoleRelay {
		role = RolePeer
	}
	if name == "" {
		name = host
	}
	for _, other := range l.Peers {
		if other.NodeID != nodeID && other.State == StateTrusted &&
			strings.EqualFold(other.Name, name) && name != "" {
			return nil, fmt.Errorf("peer %q is already pinned to %s; run `besa sync untrust %s` first", name, other.NodeID, name)
		}
	}

	now := time.Now().Unix()
	p := l.Peers[nodeID]
	if p == nil {
		p = &LockedPeer{NodeID: nodeID}
		l.Peers[nodeID] = p
	}
	p.Name = name
	if host != "" {
		p.Host = host
	}
	if port > 0 {
		p.Port = port
	}
	if user != "" {
		p.User = user
	}
	if keyPath != "" {
		p.Key = keyPath
	}
	if bin != "" {
		p.Bin = bin
	}
	p.PubKey = pubKey
	p.Role = role
	p.State = StateTrusted
	p.TrustedAt = now

	seq := l.nextSeq(l.Self.NodeID, nodeID)
	att := l.key.SignRosterEntry(nodeID, p.Name, p.Host, p.Port, p.User, p.PubKey, p.Role, "trust", seq)
	l.upsertRosterEntry(att)
	l.reconcileFromRoster(false)
	return p, nil
}

// PromotePending promotes a single pending peer to trusted locally and signs an attestation.
func (l *SyncLock) PromotePending(query string) (*LockedPeer, error) {
	p := l.FindPeer(query)
	if p == nil {
		return nil, fmt.Errorf("no pending peer matching %q", query)
	}
	if p.State == StateTrusted {
		return p, nil
	}
	if p.State != StatePending {
		return nil, fmt.Errorf("peer %q is %s, not pending", p.Name, p.State)
	}
	return l.PinTrustedPeer(p.NodeID, p.Name, p.Host, p.Port, p.User, p.Key, p.Bin, p.PubKey, p.Role)
}

// PromoteAllPending promotes all pending vouched peers locally to trusted.
func (l *SyncLock) PromoteAllPending() ([]*LockedPeer, error) {
	var promoted []*LockedPeer
	for _, p := range l.SortedPeers() {
		if p.State != StatePending {
			continue
		}
		up, err := l.PinTrustedPeer(p.NodeID, p.Name, p.Host, p.Port, p.User, p.Key, p.Bin, p.PubKey, p.Role)
		if err != nil {
			return promoted, err
		}
		promoted = append(promoted, up)
	}
	return promoted, nil
}

// UntrustPeer revokes a peer locally and appends a signed revocation attestation.
func (l *SyncLock) UntrustPeer(query string) (*LockedPeer, error) {
	p := l.FindPeer(query)
	if p == nil {
		return nil, fmt.Errorf("unknown peer %q", query)
	}
	p.State = StateRevoked
	seq := l.nextSeq(l.Self.NodeID, p.NodeID)
	att := l.key.SignRosterEntry(p.NodeID, p.Name, p.Host, p.Port, p.User, p.PubKey, p.Role, "revoke", seq)
	l.upsertRosterEntry(att)
	l.reconcileFromRoster(false)
	return p, nil
}

// MergeRoster verifies and merges incoming signed attestations, updating pending/trusted peers.
func (l *SyncLock) MergeRoster(incoming []RosterEntry, autoTrust bool) (accepted int, rejected int) {
	for _, e := range incoming {
		if err := e.Verify(); err != nil {
			rejected++
			continue
		}
		if l.upsertRosterEntry(e) {
			accepted++
		}
	}
	l.reconcileFromRoster(autoTrust)
	return accepted, rejected
}

func (l *SyncLock) reconcileFromRoster(autoTrust bool) {
	directTrusted := map[string]bool{l.Self.NodeID: true}
	for id, p := range l.Peers {
		if p.State == StateTrusted {
			directTrusted[id] = true
		}
	}

	type subjectAgg struct {
		latest   RosterEntry
		hasEntry bool
		vouchers map[string]bool
		revokers map[string]bool
	}
	bySub := map[string]*subjectAgg{}
	getAgg := func(id string) *subjectAgg {
		a := bySub[id]
		if a == nil {
			a = &subjectAgg{vouchers: map[string]bool{}, revokers: map[string]bool{}}
			bySub[id] = a
		}
		return a
	}

	for _, e := range l.Roster {
		if e.SubjectID == l.Self.NodeID {
			continue
		}
		a := getAgg(e.SubjectID)
		if directTrusted[e.IssuerID] {
			if e.Action == "trust" {
				a.vouchers[e.IssuerID] = true
			} else if e.Action == "revoke" {
				a.revokers[e.IssuerID] = true
			}
			if !a.hasEntry || e.Seq >= a.latest.Seq {
				a.latest = e
				a.hasEntry = true
			}
		} else if e.IssuerID == e.SubjectID && (!a.hasEntry || (a.latest.SubjectHost == "" && e.SubjectHost != "")) {
			a.latest = e
			a.hasEntry = true
		}
	}

	mapKeys := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	// Update existing peers and prune pending peers that lost all active vouches.
	for id, p := range l.Peers {
		a := bySub[id]
		if a != nil {
			p.VouchedBy = mapKeys(a.vouchers)
			p.RevokedBy = mapKeys(a.revokers)
		} else {
			p.VouchedBy = nil
			p.RevokedBy = nil
		}
		if p.State == StatePending {
			if len(p.VouchedBy) == 0 {
				delete(l.Peers, id)
				continue
			}
			if a != nil && a.hasEntry && a.latest.SubjectPub == p.PubKey {
				if p.Host == "" && a.latest.SubjectHost != "" {
					p.Host = a.latest.SubjectHost
				}
				if p.Port == 0 && a.latest.SubjectPort > 0 {
					p.Port = a.latest.SubjectPort
				}
				if p.User == "" && a.latest.SubjectUser != "" {
					p.User = a.latest.SubjectUser
				}
			}
			if autoTrust && len(p.RevokedBy) == 0 {
				p.State = StateTrusted
				p.TrustedAt = time.Now().Unix()
				seq := l.nextSeq(l.Self.NodeID, p.NodeID)
				att := l.key.SignRosterEntry(p.NodeID, p.Name, p.Host, p.Port, p.User, p.PubKey, p.Role, "trust", seq)
				l.upsertRosterEntry(att)
			}
		}
	}

	// Add newly vouched peers from trusted nodes.
	for subID, a := range bySub {
		if _, exists := l.Peers[subID]; exists {
			continue
		}
		if len(a.vouchers) == 0 || len(a.revokers) > 0 || !a.hasEntry {
			continue
		}
		st := StatePending
		var trustedAt int64
		if autoTrust {
			st = StateTrusted
			trustedAt = time.Now().Unix()
		}
		np := &LockedPeer{
			NodeID:    subID,
			Name:      a.latest.SubjectName,
			Host:      a.latest.SubjectHost,
			Port:      a.latest.SubjectPort,
			User:      a.latest.SubjectUser,
			PubKey:    a.latest.SubjectPub,
			Role:      a.latest.SubjectRole,
			State:     st,
			TrustedAt: trustedAt,
			VouchedBy: mapKeys(a.vouchers),
		}
		l.Peers[subID] = np
		if autoTrust {
			seq := l.nextSeq(l.Self.NodeID, subID)
			att := l.key.SignRosterEntry(subID, np.Name, np.Host, np.Port, np.User, np.PubKey, np.Role, "trust", seq)
			l.upsertRosterEntry(att)
		}
	}
}

// SortedPeers returns all peers sorted by state (trusted, pending, revoked) then name.
func (l *SyncLock) SortedPeers() []*LockedPeer {
	rank := func(s PeerState) int {
		switch s {
		case StateTrusted:
			return 0
		case StatePending:
			return 1
		default:
			return 2
		}
	}
	out := make([]*LockedPeer, 0, len(l.Peers))
	for _, p := range l.Peers {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := rank(out[i].State), rank(out[j].State)
		if ri != rj {
			return ri < rj
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].NodeID < out[j].NodeID
	})
	return out
}

// TrustedPeers returns all currently trusted peers that have a reachable host.
func (l *SyncLock) TrustedPeers() []*LockedPeer {
	var out []*LockedPeer
	for _, p := range l.SortedPeers() {
		if p.State == StateTrusted {
			out = append(out, p)
		}
	}
	return out
}
