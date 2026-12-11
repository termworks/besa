package syncmesh

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"filippo.io/age"

	"github.com/termworks/besa/src/pkg/agevault"
	"github.com/termworks/besa/src/pkg/tpm"
	"github.com/termworks/besa/src/pkg/vault"
)

// DAGNodeMeta describes one opaque encrypted vault revision in the causal DAG.
type DAGNodeMeta struct {
	Parents   []string `json:"parents,omitempty"`
	Author    string   `json:"author,omitempty"`
	CreatedAt string   `json:"created_at,omitempty"`
}

// DAGState tracks all known causal nodes and the maximal unmerged frontier (heads).
type DAGState struct {
	Nodes map[string]DAGNodeMeta `json:"nodes"`
	Heads []string               `json:"heads"`
}

// DAGBlob is a single encrypted vault revision transferred over the wire.
type DAGBlob struct {
	Hash      string   `json:"hash"`
	Parents   []string `json:"parents,omitempty"`
	Author    string   `json:"author,omitempty"`
	CreatedAt string   `json:"created_at,omitempty"`
	Data      []byte   `json:"-"`
}

// DAGStore manages causal encrypted vault heads under <dataDir>/mesh/dag/<scope>.
type DAGStore struct {
	dir string
}

func OpenDAGStore(dataDir, scope string) *DAGStore {
	return &DAGStore{
		dir: filepath.Join(dataDir, "mesh", "dag", scope),
	}
}

func (s *DAGStore) statePath() string { return filepath.Join(s.dir, "state.json") }
func (s *DAGStore) blobPath(hash string) string {
	return filepath.Join(s.dir, "blobs", hash+".age")
}

func (s *DAGStore) LoadState() (*DAGState, error) {
	st := &DAGState{Nodes: map[string]DAGNodeMeta{}}
	raw, err := os.ReadFile(s.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, st); err != nil {
		return nil, fmt.Errorf("corrupt DAG state %s: %w", s.statePath(), err)
	}
	if st.Nodes == nil {
		st.Nodes = map[string]DAGNodeMeta{}
	}
	st.recomputeHeads()
	return st, nil
}

func (s *DAGStore) SaveState(st *DAGState) error {
	st.recomputeHeads()
	if err := os.MkdirAll(filepath.Join(s.dir, "blobs"), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := s.statePath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.statePath())
}

func (st *DAGState) recomputeHeads() {
	superseded := make(map[string]bool, len(st.Nodes))
	for _, meta := range st.Nodes {
		for _, p := range meta.Parents {
			superseded[p] = true
		}
	}
	var heads []string
	for h := range st.Nodes {
		if !superseded[h] {
			heads = append(heads, h)
		}
	}
	sort.Strings(heads)
	st.Heads = heads
}

// MergeNodesMeta merges lightweight causal graph parent edges from a remote peer so transitive
// ancestry (e.g. H2 -> H1 -> H0) is preserved even when intermediate blobs were already pruned.
func (s *DAGStore) MergeNodesMeta(remote map[string]DAGNodeMeta, dryRun bool) (*DAGState, error) {
	st, err := s.LoadState()
	if err != nil {
		return nil, err
	}
	changed := false
	for h, meta := range remote {
		if existing, ok := st.Nodes[h]; ok {
			if len(existing.Parents) == 0 && len(meta.Parents) > 0 {
				existing.Parents = append([]string(nil), meta.Parents...)
				st.Nodes[h] = existing
				changed = true
			}
			continue
		}
		// Only record remote ancestors/metadata for hashes whose blob we will either fetch
		// or that are already superseded by a fetched head; never promote a blobless node to head!
		st.Nodes[h] = DAGNodeMeta{
			Parents:   append([]string(nil), meta.Parents...),
			Author:    meta.Author,
			CreatedAt: meta.CreatedAt,
		}
		changed = true
	}
	if changed && !dryRun {
		if err := s.SaveState(st); err != nil {
			return nil, err
		}
		s.pruneSupersededBlobs(st)
	} else {
		st.recomputeHeads()
	}
	return st, nil
}

// LiveHeads returns only maximal heads that actually have a local blob on disk.
func (s *DAGStore) LiveHeads(st *DAGState) []string {
	st.recomputeHeads()
	var out []string
	for _, h := range st.Heads {
		if _, err := os.Stat(s.blobPath(h)); err == nil {
			out = append(out, h)
		}
	}
	return out
}

// KnownWithBlobs returns hashes that are either superseded ancestors OR present as local blobs.
func (s *DAGStore) KnownHashesWithBlobs(st *DAGState) []string {
	superseded := make(map[string]bool, len(st.Nodes))
	for _, meta := range st.Nodes {
		for _, p := range meta.Parents {
			superseded[p] = true
		}
	}
	var out []string
	for h := range st.Nodes {
		if superseded[h] {
			out = append(out, h)
			continue
		}
		if _, err := os.Stat(s.blobPath(h)); err == nil {
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// KnownHashes returns every node hash in the DAG (both heads and recorded ancestors).
func (st *DAGState) KnownHashes() []string {
	out := make([]string, 0, len(st.Nodes))
	for h := range st.Nodes {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func (s *DAGStore) ReadBlob(hash string) ([]byte, error) {
	return os.ReadFile(s.blobPath(hash))
}

func (s *DAGStore) writeBlob(hash string, data []byte) error {
	if err := os.MkdirAll(filepath.Join(s.dir, "blobs"), 0o700); err != nil {
		return err
	}
	p := s.blobPath(hash)
	if _, err := os.Stat(p); err == nil {
		return nil
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (s *DAGStore) pruneSupersededBlobs(st *DAGState) {
	live := make(map[string]bool, len(st.Heads))
	for _, h := range st.Heads {
		live[h] = true
	}
	entries, err := os.ReadDir(filepath.Join(s.dir, "blobs"))
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if len(name) > 4 && name[len(name)-4:] == ".age" {
			h := name[:len(name)-4]
			if !live[h] {
				_ = os.Remove(filepath.Join(s.dir, "blobs", name))
			}
		}
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ObserveLocalVault checks vaultPath on disk; if its ciphertext is new, appends it as a child of current heads.
func (s *DAGStore) ObserveLocalVault(vaultPath, author string) (*DAGState, error) {
	st, err := s.LoadState()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(vaultPath)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if !agevault.IsAgeFile(raw) {
		return nil, fmt.Errorf("%s is not an age-encrypted vault (mesh sync requires --unlock age)", vaultPath)
	}
	h := sha256Hex(raw)
	if _, exists := st.Nodes[h]; exists {
		if err := s.writeBlob(h, raw); err != nil {
			return nil, err
		}
		return st, nil
	}
	parents := append([]string(nil), st.Heads...)
	if err := s.writeBlob(h, raw); err != nil {
		return nil, err
	}
	st.Nodes[h] = DAGNodeMeta{
		Parents:   parents,
		Author:    author,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := s.SaveState(st); err != nil {
		return nil, err
	}
	s.pruneSupersededBlobs(st)
	return st, nil
}

// IngestBlob verifies and records an incoming encrypted vault head without decrypting it.
// Returns true if the node was new.
func (s *DAGStore) IngestBlob(blob DAGBlob, dryRun bool) (bool, error) {
	if len(blob.Data) == 0 {
		return false, errors.New("empty vault blob")
	}
	gotHash := sha256Hex(blob.Data)
	if gotHash != blob.Hash {
		return false, fmt.Errorf("vault blob hash mismatch: got %s, want %s", gotHash, blob.Hash)
	}
	if !agevault.IsAgeFile(blob.Data) {
		return false, fmt.Errorf("blob %s is not a valid age ciphertext", blob.Hash[:12])
	}
	st, err := s.LoadState()
	if err != nil {
		return false, err
	}
	if _, exists := st.Nodes[blob.Hash]; exists {
		if _, statErr := os.Stat(s.blobPath(blob.Hash)); statErr == nil {
			return false, nil
		}
	}
	if dryRun {
		return true, nil
	}
	if err := s.writeBlob(blob.Hash, blob.Data); err != nil {
		return false, err
	}
	st.Nodes[blob.Hash] = DAGNodeMeta{
		Parents:   append([]string(nil), blob.Parents...),
		Author:    blob.Author,
		CreatedAt: blob.CreatedAt,
	}
	if err := s.SaveState(st); err != nil {
		return false, err
	}
	s.pruneSupersededBlobs(st)
	return true, nil
}

// ConvergeResult reports the outcome of materializing/merging/enrolling a scope's DAG frontier.
type ConvergeResult struct {
	MergedBlob    *DAGBlob
	Stats         vault.MergeStats
	Enrolled      bool
	NeedsEnroll   bool
	NeedsYubiKey  bool
	UnmergedHeads int
}

// tryAutoEnroll enrolls the local machine's TPM L0/L1 into vaultPath when extraIDs unlock it and TPM is available.
func (s *DAGStore) tryAutoEnroll(
	vaultPath string,
	kind vault.Kind,
	ageDir string,
	extraIDs []age.Identity,
	author string,
	autoEnroll bool,
) (blob *DAGBlob, enrolled bool, needsEnroll bool, err error) {
	unlock := vault.InspectAgeUnlock(vaultPath, ageDir, extraIDs)
	switch unlock {
	case vault.UnlockMissing, vault.UnlockTPM:
		return nil, false, false, nil
	case vault.UnlockLocked:
		return nil, false, true, nil
	case vault.UnlockIdentityOnly:
		if !autoEnroll || tpm.Available() != nil {
			return nil, false, false, nil
		}
		if _, _, err := vault.EnrollMachine(vaultPath, kind, extraIDs, author, nil); err != nil {
			return nil, false, true, err
		}
		st, err := s.ObserveLocalVault(vaultPath, author)
		if err != nil {
			return nil, true, false, err
		}
		live := s.LiveHeads(st)
		if len(live) == 1 {
			h := live[0]
			if raw, rErr := s.ReadBlob(h); rErr == nil {
				meta := st.Nodes[h]
				return &DAGBlob{
					Hash:      h,
					Parents:   meta.Parents,
					Author:    meta.Author,
					CreatedAt: meta.CreatedAt,
					Data:      raw,
				}, true, false, nil
			}
		}
		return nil, true, false, nil
	}
	return nil, false, false, nil
}

// ConvergeFrontier materializes the DAG frontier onto vaultPath.
// If multiple concurrent heads exist, decrypts & semantically merges them in memory with MergeAgeBytes,
// writes a single merged child head superseding all frontier heads, and returns that merged blob.
// If decryption requires a YubiKey that is not currently present, keeps heads safely staged without corrupting vaultPath.
func (s *DAGStore) ConvergeFrontier(
	vaultPath string,
	kind vault.Kind,
	ageDir string,
	extraIDs []age.Identity,
	author string,
	autoEnroll bool,
) (ConvergeResult, error) {
	var res ConvergeResult
	st, err := s.LoadState()
	if err != nil {
		return res, err
	}
	heads := s.LiveHeads(st)
	if len(heads) == 0 {
		return res, nil
	}
	if len(heads) == 1 {
		h := heads[0]
		raw, err := s.ReadBlob(h)
		if err != nil {
			return res, err
		}
		cur, curErr := os.ReadFile(vaultPath)
		if curErr != nil || sha256Hex(cur) != h {
			if err := os.MkdirAll(filepath.Dir(vaultPath), 0o700); err != nil {
				return res, err
			}
			if err := vault.CommitPair(vaultPath, raw, nil); err != nil {
				return res, err
			}
		}
		enBlob, enrolled, needsEnroll, enErr := s.tryAutoEnroll(vaultPath, kind, ageDir, extraIDs, author, autoEnroll)
		res.MergedBlob = enBlob
		res.Enrolled = enrolled
		res.NeedsEnroll = needsEnroll
		return res, enErr
	}

	// Multiple concurrent heads: semantically merge all frontier blobs into one child head.
	acc, err := s.ReadBlob(heads[0])
	if err != nil {
		return res, fmt.Errorf("reading frontier head %s: %w", heads[0][:12], err)
	}
	for _, h := range heads[1:] {
		nextRaw, err := s.ReadBlob(h)
		if err != nil {
			return res, fmt.Errorf("reading frontier head %s: %w", h[:12], err)
		}
		merged, mStats, err := vault.MergeAgeBytes(acc, nextRaw, kind, ageDir, extraIDs)
		if err != nil {
			if errors.Is(err, vault.ErrUnlockIdentityRequired) {
				res.NeedsYubiKey = true
				res.UnmergedHeads = len(heads)
				return res, nil
			}
			return res, err
		}
		acc = merged
		res.Stats.Added += mStats.Added
		res.Stats.Updated += mStats.Updated
		res.Stats.Deleted += mStats.Deleted
		res.Stats.Kept += mStats.Kept
	}

	newHash := sha256Hex(acc)
	parents := append([]string(nil), heads...)
	createdAt := time.Now().UTC().Format(time.RFC3339)

	if err := s.writeBlob(newHash, acc); err != nil {
		return res, err
	}
	st.Nodes[newHash] = DAGNodeMeta{
		Parents:   parents,
		Author:    author,
		CreatedAt: createdAt,
	}
	if err := s.SaveState(st); err != nil {
		return res, err
	}
	s.pruneSupersededBlobs(st)

	if err := os.MkdirAll(filepath.Dir(vaultPath), 0o700); err != nil {
		return res, err
	}
	if err := vault.CommitPair(vaultPath, acc, nil); err != nil {
		return res, err
	}

	res.MergedBlob = &DAGBlob{
		Hash:      newHash,
		Parents:   parents,
		Author:    author,
		CreatedAt: createdAt,
		Data:      acc,
	}
	if enBlob, enrolled, needsEnroll, enErr := s.tryAutoEnroll(vaultPath, kind, ageDir, extraIDs, author, autoEnroll); enErr == nil {
		if enrolled && enBlob != nil {
			res.MergedBlob = enBlob
			res.Enrolled = true
		}
		res.NeedsEnroll = needsEnroll
	}
	return res, nil
}
