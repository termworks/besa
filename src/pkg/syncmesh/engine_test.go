package syncmesh

import (
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/termworks/besa/src/pkg/agevault"
	"github.com/termworks/besa/src/pkg/vault"
)

func makeTestNodeDir(t *testing.T, root, dirName, name string, ids []age.Identity, autoTrust bool) *NodeStore {
	t.Helper()
	t.Setenv("BESA_NODE_NAME", name)
	stateDir := filepath.Join(root, "state", dirName)
	lk, err := LoadSyncLock(stateDir)
	if err != nil {
		t.Fatalf("LoadSyncLock(%s): %v", dirName, err)
	}
	return &NodeStore{
		Lock:      lk,
		DataDir:   filepath.Join(root, "data", dirName),
		ExtraIDs:  ids,
		AutoTrust: autoTrust,
	}
}

func makeTestNode(t *testing.T, root, name string, ids []age.Identity, autoTrust bool) *NodeStore {
	return makeTestNodeDir(t, root, name, name, ids, autoTrust)
}

func pairNodes(t *testing.T, a, b *NodeStore, hostB string, roleB PeerRole) {
	t.Helper()
	ar, bw := io.Pipe()
	br, aw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunResponder(br, bw, b, DefaultScopes, true)
		_ = bw.Close()
		_ = br.Close()
	}()
	spec := PeerSpec{Name: b.Identity(), Host: hostB, Role: roleB}
	if _, err := RunPairInitiator(ar, aw, a, spec); err != nil {
		t.Fatalf("pair initiator (%s -> %s): %v", a.Identity(), b.Identity(), err)
	}
	_ = aw.Close()
	_ = ar.Close()
	if rErr := <-errCh; rErr != nil {
		t.Fatalf("pair responder (%s -> %s): %v", a.Identity(), b.Identity(), rErr)
	}
}

func syncPair(t *testing.T, a, b *NodeStore, scopes []string) SessionOutcome {
	t.Helper()
	ar, bw := io.Pipe()
	br, aw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunResponder(br, bw, b, scopes, false)
		_ = bw.Close()
		_ = br.Close()
	}()
	var expected *PeerSpec
	if p := a.Lock.Peers[b.Lock.Self.NodeID]; p != nil {
		sp := p.ToPeerSpec()
		expected = &sp
	}
	outcome, err := RunInitiator(ar, aw, a, expected, scopes, DirBoth, false)
	_ = aw.Close()
	_ = ar.Close()
	if err != nil {
		t.Fatalf("initiator (%s -> %s): %v", a.Identity(), b.Identity(), err)
	}
	if rErr := <-errCh; rErr != nil {
		t.Fatalf("responder (%s -> %s): %v", a.Identity(), b.Identity(), rErr)
	}
	return outcome
}

func TestCIDRMatching(t *testing.T) {
	trusted := []string{"100.68.0.0/16", "fd00::/8"}
	ok, err := IsTrustedIP(netip.MustParseAddr("100.68.10.12"), trusted)
	if err != nil || !ok {
		t.Fatalf("expected 100.68.10.12 trusted, got %v %v", ok, err)
	}
	ok, err = IsTrustedIP(netip.MustParseAddr("100.69.1.1"), trusted)
	if err != nil || ok {
		t.Fatalf("expected 100.69.1.1 untrusted, got %v %v", ok, err)
	}
	ok, err = IsTrustedIP(netip.MustParseAddr("fd12::1"), trusted)
	if err != nil || !ok {
		t.Fatalf("expected fd12::1 trusted, got %v %v", ok, err)
	}
}

func TestRosterTamperMITMAndRevocation(t *testing.T) {
	root := t.TempDir()
	alice := makeTestNode(t, root, "alice", nil, false)
	bob := makeTestNode(t, root, "bob", nil, false)
	rogue := makeTestNodeDir(t, root, "rogue", "bob", nil, false)

	// Untrusted peer cannot sync before pairing.
	{
		ar, bw := io.Pipe()
		br, aw := io.Pipe()
		errCh := make(chan error, 1)
		go func() {
			errCh <- RunResponder(br, bw, bob, DefaultScopes, false)
			_ = bw.Close()
			_ = br.Close()
		}()
		_, err := RunInitiator(ar, aw, alice, nil, DefaultScopes, DirBoth, false)
		_ = aw.Close()
		_ = ar.Close()
		<-errCh
		if err == nil || !strings.Contains(err.Error(), "not trusted") {
			t.Fatalf("expected untrusted rejection, got %v", err)
		}
	}

	// Pair alice <-> bob.
	pairNodes(t, alice, bob, "bob.netbird", RolePeer)

	// Tampered roster signature must be rejected.
	tampered := alice.Lock.Roster[0]
	tampered.SubjectName = "evil"
	if err := tampered.Verify(); err == nil {
		t.Fatal("expected tampered roster entry to fail Verify")
	}

	// MITM: rogue impersonating bob with a different Ed25519 key must hard-fail!
	{
		_, _ = rogue.Lock.PinTrustedPeer(alice.Lock.Self.NodeID, "alice", "", 0, "", "", "", alice.Lock.Self.PubKey, RolePeer)
		ar, bw := io.Pipe()
		br, aw := io.Pipe()
		errCh := make(chan error, 1)
		go func() {
			errCh <- RunResponder(br, bw, rogue, DefaultScopes, false)
			_ = bw.Close()
			_ = br.Close()
		}()
		pinnedBob := alice.Lock.Peers[bob.Lock.Self.NodeID].ToPeerSpec()
		_, err := RunInitiator(ar, aw, alice, &pinnedBob, DefaultScopes, DirBoth, false)
		_ = aw.Close()
		_ = ar.Close()
		<-errCh
		if err == nil || !strings.Contains(err.Error(), "pubkey mismatch") {
			t.Fatalf("expected pubkey mismatch MITM rejection, got %v", err)
		}
	}

	// Signed revocation: alice untrusts bob -> bob is revoked locally and signed revocation exists.
	if _, err := alice.Lock.UntrustPeer("bob"); err != nil {
		t.Fatalf("UntrustPeer: %v", err)
	}
	if alice.Lock.Peers[bob.Lock.Self.NodeID].State != StateRevoked {
		t.Fatalf("expected bob revoked")
	}
}

func TestFiveNodeHeadDAGAndSignedRosterThroughKeylessBlindRelay(t *testing.T) {
	idMain, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("GenerateHybridIdentity: %v", err)
	}
	idOldPC, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("GenerateHybridIdentity old: %v", err)
	}

	root := t.TempDir()
	tron := makeTestNode(t, root, "tron", []age.Identity{idMain}, false)
	core := makeTestNode(t, root, "core", []age.Identity{idMain}, false)
	lama := makeTestNode(t, root, "lama", []age.Identity{idMain}, true) // auto_trust = true
	nova := makeTestNode(t, root, "nova", []age.Identity{idMain}, true) // auto_trust = true
	zeta := makeTestNode(t, root, "zeta", []age.Identity{idMain}, false)
	// Keyless blind relay: NO age identities, starts as default peer until paired with --relay!
	hive := makeTestNode(t, root, "hive", nil, false)

	// One-shot mutual pairing with hive --relay (zero init.lua peer config!).
	for _, n := range []*NodeStore{tron, core, lama, nova, zeta} {
		pairNodes(t, n, hive, "hive.netbird", RoleRelay)
	}
	if hive.Role() != RoleRelay {
		t.Fatalf("expected hive local lockfile role=relay after --relay pairing, got %s", hive.Role())
	}

	// Seed tron with initial PQ age password + passkey vaults containing both recipients.
	recs := []vault.RecipientRecord{
		{Label: "yubikey", Role: agevault.RoleYubiKey, Recipient: idMain.Recipient().String()},
		{Label: "old-pc", Role: agevault.RoleRecovery, Recipient: idOldPC.Recipient().String()},
	}
	pwPath, _, _ := tron.VaultPath("passwords")
	pkPath, _, _ := tron.VaultPath("passkeys")
	pwV, err := vault.CreateAge(pwPath, vault.KindPassword, vault.AgeCreateOptions{
		ExtraRecipients: recs,
		SkipTPM:         true,
	})
	if err != nil {
		t.Fatalf("CreateAge pw: %v", err)
	}
	pwV.Close()
	pwV, err = vault.OpenAge(pwPath, vault.KindPassword, tron.ExtraIDs)
	if err != nil {
		t.Fatalf("OpenAge pw: %v", err)
	}
	if err := pwV.AddPassword(vault.PasswordRecord{Name: "shared/init", Password: []byte("v1")}, true); err != nil {
		t.Fatalf("AddPassword: %v", err)
	}
	pwV.Close()

	pkV, err := vault.CreateAge(pkPath, vault.KindPasskey, vault.AgeCreateOptions{
		ExtraRecipients: recs,
		SkipTPM:         true,
	})
	if err != nil {
		t.Fatalf("CreateAge pk: %v", err)
	}
	pkV.Close()
	pkV, err = vault.OpenAge(pkPath, vault.KindPasskey, tron.ExtraIDs)
	if err != nil {
		t.Fatalf("OpenAge pk: %v", err)
	}
	cred, _, err := pkV.AddCredential(
		vault.RPEntity{ID: "github.com", Name: "GitHub"},
		vault.UserEntity{ID: []byte("u1"), Name: "alice"},
	)
	if err != nil {
		t.Fatalf("AddCredential: %v", err)
	}
	pkV.Close()

	// Seed all 5 nodes via hive; also propagates the signed roster!
	syncPair(t, tron, hive, DefaultScopes)
	for _, n := range []*NodeStore{core, lama, nova, zeta} {
		syncPair(t, n, hive, DefaultScopes)
	}

	// Verify roster propagation:
	// - tron (auto_trust=false) discovers core as `pending` vouched by hive after syncing once more.
	syncPair(t, tron, hive, DefaultScopes)
	if p := tron.Lock.Peers[core.Lock.Self.NodeID]; p == nil || p.State != StatePending {
		t.Fatalf("expected tron to discover core as pending via hive roster, got %+v", p)
	}
	// - lama & nova (auto_trust=true) auto-promoted each other via hive's signed roster!
	syncPair(t, lama, hive, DefaultScopes)
	syncPair(t, nova, hive, DefaultScopes)
	if p := lama.Lock.Peers[nova.Lock.Self.NodeID]; p == nil || p.State != StateTrusted {
		t.Fatalf("expected lama (auto_trust=true) to auto-trust nova via hive roster, got %+v", p)
	}
	if p := nova.Lock.Peers[lama.Lock.Self.NodeID]; p == nil || p.State != StateTrusted {
		t.Fatalf("expected nova (auto_trust=true) to auto-trust lama via hive roster, got %+v", p)
	}
	// - zeta promotes core locally from pending -> trusted; core also promotes zeta locally.
	syncPair(t, core, hive, DefaultScopes)
	if _, err := zeta.Lock.PromotePending("core"); err != nil {
		t.Fatalf("zeta PromotePending(core): %v", err)
	}
	if _, err := core.Lock.PromotePending("zeta"); err != nil {
		t.Fatalf("core PromotePending(zeta): %v", err)
	}

	// Concurrent offline edits across all 5 workstations!
	time.Sleep(5 * time.Millisecond)
	tpw, _ := vault.OpenAge(pwPath, vault.KindPassword, tron.ExtraIDs)
	_ = tpw.AddPassword(vault.PasswordRecord{Name: "tron/secret", Password: []byte("from-tron")}, true)
	_, _ = tpw.RemoveRecipient("old-pc", tron.ExtraIDs)
	tpw.Close()

	cpwPath, _, _ := core.VaultPath("passwords")
	cpw, _ := vault.OpenAge(cpwPath, vault.KindPassword, core.ExtraIDs)
	_ = cpw.AddPassword(vault.PasswordRecord{Name: "core/db", Password: []byte("pg-pass")}, true)
	cpw.Close()

	cpkPath, _, _ := core.VaultPath("passkeys")
	cpk, _ := vault.OpenAge(cpkPath, vault.KindPasskey, core.ExtraIDs)
	_, _ = cpk.BumpSignCount(cred.ID)
	_, _ = cpk.BumpSignCount(cred.ID)
	cpk.Close()

	time.Sleep(10 * time.Millisecond)
	lpkPath, _, _ := lama.VaultPath("passkeys")
	lpk, _ := vault.OpenAge(lpkPath, vault.KindPasskey, lama.ExtraIDs)
	_, _ = lpk.UpdatePasskey(cred.ID, func(c *vault.StoredCredential) error {
		c.Group = "work"
		return nil
	})
	lpk.Close()

	lpwPath, _, _ := lama.VaultPath("passwords")
	lpw, _ := vault.OpenAge(lpwPath, vault.KindPassword, lama.ExtraIDs)
	_ = lpw.AddPassword(vault.PasswordRecord{Name: "lama/api", Password: []byte("tok-lama")}, true)
	lpw.Close()

	for _, pair := range []struct {
		n    *NodeStore
		name string
		val  string
	}{
		{nova, "nova/key", "nv1"},
		{zeta, "zeta/key", "zt1"},
	} {
		p, _, _ := pair.n.VaultPath("passwords")
		v, _ := vault.OpenAge(p, vault.KindPassword, pair.n.ExtraIDs)
		_ = v.AddPassword(vault.PasswordRecord{Name: pair.name, Password: []byte(pair.val)}, true)
		v.Close()
	}

	// Sparse gossip rounds including direct lama<->nova (auto-trusted!) and zeta<->core (promoted!)
	syncPair(t, tron, hive, DefaultScopes)
	syncPair(t, core, hive, DefaultScopes)
	syncPair(t, lama, nova, DefaultScopes)
	syncPair(t, nova, hive, DefaultScopes)
	syncPair(t, zeta, core, DefaultScopes)

	for _, n := range []*NodeStore{core, zeta, tron, lama, nova} {
		syncPair(t, n, hive, DefaultScopes)
	}
	for _, n := range []*NodeStore{tron, core, lama, nova, zeta} {
		syncPair(t, n, hive, DefaultScopes)
	}

	hivePwState, err := OpenDAGStore(hive.DataDir, "passwords").LoadState()
	if err != nil {
		t.Fatalf("hive pw dag: %v", err)
	}
	if len(hivePwState.Heads) != 1 {
		t.Fatalf("expected hive password frontier of 1 head after convergence, got %d", len(hivePwState.Heads))
	}

	wantPasswords := []string{"shared/init", "tron/secret", "core/db", "lama/api", "nova/key", "zeta/key"}
	for _, n := range []*NodeStore{tron, core, lama, nova, zeta} {
		pp, _, _ := n.VaultPath("passwords")
		pv, err := vault.OpenAge(pp, vault.KindPassword, n.ExtraIDs)
		if err != nil {
			t.Fatalf("open final %s pw: %v", n.Identity(), err)
		}
		entries, _ := pv.ListPasswords()
		if len(entries) != len(wantPasswords) {
			t.Fatalf("node %s has %d passwords, want %d", n.Identity(), len(entries), len(wantPasswords))
		}
		recs, _ := pv.Recipients()
		for _, r := range recs {
			if r.Label == "old-pc" {
				t.Fatalf("node %s resurrected revoked recipient old-pc!", n.Identity())
			}
		}
		pv.Close()

		kp, _, _ := n.VaultPath("passkeys")
		kv, _ := vault.OpenAge(kp, vault.KindPasskey, n.ExtraIDs)
		creds := kv.List()
		kv.Close()
		if len(creds) != 1 || creds[0].SignCount != 2 || creds[0].Group != "work" {
			t.Fatalf("node %s passkey mismatch: %+v", n.Identity(), creds)
		}
	}

	// Idempotence: syncing again moves 0 blobs.
	again := syncPair(t, tron, hive, DefaultScopes)
	if again.PulledTotal() != 0 || again.PushedTotal() != 0 {
		t.Fatalf("expected idempotent 0/0, got pulled=%d pushed=%d", again.PulledTotal(), again.PushedTotal())
	}
}

func TestBesaYubiKeyOnboardingDeferredMergeAndEnrolledTPMSync(t *testing.T) {
	// Distinct machine keys (simulating per-PC TPMs) + one shared YubiKey!
	idYubi, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("yubikey id: %v", err)
	}
	idPC1, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("pc1 id: %v", err)
	}
	idPC2, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("pc2 id: %v", err)
	}

	root := t.TempDir()
	pc1 := makeTestNode(t, root, "pc1", []age.Identity{idPC1}, false)
	pc2 := makeTestNode(t, root, "pc2", []age.Identity{idPC2}, false)
	hive := makeTestNode(t, root, "hive", nil, false)
	pairNodes(t, pc1, hive, "hive.netbird", RoleRelay)
	pairNodes(t, pc2, hive, "hive.netbird", RoleRelay)

	// 1. pc1 creates vault encrypted for [pc1-key, yubikey] (pc2 is NOT enrolled yet!).
	pw1, _, _ := pc1.VaultPath("passwords")
	v1, err := vault.CreateAge(pw1, vault.KindPassword, vault.AgeCreateOptions{
		SkipTPM: true,
		ExtraRecipients: []vault.RecipientRecord{
			{Label: "pc1-tpm", Role: agevault.RoleTPML0, Recipient: idPC1.Recipient().String()},
			{Label: "yubikey", Role: agevault.RoleYubiKey, Recipient: idYubi.Recipient().String()},
		},
	})
	if err != nil {
		t.Fatalf("create pc1 vault: %v", err)
	}
	v1.Close()
	v1, _ = vault.OpenAge(pw1, vault.KindPassword, pc1.ExtraIDs)
	_ = v1.AddPassword(vault.PasswordRecord{Name: "from/pc1", Password: []byte("p1")}, true)
	v1.Close()

	// 2. pc2 creates its own vault encrypted for [pc2-key, yubikey] (pc1 is NOT enrolled in it yet!).
	pw2, _, _ := pc2.VaultPath("passwords")
	v2, err := vault.CreateAge(pw2, vault.KindPassword, vault.AgeCreateOptions{
		SkipTPM: true,
		ExtraRecipients: []vault.RecipientRecord{
			{Label: "pc2-tpm", Role: agevault.RoleTPML0, Recipient: idPC2.Recipient().String()},
			{Label: "yubikey", Role: agevault.RoleYubiKey, Recipient: idYubi.Recipient().String()},
		},
	})
	if err != nil {
		t.Fatalf("create pc2 vault: %v", err)
	}
	v2.Close()
	v2, _ = vault.OpenAge(pw2, vault.KindPassword, pc2.ExtraIDs)
	_ = v2.AddPassword(vault.PasswordRecord{Name: "from/pc2", Password: []byte("p2")}, true)
	v2.Close()

	// 3. pc1 pushes to hive, then pc2 syncs WITHOUT YubiKey -> must NOT crash or corrupt pc2;
	//    instead stages 2 unmerged heads with NeedsYubiKey == true!
	syncPair(t, pc1, hive, []string{"passwords"})
	stagedOut := syncPair(t, pc2, hive, []string{"passwords"})
	if len(stagedOut.Scopes) != 1 || !stagedOut.Scopes[0].NeedsYubiKey || stagedOut.Scopes[0].UnmergedHeads != 2 {
		t.Fatalf("expected NeedsYubiKey with 2 staged heads, got %+v", stagedOut.Scopes)
	}
	// pc2's local vault is still intact and untouched.
	v2check, err := vault.OpenAge(pw2, vault.KindPassword, pc2.ExtraIDs)
	if err != nil {
		t.Fatalf("pc2 vault must remain intact while heads are staged: %v", err)
	}
	v2check.Close()

	// 4. User plugs in YubiKey on pc2 and runs `besa sync` again (even with 0 new blobs on hive!).
	//    pc2 decrypts both heads with YubiKey, merges entries + recipients ([pc1, pc2, yubikey]),
	//    and pushes the single converged head back to hive!
	pc2.ExtraIDs = []age.Identity{idPC2, idYubi}
	mergedOut := syncPair(t, pc2, hive, []string{"passwords"})
	if len(mergedOut.Scopes) != 1 || mergedOut.Scopes[0].NeedsYubiKey || !mergedOut.Scopes[0].Merged {
		t.Fatalf("expected YubiKey sync to merge staged heads, got %+v", mergedOut.Scopes)
	}

	// 5. Unplug YubiKey on BOTH pc1 and pc2! Sync pc1 so pc1 gets the converged [pc1, pc2, yubikey] vault.
	pc2.ExtraIDs = []age.Identity{idPC2}
	syncPair(t, pc1, hive, []string{"passwords"})

	// 6. Now BOTH pc1 and pc2 edit concurrently OFFLINE with ZERO YubiKey plugged in!
	time.Sleep(5 * time.Millisecond)
	v1, err = vault.OpenAge(pw1, vault.KindPassword, pc1.ExtraIDs)
	if err != nil {
		t.Fatalf("pc1 open after merge (no yubikey): %v", err)
	}
	_ = v1.AddPassword(vault.PasswordRecord{Name: "after/pc1", Password: []byte("a1")}, true)
	v1.Close()

	v2, err = vault.OpenAge(pw2, vault.KindPassword, pc2.ExtraIDs)
	if err != nil {
		t.Fatalf("pc2 open after merge (no yubikey): %v", err)
	}
	_ = v2.AddPassword(vault.PasswordRecord{Name: "after/pc2", Password: []byte("a2")}, true)
	v2.Close()

	// Everyday sync WITHOUT YubiKey converges cleanly because both PCs are enrolled in the same vault!
	syncPair(t, pc1, hive, []string{"passwords"})
	everyday := syncPair(t, pc2, hive, []string{"passwords"})
	if everyday.Scopes[0].NeedsYubiKey || !everyday.Scopes[0].Merged {
		t.Fatalf("expected everyday enrolled sync to merge without YubiKey, got %+v", everyday.Scopes[0])
	}
	syncPair(t, pc1, hive, []string{"passwords"})

	for _, n := range []*NodeStore{pc1, pc2} {
		pp, _, _ := n.VaultPath("passwords")
		pv, err := vault.OpenAge(pp, vault.KindPassword, n.ExtraIDs)
		if err != nil {
			t.Fatalf("final open %s without YubiKey: %v", n.Identity(), err)
		}
		entries, _ := pv.ListPasswords()
		pv.Close()
		if len(entries) != 4 {
			t.Fatalf("%s has %d passwords, want 4", n.Identity(), len(entries))
		}
	}
}
