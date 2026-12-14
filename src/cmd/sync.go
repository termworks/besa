package cmd

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"filippo.io/age"

	"github.com/termworks/besa/src/pkg/config"
	"github.com/termworks/besa/src/pkg/harden"
	"github.com/termworks/besa/src/pkg/syncmesh"
	"github.com/termworks/besa/src/pkg/vault"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

type syncOptions struct {
	dir          string
	remote       string
	branch       string
	identityPath string
	message      string
	pullOnly     bool
	pushOnly     bool
	dryRun       bool
	mlock        bool
	gitMode      bool
	status       bool
	stdio        bool
	pair         bool
	relay        bool
	enroll       bool
	peers        multiStringFlag
	only         multiStringFlag
}

type syncVaultTarget struct {
	kind    vault.Kind
	absPath string
	relPath string
}

type mergedVaultResult struct {
	target syncVaultTarget
	raw    []byte
	stats  vault.MergeStats
}

func runSyncCommand(args []string, svc *credentialService) error {
	if len(args) > 0 {
		switch args[0] {
		case "trust":
			return svc.runSyncTrust(args[1:])
		case "untrust":
			return svc.runSyncUntrust(args[1:])
		case "status":
			return svc.runSyncStatus(args[1:])
		}
	}

	var opts syncOptions
	var noPush bool
	var shortDry bool
	fs := flag.NewFlagSet("besa sync", flag.ContinueOnError)
	fs.SetOutput(svc.stderr)
	fs.Var(&opts.peers, "peer", "sync with specific trusted peer name or node_id (repeatable)")
	fs.Var(&opts.peers, "p", "shorthand for --peer")
	fs.Var(&opts.only, "only", "scopes to sync: passwords,passkeys (repeatable)")
	fs.StringVar(&opts.dir, "dir", "", "vault directory (default: $XDG_DATA_HOME/besa or besa.vault.dir)")
	fs.StringVar(&opts.remote, "remote", "origin", "git remote name (with --git)")
	fs.StringVar(&opts.branch, "branch", "", "git branch name (with --git)")
	fs.StringVar(&opts.identityPath, "identity", "", "optional age/YubiKey identity file for unlocking vaults during merge")
	fs.StringVar(&opts.message, "message", "", "commit message (with --git)")
	fs.BoolVar(&opts.pullOnly, "pull", false, "pull remote changes only")
	fs.BoolVar(&opts.pullOnly, "pull-only", false, "alias for --pull")
	fs.BoolVar(&noPush, "no-push", false, "alias for --pull")
	fs.BoolVar(&opts.pushOnly, "push", false, "push local changes only")
	fs.BoolVar(&opts.dryRun, "dry-run", false, "reconcile and show diff without writing")
	fs.BoolVar(&shortDry, "n", false, "shorthand for --dry-run")
	fs.BoolVar(&opts.status, "status", false, "show mesh identity and lockfile peers")
	fs.BoolVar(&opts.stdio, "stdio", false, "run tw-sync/2 responder on stdin/stdout")
	fs.BoolVar(&opts.pair, "pair", false, "accept mutual Ed25519 pairing over --stdio")
	fs.BoolVar(&opts.relay, "relay", false, "run responder as keyless blind relay")
	fs.BoolVar(&opts.enroll, "enroll", false, "auto-enroll this machine's TPM into synced vaults using YubiKey/identity")
	fs.BoolVar(&opts.gitMode, "git", false, "use git repository sync instead of mesh sync")
	fs.BoolVar(&opts.mlock, "mlock", true, "lock process memory against swap")
	fs.Usage = func() { printSyncHelp(svc.stderr) }

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageError{err}
	}
	if fs.NArg() > 0 {
		return usageError{fmt.Errorf("unexpected argument %q for `sync`", fs.Arg(0))}
	}
	opts.pullOnly = opts.pullOnly || noPush
	opts.dryRun = opts.dryRun || shortDry

	appCfg, cfgErr := config.Load()
	if cfgErr != nil {
		return cfgErr
	}
	defer appCfg.Close()

	if handled, kerr := svc.maybeRunKnotPipe(opts, appCfg); handled {
		return kerr
	}
	if opts.stdio {
		return svc.syncMeshStdio(opts, appCfg)
	}
	if opts.status {
		return svc.printMeshStatus(opts, appCfg)
	}
	if opts.gitMode {
		return svc.syncVaults(opts)
	}
	lk, err := syncmesh.LoadSyncLock("")
	if err != nil {
		return err
	}
	if len(opts.peers) > 0 || len(lk.TrustedPeers()) > 0 {
		return svc.syncMesh(opts, appCfg, lk)
	}
	return svc.syncVaults(opts)
}

func (s *credentialService) runSyncTrust(args []string) error {
	var relay bool
	var allPending bool
	var alias, user, keyPath, bin, target string
	var port int

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			printSyncHelp(s.stdout)
			return nil
		case arg == "--relay":
			relay = true
		case arg == "--all":
			allPending = true
		case arg == "--name" && i+1 < len(args):
			i++
			alias = args[i]
		case strings.HasPrefix(arg, "--name="):
			alias = strings.TrimPrefix(arg, "--name=")
		case arg == "--user" && i+1 < len(args):
			i++
			user = args[i]
		case strings.HasPrefix(arg, "--user="):
			user = strings.TrimPrefix(arg, "--user=")
		case arg == "--port" && i+1 < len(args):
			i++
			p, err := strconv.Atoi(args[i])
			if err != nil {
				return usageError{fmt.Errorf("invalid --port %q", args[i])}
			}
			port = p
		case strings.HasPrefix(arg, "--port="):
			p, err := strconv.Atoi(strings.TrimPrefix(arg, "--port="))
			if err != nil {
				return usageError{fmt.Errorf("invalid --port %q", arg)}
			}
			port = p
		case arg == "--key" && i+1 < len(args):
			i++
			keyPath = args[i]
		case strings.HasPrefix(arg, "--key="):
			keyPath = strings.TrimPrefix(arg, "--key=")
		case arg == "--bin" && i+1 < len(args):
			i++
			bin = args[i]
		case strings.HasPrefix(arg, "--bin="):
			bin = strings.TrimPrefix(arg, "--bin=")
		case strings.HasPrefix(arg, "-"):
			return usageError{fmt.Errorf("unknown flag %q for `besa sync trust`", arg)}
		case target == "":
			target = strings.TrimSpace(arg)
		default:
			return usageError{fmt.Errorf("unexpected argument %q for `besa sync trust`", arg)}
		}
	}

	appCfg, err := config.Load()
	if err != nil {
		return err
	}
	defer appCfg.Close()

	lk, err := syncmesh.LoadSyncLock("")
	if err != nil {
		return err
	}

	if allPending {
		promoted, err := lk.PromoteAllPending()
		if err != nil {
			return err
		}
		if err := lk.Save(); err != nil {
			return err
		}
		if len(promoted) == 0 {
			fmt.Fprintln(s.stdout, "no pending peers to approve")
			return nil
		}
		for _, p := range promoted {
			fmt.Fprintf(s.stdout, "trusted %s (%s) [%s]\n", p.Name, p.NodeID, p.Role)
		}
		return nil
	}

	if target == "" {
		return usageError{errors.New("usage: besa sync trust <host-or-pending-name> [--relay] | besa sync trust --all")}
	}

	// If target matches an existing pending peer and no SSH overrides were supplied, approve locally.
	if existing := lk.FindPeer(target); existing != nil && existing.State == syncmesh.StatePending &&
		!relay && user == "" && port == 0 && keyPath == "" && bin == "" && !strings.Contains(target, "@") {
		p, err := lk.PromotePending(target)
		if err != nil {
			return err
		}
		if err := lk.Save(); err != nil {
			return err
		}
		fmt.Fprintf(s.stdout, "trusted %s (%s) [%s]\n", p.Name, p.NodeID, p.Role)
		return nil
	}

	spec := syncmesh.ParsePeerTarget(target)
	if alias != "" {
		spec.Name = alias
	}
	if user != "" {
		spec.User = user
	}
	if port > 0 {
		spec.Port = port
	}
	if keyPath != "" {
		spec.Key = keyPath
	}
	if bin != "" {
		spec.Bin = bin
	}
	if relay {
		spec.Role = syncmesh.RoleRelay
	}

	node := &syncmesh.NodeStore{
		Lock:      lk,
		DataDir:   resolveVaultDir(syncOptions{}, appCfg),
		AutoTrust: appCfg.Sync.AutoTrust,
	}
	pinned, err := syncmesh.PairPeerOverSSH(node, spec, appCfg.Sync.TimeoutMs(), appCfg.Sync.Trusted)
	if err != nil {
		return err
	}
	fmt.Fprintf(s.stdout, "trusted %s (%s) host=%s role=%s\n", pinned.Name, pinned.NodeID, pinned.Host, pinned.Role)
	return nil
}

func (s *credentialService) runSyncUntrust(args []string) error {
	if len(args) != 1 {
		return usageError{errors.New("usage: besa sync untrust <name-or-id>")}
	}
	lk, err := syncmesh.LoadSyncLock("")
	if err != nil {
		return err
	}
	p, err := lk.UntrustPeer(args[0])
	if err != nil {
		return err
	}
	if err := lk.Save(); err != nil {
		return err
	}
	fmt.Fprintf(s.stdout, "revoked %s (%s)\n", p.Name, p.NodeID)
	return nil
}

func (s *credentialService) runSyncStatus(args []string) error {
	var opts syncOptions
	fs := flag.NewFlagSet("besa sync status", flag.ContinueOnError)
	fs.SetOutput(s.stderr)
	fs.StringVar(&opts.dir, "dir", "", "vault directory")
	fs.Var(&opts.only, "only", "scopes")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageError{err}
	}
	appCfg, err := config.Load()
	if err != nil {
		return err
	}
	defer appCfg.Close()
	return s.printMeshStatus(opts, appCfg)
}

func resolveMeshScopes(cliOnly []string, cfgOnly []string) ([]string, error) {
	raw := cliOnly
	if len(raw) == 0 {
		raw = cfgOnly
	}
	if len(raw) == 0 {
		return syncmesh.DefaultScopes, nil
	}
	seen := map[string]bool{}
	var out []string
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			s := strings.ToLower(strings.TrimSpace(part))
			switch s {
			case "":
				continue
			case "password", "passwords", "pw":
				s = "passwords"
			case "passkey", "passkeys", "pk":
				s = "passkeys"
			default:
				return nil, usageError{fmt.Errorf("unknown sync scope %q (want passwords or passkeys)", s)}
			}
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	if len(out) == 0 {
		return syncmesh.DefaultScopes, nil
	}
	return out, nil
}

func resolveLockedPeers(cliPeers []string, lk *syncmesh.SyncLock) ([]syncmesh.PeerSpec, error) {
	if len(cliPeers) > 0 {
		out := make([]syncmesh.PeerSpec, 0, len(cliPeers))
		for _, wanted := range cliPeers {
			p := lk.FindPeer(wanted)
			if p == nil {
				return nil, fmt.Errorf("unknown peer %q — run `besa sync trust %s` first", wanted, wanted)
			}
			if p.State != syncmesh.StateTrusted {
				return nil, fmt.Errorf("peer %s (%s) is %s — approve with `besa sync trust %s`", p.Name, p.NodeID, p.State, p.Name)
			}
			if p.Host == "" {
				return nil, fmt.Errorf("peer %s (%s) has no SSH host — pair with `besa sync trust <host>`", p.Name, p.NodeID)
			}
			out = append(out, p.ToPeerSpec())
		}
		return out, nil
	}
	var out []syncmesh.PeerSpec
	for _, p := range lk.TrustedPeers() {
		if p.Host != "" {
			out = append(out, p.ToPeerSpec())
		}
	}
	return out, nil
}

func resolveVaultDir(opts syncOptions, cfg *config.AppConfig) string {
	if d := strings.TrimSpace(opts.dir); d != "" {
		return d
	}
	if cfg != nil && cfg.VaultDir != "" {
		return cfg.VaultDir
	}
	return filepath.Dir(vault.DefaultPasswordPath())
}

func (s *credentialService) loadSyncIdentities(opts syncOptions, cfg *config.AppConfig) ([]age.Identity, error) {
	idPath := strings.TrimSpace(opts.identityPath)
	if idPath == "" && cfg != nil {
		idPath = cfg.IdentityFile
	}
	if idPath != "" {
		return s.loadAgeIdentities(credentialCmdOpts{identityPath: idPath}, true)
	}
	return s.loadAgeIdentities(credentialCmdOpts{}, opts.enroll)
}

func (s *credentialService) printMeshStatus(opts syncOptions, cfg *config.AppConfig) error {
	scopes, err := resolveMeshScopes(opts.only, cfg.Sync.Only)
	if err != nil {
		return err
	}
	lk, err := syncmesh.LoadSyncLock("")
	if err != nil {
		return err
	}
	vaultDir := resolveVaultDir(opts, cfg)
	fmt.Fprintf(s.stdout, "identity:    %s (%s)\n", lk.Self.Name, lk.Self.NodeID)
	fmt.Fprintf(s.stdout, "role:        %s\n", lk.Self.Role)
	fmt.Fprintf(s.stdout, "lockfile:    %s\n", lk.LockPath())
	fmt.Fprintf(s.stdout, "vault_dir:   %s\n", vaultDir)
	fmt.Fprintf(s.stdout, "scopes:      %s\n", strings.Join(scopes, ", "))
	fmt.Fprintf(s.stdout, "auto_trust:  %v\n", cfg.Sync.AutoTrust)
	if len(cfg.Sync.Trusted) > 0 {
		fmt.Fprintf(s.stdout, "trusted_net: %s\n", strings.Join(cfg.Sync.Trusted, ", "))
	}
	fmt.Fprintf(s.stdout, "vaults:\n")
	extraIDs, _ := s.loadSyncIdentities(opts, cfg)
	for _, sc := range scopes {
		dag := syncmesh.OpenDAGStore(vaultDir, sc)
		st, _ := dag.LoadState()
		headCount := len(dag.LiveHeads(st))
		if lk.Self.Role == syncmesh.RoleRelay {
			fmt.Fprintf(s.stdout, "  %-12s relay (blind ciphertext)   heads=%d\n", sc, headCount)
			continue
		}
		vPath := filepath.Join(vaultDir, "vault.pkv.password")
		if sc == "passkeys" {
			vPath = filepath.Join(vaultDir, "vault.pkv.passkey")
		}
		unlockLabel := "no vault"
		switch vault.InspectAgeUnlock(vPath, vaultDir, extraIDs) {
		case vault.UnlockTPM:
			unlockLabel = "enrolled (TPM)"
		case vault.UnlockIdentityOnly:
			unlockLabel = "yubikey-only (run `besa sync --enroll`)"
		case vault.UnlockLocked:
			unlockLabel = "needs-enroll (plug in YubiKey & run `besa sync --enroll`)"
		}
		headLabel := fmt.Sprintf("heads=%d", headCount)
		if headCount > 1 {
			headLabel = fmt.Sprintf("heads=%d (UNMERGED — plug in YubiKey & run `besa sync`)", headCount)
		}
		fmt.Fprintf(s.stdout, "  %-12s %-28s %s\n", sc, unlockLabel, headLabel)
	}
	peers := lk.SortedPeers()
	fmt.Fprintf(s.stdout, "peers:       %d\n", len(peers))
	for _, p := range peers {
		extra := ""
		if len(p.VouchedBy) > 0 && p.State == syncmesh.StatePending {
			extra = fmt.Sprintf(" vouched_by=%s", strings.Join(p.VouchedBy, ","))
		}
		if len(p.RevokedBy) > 0 {
			extra += fmt.Sprintf(" WARNING:revoked_by=%s", strings.Join(p.RevokedBy, ","))
		}
		hostDisp := p.Host
		if hostDisp == "" {
			hostDisp = "-"
		}
		fmt.Fprintf(s.stdout, "  %-12s %-16s %-8s %-6s %s%s\n", p.Name, p.NodeID, p.State, p.Role, hostDisp, extra)
	}
	return nil
}

func (s *credentialService) syncMeshStdio(opts syncOptions, cfg *config.AppConfig) error {
	if err := syncmesh.VerifySSHClientTrusted(cfg.Sync.Trusted); err != nil {
		_ = syncmesh.WriteFrame(s.stdout, map[string]any{"t": "error", "msg": err.Error()})
		return err
	}
	scopes, err := resolveMeshScopes(opts.only, cfg.Sync.Only)
	if err != nil {
		return err
	}
	lk, err := syncmesh.LoadSyncLock("")
	if err != nil {
		return err
	}
	if opts.relay {
		lk.Self.Role = syncmesh.RoleRelay
	}
	var extraIDs []age.Identity
	if lk.Self.Role != syncmesh.RoleRelay && !opts.pair {
		extraIDs, err = s.loadSyncIdentities(opts, cfg)
		if err != nil {
			return err
		}
	}
	node := &syncmesh.NodeStore{
		Lock:       lk,
		DataDir:    resolveVaultDir(opts, cfg),
		ExtraIDs:   extraIDs,
		AutoTrust:  cfg.Sync.AutoTrust,
		AutoEnroll: opts.enroll || len(extraIDs) > 0,
	}
	return syncmesh.RunResponder(os.Stdin, s.stdout, node, scopes, opts.pair)
}

func (s *credentialService) syncMesh(opts syncOptions, cfg *config.AppConfig, lk *syncmesh.SyncLock) error {
	if opts.mlock {
		s.harden(true)
	}
	scopes, err := resolveMeshScopes(opts.only, cfg.Sync.Only)
	if err != nil {
		return err
	}
	targets, err := resolveLockedPeers(opts.peers, lk)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return errors.New("no reachable trusted peers in sync.lock (run `besa sync trust <host>`)")
	}
	var extraIDs []age.Identity
	if lk.Self.Role != syncmesh.RoleRelay {
		extraIDs, err = s.loadSyncIdentities(opts, cfg)
		if err != nil {
			return err
		}
	}
	dir := syncmesh.DirBoth
	if opts.pullOnly {
		dir = syncmesh.DirPull
	} else if opts.pushOnly {
		dir = syncmesh.DirPush
	}

	node := &syncmesh.NodeStore{
		Lock:       lk,
		DataDir:    resolveVaultDir(opts, cfg),
		ExtraIDs:   extraIDs,
		AutoTrust:  cfg.Sync.AutoTrust,
		AutoEnroll: opts.enroll || len(extraIDs) > 0,
	}

	succeeded := 0
	failed := 0
	for _, peer := range targets {
		outcome, err := syncmesh.SyncPeerOverSSH(
			node,
			peer,
			cfg.Sync.TimeoutMs(),
			cfg.Sync.Trusted,
			scopes,
			dir,
			opts.dryRun,
		)
		if err != nil {
			failed++
			fmt.Fprintf(s.stderr, "besa sync: %s (%s): %v\n", peer.Name, peer.Host, err)
			cfg.FireOnSync(map[string]string{
				"peer":    peer.Name,
				"host":    peer.Host,
				"ok":      "false",
				"dry_run": strconv.FormatBool(opts.dryRun),
				"pulled":  "0",
				"pushed":  "0",
				"error":   err.Error(),
			})
			continue
		}
		succeeded++
		pulled := outcome.PulledTotal()
		pushed := outcome.PushedTotal()
		roleTag := ""
		if outcome.RemoteRole == syncmesh.RoleRelay {
			roleTag = " [relay]"
		}
		dryTag := ""
		if opts.dryRun {
			dryTag = " (dry-run)"
		}
		fmt.Fprintf(s.stdout, "sync %s (%s%s): pulled %d, pushed %d%s\n",
			peer.Name, outcome.RemotePeer, roleTag, pulled, pushed, dryTag)
		for _, sc := range outcome.Scopes {
			var tags []string
			if sc.Merged {
				tags = append(tags, "merged")
			}
			if sc.Enrolled {
				tags = append(tags, "enrolled TPM")
			}
			if sc.NeedsYubiKey {
				tags = append(tags, fmt.Sprintf("%d unmerged heads — plug in YubiKey & run `besa sync`", sc.UnmergedHeads))
			} else if sc.NeedsEnroll {
				tags = append(tags, "TPM not enrolled — plug in YubiKey & run `besa sync --enroll`")
			}
			tagStr := ""
			if len(tags) > 0 {
				tagStr = " (" + strings.Join(tags, "; ") + ")"
			}
			fmt.Fprintf(s.stdout, "  %-10s pulled %d | pushed %d%s\n", sc.Scope, sc.Pulled, sc.Pushed, tagStr)
		}
		cfg.FireOnSync(map[string]string{
			"peer":    peer.Name,
			"host":    peer.Host,
			"ok":      "true",
			"dry_run": strconv.FormatBool(opts.dryRun),
			"pulled":  strconv.Itoa(pulled),
			"pushed":  strconv.Itoa(pushed),
			"error":   "",
		})
	}
	if succeeded == 0 && failed > 0 {
		return errors.New("sync failed for all peers")
	}
	return nil
}

func printSyncHelp(w io.Writer) {
	fmt.Fprintln(w, "besa sync - two-way full-mesh sync for PQ age vaults (or --git)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "USAGE")
	fmt.Fprintln(w, "  besa sync [OPTIONS]")
	fmt.Fprintln(w, "  besa sync trust <host|pending-name> [--relay] | besa sync trust --all")
	fmt.Fprintln(w, "  besa sync untrust <name|node_id>")
	fmt.Fprintln(w, "  besa sync status")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "MESH OPTIONS")
	fmt.Fprintln(w, "  -p, --peer TARGET   sync with specific trusted peer name or node_id (repeatable)")
	fmt.Fprintln(w, "  --only SCOPES       scopes: passwords,passkeys (repeatable)")
	fmt.Fprintln(w, "  --pull              pull remote changes only (aliases: --pull-only, --no-push)")
	fmt.Fprintln(w, "  --push              push local changes only")
	fmt.Fprintln(w, "  -n, --dry-run       preview sync without modifying vaults")
	fmt.Fprintln(w, "  --status            show mesh identity and lockfile peers")
	fmt.Fprintln(w, "  --stdio             run tw-sync/2 responder on stdin/stdout")
	fmt.Fprintln(w, "  --pair              accept mutual pairing over --stdio")
	fmt.Fprintln(w, "  --relay             run responder as keyless blind relay")
	fmt.Fprintln(w, "  --identity FILE     optional age/YubiKey identity file for unlocking/enrolling vaults")
	fmt.Fprintln(w, "  --enroll            enroll this machine's TPM into synced vaults using YubiKey/identity")
	fmt.Fprintln(w, "  --dir PATH          vault directory (default: $XDG_DATA_HOME/besa or besa.vault.dir)")
	fmt.Fprintln(w, "  --mlock=false       disable memory locking")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "GIT OPTIONS")
	fmt.Fprintln(w, "  --git               run git repository sync instead of mesh sync")
	fmt.Fprintln(w, "  --remote NAME       git remote name (default: origin)")
	fmt.Fprintln(w, "  --branch NAME       git branch name (default: current branch)")
	fmt.Fprintln(w, "  --message TEXT      commit message (default: \"sync: <hostname>\")")
}

func (s *credentialService) syncVaults(opts syncOptions) error {
	if opts.mlock {
		s.harden(true)
	}
	if _, err := exec.LookPath("git"); err != nil {
		return errors.New("git is required for `besa sync`")
	}

	dir := strings.TrimSpace(opts.dir)
	if dir == "" {
		dir = filepath.Dir(vault.DefaultPasswordPath())
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("resolving sync directory: %w", err)
	}
	repoRoot, err := gitOutput(absDir, "rev-parse", "--show-toplevel")
	if err != nil {
		return fmt.Errorf("%s is not a git repository (initialize or clone your vault repo first)", absDir)
	}
	repoRoot = strings.TrimSpace(repoRoot)

	if err := warnTrackedSensitiveFiles(repoRoot, s.diagf); err != nil {
		return err
	}

	branch := strings.TrimSpace(opts.branch)
	if branch == "" {
		b, err := gitOutput(repoRoot, "symbolic-ref", "--short", "HEAD")
		if err != nil {
			return errors.New("cannot determine current git branch (detached HEAD); pass --branch NAME")
		}
		branch = strings.TrimSpace(b)
	}
	remote := strings.TrimSpace(opts.remote)
	if remote == "" {
		remote = "origin"
	}
	if _, err := gitOutput(repoRoot, "remote", "get-url", remote); err != nil {
		return fmt.Errorf("git remote %q is not configured in %s", remote, repoRoot)
	}

	host, _ := os.Hostname()
	if host == "" {
		host = "local"
	}
	commitMsg := strings.TrimSpace(opts.message)
	if commitMsg == "" {
		commitMsg = "sync: " + host
	}

	targets, err := syncTargets(repoRoot, absDir)
	if err != nil {
		return err
	}

	headExists := gitOK(repoRoot, "rev-parse", "--verify", "HEAD")
	dirtyVaults, err := dirtyVaultRelPaths(repoRoot, targets)
	if err != nil {
		return err
	}
	if len(dirtyVaults) > 0 {
		if opts.dryRun {
			s.diagf("sync: local uncommitted vault changes: %s", strings.Join(dirtyVaults, ", "))
		} else {
			if err := stageAndCommitVaults(repoRoot, dirtyVaults, commitMsg); err != nil {
				return err
			}
			headExists = true
			s.diagf("sync: committed local changes (%s)", strings.Join(dirtyVaults, ", "))
		}
	}

	remoteBranchExists, err := fetchRemoteBranch(repoRoot, remote, branch)
	if err != nil {
		return err
	}

	if !remoteBranchExists {
		if !headExists {
			s.diagf("sync: nothing to push yet (no commits in %s)", repoRoot)
			return nil
		}
		if opts.pullOnly || opts.dryRun {
			s.diagf("sync: remote branch %s/%s does not exist yet (not pushing)", remote, branch)
			return nil
		}
		if _, err := gitOutput(repoRoot, "push", "-u", remote, branch); err != nil {
			return fmt.Errorf("pushing initial branch %s to %s: %w", branch, remote, err)
		}
		s.diagf("sync: pushed initial branch %s to %s", branch, remote)
		return nil
	}

	remoteRef := remote + "/" + branch
	if !headExists {
		if opts.dryRun {
			s.diagf("sync: local repo has no commits; would check out %s", remoteRef)
			return nil
		}
		if _, err := gitOutput(repoRoot, "checkout", "-B", branch, remoteRef); err != nil {
			return fmt.Errorf("checking out %s: %w", remoteRef, err)
		}
		s.diagf("sync: checked out %s", remoteRef)
		return nil
	}

	ahead, behind, err := gitAheadBehind(repoRoot, "HEAD", remoteRef)
	if err != nil {
		return err
	}

	// Dry-run with uncommitted local changes while behind remote: preview merge against working tree.
	if opts.dryRun && len(dirtyVaults) > 0 && behind > 0 {
		extraIDs, _ := s.loadAgeIdentities(credentialCmdOpts{identityPath: opts.identityPath}, false)
		results, err := planVaultMerges(repoRoot, absDir, targets, "", remoteRef, true, extraIDs)
		if err != nil {
			return err
		}
		s.diagf("sync: local changes + remote ahead by %d commit(s); would commit and merge", behind)
		for _, r := range results {
			s.diagf("  %s: +%d added, ~%d updated, -%d deleted, %d kept", r.target.kind, r.stats.Added, r.stats.Updated, r.stats.Deleted, r.stats.Kept)
		}
		return nil
	}

	switch {
	case ahead == 0 && behind == 0:
		s.diagf("sync: already up to date with %s", remoteRef)
		return nil

	case ahead > 0 && behind == 0:
		if opts.pullOnly || opts.dryRun {
			s.diagf("sync: ahead of %s by %d commit(s) (not pushing)", remoteRef, ahead)
			return nil
		}
		if _, err := gitOutput(repoRoot, "push", remote, branch); err != nil {
			return fmt.Errorf("pushing to %s: %w", remoteRef, err)
		}
		s.diagf("sync: pushed %d commit(s) to %s", ahead, remoteRef)
		return nil

	case ahead == 0 && behind > 0:
		if opts.dryRun {
			s.diagf("sync: behind %s by %d commit(s) (would fast-forward)", remoteRef, behind)
			return nil
		}
		if _, err := gitOutput(repoRoot, "merge", "--ff-only", remoteRef); err != nil {
			return fmt.Errorf("fast-forwarding from %s: %w", remoteRef, err)
		}
		s.diagf("sync: fast-forwarded %d commit(s) from %s", behind, remoteRef)
		return nil
	}

	// Diverged: compute all encrypted vault merges in memory before touching git merge state.
	extraIDs, _ := s.loadAgeIdentities(credentialCmdOpts{identityPath: opts.identityPath}, false)
	baseRef, _ := gitOutput(repoRoot, "merge-base", "HEAD", remoteRef)
	baseRef = strings.TrimSpace(baseRef)

	merged, err := planVaultMerges(repoRoot, absDir, targets, baseRef, remoteRef, false, extraIDs)
	if err != nil {
		return err
	}
	if opts.dryRun {
		s.diagf("sync: diverged from %s (ahead %d, behind %d); would merge:", remoteRef, ahead, behind)
		for _, r := range merged {
			s.diagf("  %s: +%d added, ~%d updated, -%d deleted, %d kept", r.target.kind, r.stats.Added, r.stats.Updated, r.stats.Deleted, r.stats.Kept)
		}
		return nil
	}

	if err := executeGitVaultMerge(repoRoot, remoteRef, targets, merged, fmt.Sprintf("sync: merge %s on %s", remoteRef, host)); err != nil {
		return err
	}
	for _, r := range merged {
		s.diagf("sync: merged %s vault (+%d added, ~%d updated, -%d deleted, %d kept)", r.target.kind, r.stats.Added, r.stats.Updated, r.stats.Deleted, r.stats.Kept)
	}

	if opts.pullOnly {
		s.diagf("sync: merged %s locally (not pushing)", remoteRef)
		return nil
	}
	if _, err := gitOutput(repoRoot, "push", remote, branch); err != nil {
		return fmt.Errorf("pushing merged result to %s: %w", remoteRef, err)
	}
	s.diagf("sync: pushed merged vaults to %s", remoteRef)
	return nil
}

func syncTargets(repoRoot, absDir string) ([]syncVaultTarget, error) {
	defs := []struct {
		kind vault.Kind
		name string
	}{
		{vault.KindPassword, "vault.pkv.password"},
		{vault.KindPasskey, "vault.pkv.passkey"},
	}
	out := make([]syncVaultTarget, 0, len(defs))
	for _, d := range defs {
		abs := filepath.Join(absDir, d.name)
		rel, err := filepath.Rel(repoRoot, abs)
		if err != nil {
			return nil, err
		}
		out = append(out, syncVaultTarget{
			kind:    d.kind,
			absPath: abs,
			relPath: filepath.ToSlash(rel),
		})
	}
	return out, nil
}

func warnTrackedSensitiveFiles(repoRoot string, diagf func(string, ...any)) error {
	out, err := gitOutput(repoRoot, "ls-files")
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		base := filepath.Base(strings.TrimSpace(line))
		if base == "" {
			continue
		}
		if base == "machine-l0.age.tpm" || base == "machine-l1.age.tpm" || base == "polkit-signer.key" || base == "identity.txt" || strings.HasSuffix(base, ".age.tpm") {
			diagf("warning: sensitive machine-local file %q is tracked in git; remove it with `git rm --cached %s`", line, line)
		}
	}
	return nil
}

func dirtyVaultRelPaths(repoRoot string, targets []syncVaultTarget) ([]string, error) {
	var paths []string
	for _, t := range targets {
		if _, err := os.Stat(t.absPath); err != nil {
			continue
		}
		out, err := gitOutput(repoRoot, "status", "--porcelain", "--", t.relPath)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(out) != "" {
			paths = append(paths, t.relPath)
		}
	}
	return paths, nil
}

func stageAndCommitVaults(repoRoot string, relPaths []string, msg string) error {
	addArgs := append([]string{"add", "--"}, relPaths...)
	if _, err := gitOutput(repoRoot, addArgs...); err != nil {
		return fmt.Errorf("staging vaults: %w", err)
	}
	commitArgs := append([]string{"commit", "-m", msg, "--"}, relPaths...)
	if _, err := gitOutput(repoRoot, commitArgs...); err != nil {
		return fmt.Errorf("committing vaults: %w", err)
	}
	return nil
}

func fetchRemoteBranch(repoRoot, remote, branch string) (bool, error) {
	lsOut, err := gitOutput(repoRoot, "ls-remote", "--heads", remote, branch)
	if err != nil {
		return false, fmt.Errorf("reaching remote %q: %w", remote, err)
	}
	if strings.TrimSpace(lsOut) == "" {
		return false, nil
	}
	if _, err := gitOutput(repoRoot, "fetch", "--prune", remote, branch); err != nil {
		return false, fmt.Errorf("fetching %s/%s: %w", remote, branch, err)
	}
	return true, nil
}

func gitAheadBehind(repoRoot, left, right string) (int, int, error) {
	out, err := gitOutput(repoRoot, "rev-list", "--left-right", "--count", left+"..."+right)
	if err != nil {
		return 0, 0, fmt.Errorf("comparing %s and %s: %w", left, right, err)
	}
	fields := strings.Fields(out)
	if len(fields) != 2 {
		return 0, 0, fmt.Errorf("unexpected rev-list output %q", strings.TrimSpace(out))
	}
	ahead, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, 0, err
	}
	behind, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, err
	}
	return ahead, behind, nil
}

func planVaultMerges(
	repoRoot, ageDir string,
	targets []syncVaultTarget,
	baseRef, remoteRef string,
	readLocalFromDisk bool,
	extraIDs []age.Identity,
) ([]mergedVaultResult, error) {
	var results []mergedVaultResult
	for _, t := range targets {
		var (
			ours    []byte
			hasOurs bool
			err     error
		)
		if readLocalFromDisk {
			ours, err = os.ReadFile(t.absPath)
			hasOurs = err == nil
		} else {
			ours, hasOurs = gitShowBytes(repoRoot, "HEAD:"+t.relPath)
		}
		theirs, hasTheirs := gitShowBytes(repoRoot, remoteRef+":"+t.relPath)
		if !hasOurs || !hasTheirs {
			continue
		}
		if bytes.Equal(ours, theirs) {
			continue
		}
		if baseRef != "" {
			if baseBytes, hasBase := gitShowBytes(repoRoot, baseRef+":"+t.relPath); hasBase {
				if bytes.Equal(ours, baseBytes) || bytes.Equal(theirs, baseBytes) {
					continue
				}
			}
		}

		mergedRaw, stats, mErr := vault.MergeAgeBytes(ours, theirs, t.kind, ageDir, extraIDs)
		harden.Zero(ours)
		harden.Zero(theirs)
		if mErr != nil {
			return nil, fmt.Errorf("merging %s: %w", t.relPath, mErr)
		}
		results = append(results, mergedVaultResult{
			target: t,
			raw:    mergedRaw,
			stats:  stats,
		})
	}
	return results, nil
}

func executeGitVaultMerge(
	repoRoot, remoteRef string,
	targets []syncVaultTarget,
	merged []mergedVaultResult,
	commitMsg string,
) error {
	allowed := make(map[string]bool, len(targets))
	for _, t := range targets {
		allowed[t.relPath] = true
	}

	_, mergeErr := gitOutput(repoRoot, "merge", "--no-commit", "--no-ff", remoteRef)
	if mergeErr != nil {
		unmergedOut, uErr := gitOutput(repoRoot, "diff", "--name-only", "--diff-filter=U")
		if uErr != nil {
			_, _ = gitOutput(repoRoot, "merge", "--abort")
			return fmt.Errorf("git merge %s failed: %w", remoteRef, mergeErr)
		}
		var unmergedAll, nonVault []string
		for _, line := range strings.Split(strings.TrimSpace(unmergedOut), "\n") {
			f := strings.TrimSpace(line)
			if f == "" {
				continue
			}
			unmergedAll = append(unmergedAll, f)
			if !allowed[f] {
				nonVault = append(nonVault, f)
			}
		}
		if len(unmergedAll) == 0 {
			_, _ = gitOutput(repoRoot, "merge", "--abort")
			return fmt.Errorf("git merge %s failed: %w", remoteRef, mergeErr)
		}
		if len(nonVault) > 0 {
			_, _ = gitOutput(repoRoot, "merge", "--abort")
			return fmt.Errorf("git merge has non-vault conflict(s) in %s; resolve manually and retry", strings.Join(nonVault, ", "))
		}
	}

	var toAdd []string
	for _, m := range merged {
		lock, err := vault.AcquireLock(m.target.absPath)
		if err != nil {
			_, _ = gitOutput(repoRoot, "merge", "--abort")
			return fmt.Errorf("locking %s: %w", m.target.absPath, err)
		}
		cErr := vault.CommitPair(m.target.absPath, m.raw, nil)
		lock.Release()
		if cErr != nil {
			_, _ = gitOutput(repoRoot, "merge", "--abort")
			return fmt.Errorf("writing merged %s: %w", m.target.absPath, cErr)
		}
		toAdd = append(toAdd, m.target.relPath)
	}

	if len(toAdd) > 0 {
		addArgs := append([]string{"add", "--"}, toAdd...)
		if _, err := gitOutput(repoRoot, addArgs...); err != nil {
			_, _ = gitOutput(repoRoot, "merge", "--abort")
			return fmt.Errorf("staging merged vaults: %w", err)
		}
	}

	if _, err := gitOutput(repoRoot, "commit", "-m", commitMsg); err != nil {
		_, _ = gitOutput(repoRoot, "merge", "--abort")
		return fmt.Errorf("committing merge: %w", err)
	}
	return nil
}

func gitOutput(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return "", fmt.Errorf("%s", msg)
		}
		return "", err
	}
	return stdout.String(), nil
}

func gitShowBytes(dir, spec string) ([]byte, bool) {
	cmd := exec.Command("git", "-C", dir, "show", spec)
	out, err := cmd.Output()
	if err != nil {
		return nil, false
	}
	return out, true
}

func gitOK(dir string, args ...string) bool {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	return cmd.Run() == nil
}
