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

	"github.com/termworks/besa/src/pkg/harden"
	"github.com/termworks/besa/src/pkg/vault"
)

type syncOptions struct {
	dir          string
	remote       string
	branch       string
	identityPath string
	message      string
	pullOnly     bool
	dryRun       bool
	mlock        bool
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
	var opts syncOptions
	var noPush bool
	fs := flag.NewFlagSet("besa sync", flag.ContinueOnError)
	fs.SetOutput(svc.stderr)
	fs.StringVar(&opts.dir, "dir", "", "vault git repository directory (default: default vault directory)")
	fs.StringVar(&opts.remote, "remote", "origin", "git remote name")
	fs.StringVar(&opts.branch, "branch", "", "git branch name (default: current checked-out branch)")
	fs.StringVar(&opts.identityPath, "identity", "", "optional age/YubiKey identity file for unlocking vaults during merge")
	fs.StringVar(&opts.message, "message", "", "commit message for local or merge commits")
	fs.BoolVar(&opts.pullOnly, "pull-only", false, "fetch and merge without pushing to remote")
	fs.BoolVar(&noPush, "no-push", false, "alias for --pull-only")
	fs.BoolVar(&opts.dryRun, "dry-run", false, "show what sync would do without changing files or git history")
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
	return svc.syncVaults(opts)
}

func printSyncHelp(w io.Writer) {
	fmt.Fprintln(w, "besa sync - synchronize encrypted vaults across machines over git")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "USAGE")
	fmt.Fprintln(w, "  besa sync [OPTIONS]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "OPTIONS")
	fmt.Fprintln(w, "  --dir PATH        vault git directory (default: $XDG_DATA_HOME/besa or ~/.local/share/besa)")
	fmt.Fprintln(w, "  --remote NAME     git remote name (default: origin)")
	fmt.Fprintln(w, "  --branch NAME     git branch name (default: current branch)")
	fmt.Fprintln(w, "  --identity FILE   optional age/YubiKey identity file (if this machine's TPM is not enrolled)")
	fmt.Fprintln(w, "  --message TEXT    commit message (default: \"sync: <hostname>\")")
	fmt.Fprintln(w, "  --pull-only       fetch and merge locally without pushing (alias: --no-push)")
	fmt.Fprintln(w, "  --dry-run         preview sync and merge stats without modifying files or git history")
	fmt.Fprintln(w, "  --mlock=false     disable memory locking")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Only encrypted vault files (vault.pkv.password, vault.pkv.passkey) are staged.")
	fmt.Fprintln(w, "Machine-local TPM keys and identity files are never committed.")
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
