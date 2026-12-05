package cmd

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/termworks/besa/src/pkg/tpm"
	"github.com/termworks/besa/src/pkg/vault"
)

var (
	buildVersion    = "dev"
	buildCommit     = "none"
	buildCommitDate = "unknown"
	verbose         bool
)

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "%s  %s\n", time.Now().Format("15:04:05.000"), fmt.Sprintf(format, args...))
}

func vlogf(format string, args ...any) {
	if verbose {
		logf(format, args...)
	}
}

type usageError struct{ err error }

func (u usageError) Error() string { return u.err.Error() }
func (u usageError) Unwrap() error { return u.err }

// Execute configures build metadata and dispatches the besa CLI.
func Execute(ver, rev, revDate string, exit func(int), args []string) {
	buildVersion, buildCommit, buildCommitDate = ver, rev, revDate
	loadBuildInfo()
	svc := newDefaultCredentialService()
	exit(runCLI(args, svc))
}

func loadBuildInfo() {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	buildVersion, buildCommit, buildCommitDate = applyBuildInfo(buildVersion, buildCommit, buildCommitDate, info)
}

func applyBuildInfo(version, commit, commitDate string, info *debug.BuildInfo) (string, string, string) {
	if info == nil {
		return version, commit, commitDate
	}

	if isDefault(version, "dev") {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			version = v
		}
	}

	var (
		rev      string
		vcsTime  string
		modified bool
	)
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.time":
			vcsTime = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}

	if isDefault(commit, "none") && rev != "" {
		commit = shortRev(rev)
		if modified {
			commit += "-dirty"
			version = strings.TrimSuffix(version, "+dirty")
		}
	}
	if isDefault(commitDate, "unknown") && vcsTime != "" {
		commitDate = formatVCSTime(vcsTime)
	}

	if pseudoCommit, pseudoDate, ok := parsePseudoVersion(version); ok {
		if isDefault(commit, "none") {
			commit = pseudoCommit
		}
		if isDefault(commitDate, "unknown") {
			commitDate = pseudoDate
		}
	}

	return version, commit, commitDate
}

func isDefault(val, fallback string) bool {
	return val == "" || val == fallback
}

func shortRev(rev string) string {
	if len(rev) > 7 {
		return rev[:7]
	}
	return rev
}

func formatVCSTime(vcsTime string) string {
	if t, err := time.Parse(time.RFC3339, vcsTime); err == nil {
		return t.UTC().Format("2006-01-02")
	}
	return vcsTime
}

func parsePseudoVersion(v string) (commit, commitDate string, ok bool) {
	v, _, _ = strings.Cut(v, "+")
	revSep := strings.LastIndexByte(v, '-')
	if revSep < 0 || len(v)-revSep-1 != 12 || !isLowerHex(v[revSep+1:]) {
		return "", "", false
	}
	rest := v[:revSep]
	tsSep := strings.LastIndexByte(rest, '-')
	if tsSep < 0 {
		return "", "", false
	}
	ts := rest[tsSep+1:]
	if strings.HasPrefix(ts, "0.") {
		ts = ts[2:]
	}
	if len(ts) != 14 || !isDigits(ts) {
		return "", "", false
	}
	return shortRev(v[revSep+1:]), ts[:4] + "-" + ts[4:6] + "-" + ts[6:8], true
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return s != ""
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func versionLine() string {
	return formatVersion(buildVersion, buildCommit, buildCommitDate)
}

func formatVersion(version, commit, commitDate string) string {
	if version == "" {
		version = "dev"
	}
	if c := version[0]; c >= '0' && c <= '9' {
		version = "v" + version
	}
	if commit == "" {
		commit = "none"
	}
	if commitDate == "" {
		commitDate = "unknown"
	}
	return fmt.Sprintf("besa %s (%s, %s)", version, commit, commitDate)
}

func runCLI(args []string, svc *credentialService) int {
	if len(args) > 0 {
		switch args[0] {
		case "password", "pw":
			return finishCLI(svc.stderr, runCredentialCommand(svc, vault.KindPassword, args[1:]))
		case "passkey", "pk":
			return finishCLI(svc.stderr, runCredentialCommand(svc, vault.KindPasskey, args[1:]))
		case "serve":
			return finishCLI(svc.stderr, runServeCommand(args[1:], svc))
		case "sync":
			return finishCLI(svc.stderr, runSyncCommand(args[1:], svc))
		case "tpm-selftest":
			if len(args) > 1 {
				if isHelpArg(args[1]) {
					fmt.Fprintln(svc.stderr, "Usage: besa tpm-selftest")
					return 0
				}
				return finishCLI(svc.stderr, usageError{fmt.Errorf("unexpected argument %q for tpm-selftest", args[1])})
			}
			return finishCLI(svc.stderr, tpm.Selftest(svc.stdout, logf))
		case "version":
			if len(args) > 1 {
				if isHelpArg(args[1]) {
					fmt.Fprintln(svc.stderr, "Usage: besa version")
					return 0
				}
				return finishCLI(svc.stderr, usageError{fmt.Errorf("unexpected argument %q for version", args[1])})
			}
			fmt.Fprintln(svc.stdout, versionLine())
			return 0
		case "help", "-h", "--help":
			printRootHelp(svc.stderr)
			return 0
		}
		if !strings.HasPrefix(args[0], "-") {
			return finishCLI(svc.stderr, usageError{fmt.Errorf("unknown command %q (run `besa help`)", args[0])})
		}
	}

	return finishCLI(svc.stderr, runLegacyRoot(args, svc))
}

func finishCLI(stderr io.Writer, err error) int {
	if err == nil {
		return 0
	}
	fmt.Fprintf(stderr, "error: %v\n", err)
	var ue usageError
	if errors.As(err, &ue) {
		return 2
	}
	return 1
}

func runLegacyRoot(args []string, svc *credentialService) error {
	var (
		opts        serveOptions
		showVersion bool
		tpmSelftest bool
		listFlag    bool
		forgetSel   string
		rekeyMode   string
		newPassFD   int
	)
	fs := flag.NewFlagSet("besa", flag.ContinueOnError)
	fs.SetOutput(svc.stderr)
	bindServeFlags(fs, &opts)
	fs.BoolVar(&showVersion, "version", false, "print version, commit hash and commit date, then exit")
	fs.BoolVar(&tpmSelftest, "tpm-selftest", false, "seal and unseal a test secret, then exit")
	fs.BoolVar(&listFlag, "list", false, "list stored passkeys, then exit (alias: `besa passkey list`)")
	fs.StringVar(&forgetSel, "forget", "", "delete passkeys matching a site or credential id prefix (alias: `besa passkey delete`)")
	fs.StringVar(&rekeyMode, "rekey", "", "re-encrypt an existing passkey vault under this unlock mode (alias: `besa passkey rekey`)")
	fs.IntVar(&newPassFD, "new-passphrase-fd", -1, "read the NEW passphrase for -rekey from this file descriptor")
	fs.Usage = func() { printRootHelp(svc.stderr) }

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageError{err}
	}
	if fs.NArg() > 0 {
		return usageError{fmt.Errorf("unexpected argument %q (run `besa help`)", fs.Arg(0))}
	}
	markServeFlags(fs, &opts)

	actionCount := 0
	for _, set := range []bool{showVersion, tpmSelftest, listFlag, forgetSel != "", rekeyMode != ""} {
		if set {
			actionCount++
		}
	}
	if actionCount > 1 {
		return usageError{errors.New("conflicting action flags; choose one action")}
	}
	if (listFlag || forgetSel != "" || rekeyMode != "") && opts.autoApprove {
		return usageError{errors.New("-auto-approve is only valid for `besa serve`, not credential management")}
	}
	if newPassFD >= 0 && rekeyMode == "" {
		return usageError{errors.New("-new-passphrase-fd is only valid with -rekey")}
	}
	if newPassFD >= 0 && opts.passFD >= 0 && newPassFD == opts.passFD {
		return usageError{errors.New("-passphrase-fd and -new-passphrase-fd must not use the same file descriptor")}
	}

	if showVersion {
		fmt.Fprintln(svc.stdout, versionLine())
		return nil
	}
	if tpmSelftest {
		return tpm.Selftest(svc.stdout, logf)
	}
	if listFlag {
		return svc.listRecords(vault.KindPasskey, credentialCmdOpts{
			vaultPath: opts.vaultPath,
			passFD:    opts.passFD,
			mlock:     opts.mlock,
		})
	}
	if forgetSel != "" {
		return svc.deleteRecords(vault.KindPasskey, credentialCmdOpts{
			vaultPath: opts.vaultPath,
			passFD:    opts.passFD,
			mlock:     opts.mlock,
			selector:  forgetSel,
		})
	}
	if rekeyMode != "" {
		return svc.rekeyVault(vault.KindPasskey, credentialCmdOpts{
			vaultPath: opts.vaultPath,
			passFD:    opts.passFD,
			newPassFD: newPassFD,
			mlock:     opts.mlock,
			selector:  rekeyMode,
		})
	}

	return runServe(opts, svc)
}
