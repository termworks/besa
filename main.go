package main

// secy: software FIDO2 authenticator and encrypted password/passkey manager for Linux.

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var aaguid = [16]byte{
	0x9d, 0x3a, 0x5b, 0x71, 0x2c, 0x84, 0x4e, 0x1f,
	0xa7, 0x60, 0xc3, 0x18, 0xe5, 0x02, 0xbb, 0x46,
}

var verbose bool

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "%s  %s\n", time.Now().Format("15:04:05.000"), fmt.Sprintf(format, args...))
}

func vlogf(format string, args ...any) {
	if verbose {
		logf(format, args...)
	}
}

type serveOptions struct {
	vaultPath     string
	passwordVault string
	unlock        string
	uv            string
	uvStrict      bool
	consent       string
	uvGrace       time.Duration
	defaultLevel  int
	mlock         bool
	autoApprove   bool
	passFD        int
	verbose       bool
	broker        bool
	brokerSocket  string
	brokerUser    string
	noUHID        bool
}

type usageError struct{ err error }

func (u usageError) Error() string { return u.err.Error() }
func (u usageError) Unwrap() error { return u.err }

func main() {
	loadBuildInfo()
	svc := newDefaultCredentialService()
	os.Exit(runCLI(os.Args[1:], svc))
}

// runCLI dispatches top-level subcommands and backward-compatible root flags.
func runCLI(args []string, svc *credentialService) int {
	if len(args) > 0 {
		switch args[0] {
		case "password":
			return finishCLI(svc.stderr, runCredentialCommand(svc, kindPassword, args[1:]))
		case "passkey":
			return finishCLI(svc.stderr, runCredentialCommand(svc, kindPasskey, args[1:]))
		case "serve":
			return finishCLI(svc.stderr, runServeCommand(args[1:], svc))
		case "tpm-selftest":
			if len(args) > 1 {
				if isHelpArg(args[1]) {
					fmt.Fprintln(svc.stderr, "Usage: secy tpm-selftest")
					return 0
				}
				return finishCLI(svc.stderr, usageError{fmt.Errorf("unexpected argument %q for tpm-selftest", args[1])})
			}
			return finishCLI(svc.stderr, runTPMSelftest(svc.stdout))
		case "version":
			if len(args) > 1 {
				if isHelpArg(args[1]) {
					fmt.Fprintln(svc.stderr, "Usage: secy version")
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
			return finishCLI(svc.stderr, usageError{fmt.Errorf("unknown command %q (run `secy help`)", args[0])})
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

func bindServeFlags(fs *flag.FlagSet, opts *serveOptions) {
	fs.StringVar(&opts.vaultPath, "vault", defaultVaultPath(), "path to the encrypted passkey vault file")
	fs.StringVar(&opts.passwordVault, "password-vault", "", "path to the encrypted password vault file (broker mode)")
	fs.StringVar(&opts.unlock, "unlock", "tpm", "unlock mode for a NEW vault: tpm (default), passphrase, or tpm+passphrase")
	fs.StringVar(&opts.uv, "uv", "polkit", "user verification: polkit (PAM: gaze/fprintd/unix), fingerprint, or prompt")
	fs.BoolVar(&opts.uvStrict, "uv-strict", false, "deny when the verifier is unusable instead of falling back to the prompt")
	fs.StringVar(&opts.consent, "consent", "pam", "how to take consent: pam (Polkit/PAM), fingerprint (touch only), or prompt")
	fs.DurationVar(&opts.uvGrace, "uv-grace", 5*time.Second, "reuse a recent scan for repeat requests from the SAME site (0 disables)")
	fs.IntVar(&opts.defaultLevel, "default-level", 0, "default security level for browser-registered passkeys (0=TPM, 1=TPM+PAM, 2=TPM+PAM+phrase)")
	fs.BoolVar(&opts.mlock, "mlock", true, "lock memory so keys cannot be written to swap")
	fs.BoolVar(&opts.autoApprove, "auto-approve", false, "approve every request without prompting (testing only)")
	fs.IntVar(&opts.passFD, "passphrase-fd", -1, "read the vault passphrase from this file descriptor")
	fs.BoolVar(&opts.verbose, "v", false, "log every CTAPHID frame")
	fs.BoolVar(&opts.broker, "broker", false, "enable the Unix socket broker on /run/secy/secy.sock")
	fs.StringVar(&opts.brokerSocket, "broker-socket", "", "Unix socket path for broker mode (implies -broker)")
	fs.StringVar(&opts.brokerUser, "broker-user", "", "login username authorized for broker SO_PEERCRED and PAM/Polkit")
	fs.BoolVar(&opts.noUHID, "no-uhid", false, "run broker without opening /dev/uhid (requires -broker)")
}

func runServeCommand(args []string, svc *credentialService) error {
	var opts serveOptions
	fs := flag.NewFlagSet("secy serve", flag.ContinueOnError)
	fs.SetOutput(svc.stderr)
	bindServeFlags(fs, &opts)
	fs.Usage = func() {
		fmt.Fprintln(svc.stderr, "Usage: secy serve [OPTIONS]")
		fmt.Fprintln(svc.stderr)
		fmt.Fprintln(svc.stderr, "Run the virtual FIDO2 authenticator daemon.")
		fmt.Fprintln(svc.stderr)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageError{err}
	}
	if fs.NArg() > 0 {
		return usageError{fmt.Errorf("unexpected positional argument %q for serve", fs.Arg(0))}
	}
	return runServe(opts, svc)
}

// runLegacyRoot preserves existing single-dash flags while delegating management actions to the shared service.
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
	fs := flag.NewFlagSet("secy", flag.ContinueOnError)
	fs.SetOutput(svc.stderr)
	bindServeFlags(fs, &opts)
	fs.BoolVar(&showVersion, "version", false, "print version, commit hash and commit date, then exit")
	fs.BoolVar(&tpmSelftest, "tpm-selftest", false, "seal and unseal a test secret, then exit")
	fs.BoolVar(&listFlag, "list", false, "list stored passkeys, then exit (alias: `secy passkey list`)")
	fs.StringVar(&forgetSel, "forget", "", "delete passkeys matching a site or credential id prefix (alias: `secy passkey delete`)")
	fs.StringVar(&rekeyMode, "rekey", "", "re-encrypt an existing passkey vault under this unlock mode (alias: `secy passkey rekey`)")
	fs.IntVar(&newPassFD, "new-passphrase-fd", -1, "read the NEW passphrase for -rekey from this file descriptor")
	fs.Usage = func() { printRootHelp(svc.stderr) }

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageError{err}
	}
	if fs.NArg() > 0 {
		return usageError{fmt.Errorf("unexpected argument %q (run `secy help`)", fs.Arg(0))}
	}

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
		return usageError{errors.New("-auto-approve is only valid for `secy serve`, not credential management")}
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
		return runTPMSelftest(svc.stdout)
	}
	if listFlag {
		return svc.listRecords(kindPasskey, credentialCmdOpts{
			vaultPath: opts.vaultPath,
			passFD:    opts.passFD,
			mlock:     opts.mlock,
		})
	}
	if forgetSel != "" {
		return svc.deleteRecords(kindPasskey, credentialCmdOpts{
			vaultPath: opts.vaultPath,
			passFD:    opts.passFD,
			mlock:     opts.mlock,
			selector:  forgetSel,
		})
	}
	if rekeyMode != "" {
		return svc.rekeyVault(kindPasskey, credentialCmdOpts{
			vaultPath: opts.vaultPath,
			passFD:    opts.passFD,
			newPassFD: newPassFD,
			mlock:     opts.mlock,
			selector:  rekeyMode,
		})
	}

	return runServe(opts, svc)
}

func loadDaemonVault(opts serveOptions, svc *credentialService) (*vault, error) {
	canonical, err := canonicalVaultPath(opts.vaultPath)
	if err != nil {
		return nil, err
	}
	_, statErr := os.Stat(canonical)
	isNew := errors.Is(statErr, os.ErrNotExist)

	mode := modePassphrase
	if isNew {
		m, err := parseUnlockMode(opts.unlock)
		if err != nil {
			return nil, err
		}
		mode = m
	} else if statErr != nil {
		return nil, statErr
	} else {
		m, err := readVaultHeader(canonical)
		if err != nil {
			return nil, err
		}
		mode = m
	}

	if mode.needsTPM() {
		if err := tpmAvailable(); err != nil {
			return nil, err
		}
	}

	var passphrase []byte
	if mode.needsPassphrase() {
		p, err := svc.readPassphrase(opts.passFD, isNew, "")
		if err != nil {
			return nil, err
		}
		defer zero(p)
		passphrase = p
	}

	if isNew {
		v, err := createTypedVault(canonical, kindPasskey, mode, passphrase)
		if err != nil {
			return nil, err
		}
		logf("created a new vault at %s (unlock: %s)", canonical, mode)
		return v, nil
	}

	v, err := openTypedVault(canonical, kindPasskey, passphrase)
	if err != nil {
		return nil, err
	}
	logf("unlocked %s (unlock: %s, %d passkey(s))", canonical, v.mode, v.count())
	return v, nil
}

func runServe(opts serveOptions, svc *credentialService) error {
	verbose = opts.verbose
	logf("%s", versionLine())
	hardenProcess(opts.mlock, logf)

	brokerEnabled := opts.broker || opts.brokerSocket != ""
	if opts.noUHID && !brokerEnabled {
		return errors.New("-no-uhid requires -broker or -broker-socket")
	}
	if opts.defaultLevel < 0 || opts.defaultLevel > 2 {
		return fmt.Errorf("invalid -default-level %d (want 0, 1, or 2)", opts.defaultLevel)
	}

	allowedUIDs, targetUser, targetUID, err := resolveAllowedUIDs(opts.brokerUser)
	if err != nil {
		return err
	}

	passwordVault := opts.passwordVault
	if passwordVault == "" {
		if opts.vaultPath != defaultVaultPath() {
			passwordVault = opts.vaultPath + ".passwords"
		} else {
			passwordVault = defaultPasswordVaultPath()
		}
	}

	var verifier biometricVerifier
	switch opts.uv {
	case "polkit":
		if opts.autoApprove && !brokerEnabled {
			break
		}
		verifier = newPolkitVerifierForUser(targetUID, logf)
		logf("user verification enabled via polkit/PAM (action %s, user=%s)", polkitActionID, targetUser)
	case "fingerprint":
		if opts.autoApprove && !brokerEnabled {
			break
		}
		fv, fvErr := newFingerprintVerifierForUser(targetUser, logf)
		if fvErr != nil {
			logf("fingerprint verification unavailable (%v)", fvErr)
			if !opts.noUHID {
				logf("continuing with the desktop prompt as the only check; pass -uv prompt to silence this")
			}
			verifier = nil
		} else {
			verifier = fv
		}
	case "prompt":
		logf("user verification is the desktop prompt alone")
	default:
		return fmt.Errorf("unknown -uv value %q (want polkit, fingerprint, or prompt)", opts.uv)
	}

	var broker *brokerServer
	if brokerEnabled {
		sockPath := opts.brokerSocket
		if sockPath == "" {
			sockPath = defaultBrokerSocket
		}
		var brokerOpenPeer func(pid, uid uint32) (biometricVerifier, error)
		if opts.uv == "fingerprint" {
			brokerOpenPeer = func(pid, uid uint32) (biometricVerifier, error) {
				return newFingerprintVerifierForUser(targetUser, logf)
			}
		} else {
			brokerOpenPeer = func(pid, uid uint32) (biometricVerifier, error) {
				return newPolkitVerifierForProcess(pid, uid, logf), nil
			}
		}
		broker, err = startBrokerServer(brokerServerConfig{
			SocketPath:      sockPath,
			PasskeyVault:    opts.vaultPath,
			PasswordVault:   passwordVault,
			AllowedUIDs:     allowedUIDs,
			OpenAuthForPeer: brokerOpenPeer,
			Logf:            logf,
		})
		if err != nil {
			return err
		}
		defer broker.close()
	}

	if opts.noUHID {
		logf("broker active without /dev/uhid (user=%s, uv=%s, passkey=%s, password=%s)", targetUser, opts.uv, opts.vaultPath, passwordVault)
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		logf("shutting down")
		broker.close()
		return nil
	}

	if err := checkUHIDAccess(); err != nil {
		return err
	}

	v, err := loadDaemonVault(opts, svc)
	if err != nil {
		return err
	}
	defer v.close()

	fingerprintConsent := false
	switch opts.consent {
	case "prompt":
	case "pam", "fingerprint":
		if verifier == nil {
			logf("-consent %s needs a working verifier; falling back to the approval prompt", opts.consent)
		} else {
			fingerprintConsent = true
			logf("consent is handled by %s; no separate desktop approval click", opts.uv)
		}
	default:
		return fmt.Errorf("unknown -consent value %q (want pam, fingerprint, or prompt)", opts.consent)
	}

	var ap approver
	if opts.autoApprove {
		logf("WARNING: -auto-approve is set. Every request will be granted without asking.")
		ap = autoApprover{}
	} else {
		ap, err = newMenuApprover()
		if err != nil {
			if fingerprintConsent {
				logf("no desktop approval menu (%v); running headless with %s consent", err, opts.uv)
				ap = headlessApprover{}
			} else {
				return fmt.Errorf("no approval UI available: %w\n"+
					"       (omarchy-menu-select is required, or run with -consent pam / -auto-approve)", err)
			}
		}
	}

	if opts.uvGrace > 0 && verifier != nil {
		logf("repeat requests from the same site within %s reuse the previous verification", opts.uvGrace)
	}

	auth := &authenticator{
		vault:              v,
		approver:           ap,
		uvGrace:            opts.uvGrace,
		verifier:           verifier,
		strictUV:           opts.uvStrict,
		fingerprintConsent: fingerprintConsent,
		defaultLevel:       uint8(opts.defaultLevel),
		aaguid:             aaguid,
		logf:               logf,
	}

	dev, err := openUHID()
	if err != nil {
		return err
	}
	if err := dev.create("Secy (virtual FIDO2)"); err != nil {
		return err
	}

	shutdown := func() {
		if broker != nil {
			broker.close()
		}
		_ = dev.destroy()
		_ = dev.f.Close()
	}
	defer shutdown()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		logf("shutting down")
		shutdown()
		os.Exit(0)
	}()

	go reportNode()

	stack := newCtapHID(dev, auth.handle, vlogf)
	for {
		ev, err := dev.read()
		if err != nil {
			return fmt.Errorf("reading from /dev/uhid: %w", err)
		}
		switch ev.kind {
		case uhidStart:
			logf("authenticator is live, waiting for a browser")
		case uhidOpen:
			vlogf("device opened by a client")
		case uhidClose:
			vlogf("device closed by a client")
		case uhidStop:
			vlogf("UHID_STOP")
		case uhidOutput:
			stack.handlePacket(ev.data)
		default:
			vlogf("uhid event type %d", ev.kind)
		}
	}
}

func checkUHIDAccess() error {
	f, err := os.OpenFile("/dev/uhid", os.O_RDWR, 0)
	if err == nil {
		f.Close()
		return nil
	}
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("no access to /dev/uhid.\n"+
			"       Install the udev rule that grants it to the logged-in user:\n\n"+
			"         echo 'KERNEL==\"uhid\", SUBSYSTEM==\"misc\", TAG+=\"uaccess\"' | \\\n"+
			"           sudo tee /etc/udev/rules.d/70-uhid-uaccess.rules\n"+
			"         sudo udevadm control --reload-rules && sudo udevadm trigger /dev/uhid\n\n"+
			"       (underlying error: %v)", err)
	}
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("/dev/uhid is missing. Load the module with: sudo modprobe uhid")
	}
	return fmt.Errorf("opening /dev/uhid: %w", err)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func reportNode() {
	time.Sleep(400 * time.Millisecond)
	matches, _ := filepath.Glob("/sys/class/hidraw/hidraw*")
	for _, m := range matches {
		data, err := os.ReadFile(filepath.Join(m, "device", "uevent"))
		if err != nil || !strings.Contains(string(data), "secy") {
			continue
		}
		node := "/dev/" + filepath.Base(m)
		if f, err := os.OpenFile(node, os.O_RDWR, 0); err == nil {
			f.Close()
			logf("presenting as %s, readable by this user", node)
		} else {
			logf("presenting as %s, but THIS USER CANNOT OPEN IT: %v", node, err)
			logf("browsers will not see the key until that is fixed")
		}
		return
	}
	logf("warning: could not locate our hidraw node")
}

func runTPMSelftest(stdout io.Writer) error {
	if err := tpmAvailable(); err != nil {
		return err
	}
	logf("TPM device is reachable")

	secret := make([]byte, tpmSecretLen)
	for i := range secret {
		secret[i] = byte(i * 7)
	}

	blob, err := sealToTPM(secret)
	if err != nil {
		return err
	}
	logf("sealed a %d-byte secret into a %d-byte blob", len(secret), len(blob))

	got, err := unsealFromTPM(blob)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, secret) {
		return errors.New("unsealed bytes do not match what was sealed")
	}
	logf("unsealed and matched")

	blob2, err := sealToTPM(secret)
	if err != nil {
		return err
	}
	if bytes.Equal(blob, blob2) {
		return errors.New("two seals of the same secret produced identical blobs")
	}
	logf("re-sealing produced a distinct blob, as it should")

	bad := append([]byte{}, blob...)
	bad[len(bad)-1] ^= 0xFF
	if _, err := unsealFromTPM(bad); err == nil {
		return errors.New("a corrupted blob unsealed successfully, which must not happen")
	}
	logf("a corrupted blob was correctly rejected")

	fmt.Fprintln(stdout, "TPM selftest passed")
	return nil
}

func truncate(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n == 1 {
		return string(r[:1])
	}
	return string(r[:n-1]) + "\u2026"
}
