package cmd

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/termworks/secy/src/pkg/auth"
	"github.com/termworks/secy/src/pkg/fido"
	"github.com/termworks/secy/src/pkg/harden"
	"github.com/termworks/secy/src/pkg/tpm"
	"github.com/termworks/secy/src/pkg/ui"
	"github.com/termworks/secy/src/pkg/vault"
)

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

func bindServeFlags(fs *flag.FlagSet, opts *serveOptions) {
	fs.StringVar(&opts.vaultPath, "vault", vault.DefaultPath(), "path to the encrypted passkey vault file")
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

func loadDaemonVault(opts serveOptions, svc *credentialService) (*vault.Vault, error) {
	canonical, err := vault.CanonicalPath(opts.vaultPath)
	if err != nil {
		return nil, err
	}
	_, statErr := os.Stat(canonical)
	isNew := errors.Is(statErr, os.ErrNotExist)

	mode := vault.ModePassphrase
	if isNew {
		m, err := vault.ParseUnlockMode(opts.unlock)
		if err != nil {
			return nil, err
		}
		mode = m
	} else if statErr != nil {
		return nil, statErr
	} else {
		m, err := vault.ReadHeader(canonical)
		if err != nil {
			return nil, err
		}
		mode = m
	}

	if mode.NeedsTPM() {
		if err := tpm.Available(); err != nil {
			return nil, err
		}
	}

	var passphrase []byte
	if mode.NeedsPassphrase() {
		p, err := svc.readPassphrase(opts.passFD, isNew, "")
		if err != nil {
			return nil, err
		}
		defer harden.Zero(p)
		passphrase = p
	}

	if isNew {
		v, err := vault.CreateTyped(canonical, vault.KindPasskey, mode, passphrase)
		if err != nil {
			return nil, err
		}
		logf("created a new vault at %s (unlock: %s)", canonical, mode)
		return v, nil
	}

	v, err := vault.OpenTyped(canonical, vault.KindPasskey, passphrase)
	if err != nil {
		return nil, err
	}
	logf("unlocked %s (unlock: %s, %d passkey(s))", canonical, v.Mode(), v.Count())
	return v, nil
}

func runServe(opts serveOptions, svc *credentialService) error {
	verbose = opts.verbose
	logf("%s", versionLine())
	harden.Process(opts.mlock, logf)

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
		if opts.vaultPath != vault.DefaultPath() {
			passwordVault = opts.vaultPath + ".passwords"
		} else {
			passwordVault = vault.DefaultPasswordPath()
		}
	}

	var verifier auth.Verifier
	switch opts.uv {
	case "polkit":
		if opts.autoApprove && !brokerEnabled {
			break
		}
		verifier = auth.NewPolkitVerifierForUser(targetUID, logf)
		logf("user verification enabled via polkit/PAM (action %s, user=%s)", auth.PolkitActionID, targetUser)
	case "fingerprint":
		if opts.autoApprove && !brokerEnabled {
			break
		}
		fv, fvErr := auth.NewFingerprintVerifierForUser(targetUser, logf)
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
		var brokerOpenPeer func(pid, uid uint32) (auth.Verifier, error)
		if opts.uv == "fingerprint" {
			brokerOpenPeer = func(pid, uid uint32) (auth.Verifier, error) {
				return auth.NewFingerprintVerifierForUser(targetUser, logf)
			}
		} else {
			brokerOpenPeer = func(pid, uid uint32) (auth.Verifier, error) {
				return auth.NewPolkitVerifierForProcess(pid, uid, logf), nil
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

	if err := fido.CheckUHIDAccess(); err != nil {
		return err
	}

	v, err := loadDaemonVault(opts, svc)
	if err != nil {
		return err
	}
	defer v.Close()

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

	var ap ui.Approver
	if opts.autoApprove {
		logf("WARNING: -auto-approve is set. Every request will be granted without asking.")
		ap = ui.AutoApprover{}
	} else {
		ap, err = ui.NewMenuApprover()
		if err != nil {
			if fingerprintConsent {
				logf("no desktop approval menu (%v); running headless with %s consent", err, opts.uv)
				ap = ui.HeadlessApprover{}
			} else {
				return fmt.Errorf("no approval UI available: %w\n"+
					"       (omarchy-menu-select is required, or run with -consent pam / -auto-approve)", err)
			}
		}
	}

	if opts.uvGrace > 0 && verifier != nil {
		logf("repeat requests from the same site within %s reuse the previous verification", opts.uvGrace)
	}

	authenticator := &fido.Authenticator{
		Vault:              v,
		Approver:           ap,
		UVGrace:            opts.uvGrace,
		Verifier:           verifier,
		StrictUV:           opts.uvStrict,
		FingerprintConsent: fingerprintConsent,
		DefaultLevel:       uint8(opts.defaultLevel),
		AAGUID:             fido.DefaultAAGUID,
		Logf:               logf,
	}

	dev, err := fido.OpenUHID()
	if err != nil {
		return err
	}
	if err := dev.Create("Secy (virtual FIDO2)"); err != nil {
		return err
	}

	shutdown := func() {
		if broker != nil {
			broker.close()
		}
		_ = dev.Destroy()
		_ = dev.Close()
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

	go fido.ReportNode(logf)

	stack := fido.NewCtapHID(dev, authenticator.Handle, vlogf)
	for {
		ev, err := dev.Read()
		if err != nil {
			return fmt.Errorf("reading from /dev/uhid: %w", err)
		}
		switch ev.Kind {
		case fido.UHIDStart:
			logf("authenticator is live, waiting for a browser")
		case fido.UHIDOpen:
			vlogf("device opened by a client")
		case fido.UHIDClose:
			vlogf("device closed by a client")
		case fido.UHIDStop:
			vlogf("UHID_STOP")
		case fido.UHIDOutput:
			stack.HandlePacket(ev.Data)
		default:
			vlogf("uhid event type %d", ev.Kind)
		}
	}
}
