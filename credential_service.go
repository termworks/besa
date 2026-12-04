package main

// Unified lifecycle service for password and passkey vaults with Polkit/PAM and per-entry levels 0/1/2.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"
)

const (
	maxPassphraseBytes = 4096
)

type secretPrompter interface {
	readSecret(prompt string, confirm bool, minLen int) ([]byte, error)
	readLinePrompt(prompt string) (string, error)
}

type ttyPrompter struct {
	in  *os.File
	out io.Writer
}

func (p ttyPrompter) readSecret(prompt string, confirm bool, minLen int) ([]byte, error) {
	in := p.in
	if in == nil {
		in = os.Stdin
	}
	if !term.IsTerminal(int(in.Fd())) {
		return nil, errors.New("no terminal to read secret from (use a file descriptor flag)")
	}
	fmt.Fprint(p.out, prompt)
	first, err := term.ReadPassword(int(in.Fd()))
	fmt.Fprintln(p.out)
	if err != nil {
		return nil, err
	}
	if len(first) < minLen {
		zero(first)
		return nil, fmt.Errorf("input must be at least %d characters", minLen)
	}
	if !confirm {
		return first, nil
	}
	fmt.Fprint(p.out, "Confirm: ")
	second, err := term.ReadPassword(int(in.Fd()))
	fmt.Fprintln(p.out)
	if err != nil {
		zero(first)
		return nil, err
	}
	defer zero(second)
	if !bytes.Equal(first, second) {
		zero(first)
		return nil, errors.New("inputs do not match")
	}
	return first, nil
}

func (p ttyPrompter) readLinePrompt(prompt string) (string, error) {
	in := p.in
	if in == nil {
		in = os.Stdin
	}
	if !term.IsTerminal(int(in.Fd())) {
		return "", errors.New("cannot prompt for confirmation without a terminal (pass --yes)")
	}
	fmt.Fprint(p.out, prompt)
	line, err := readBoundedLine(in, 512)
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(string(line)), nil
}

type credentialService struct {
	stdin         io.Reader
	stdout        io.Writer
	stderr        io.Writer
	prompter      secretPrompter
	verifier      biometricVerifier
	openAuth      func() (biometricVerifier, error)
	fdOpener      func(fd int) (io.ReadCloser, bool, error)
	defaultSocket string
	skipHarden    bool
	useTTYAgent   bool
}

func newDefaultCredentialService() *credentialService {
	svc := &credentialService{
		stdin:       os.Stdin,
		stdout:      os.Stdout,
		stderr:      os.Stderr,
		useTTYAgent: true,
		prompter: ttyPrompter{
			in:  os.Stdin,
			out: os.Stderr,
		},
	}
	svc.openAuth = func() (biometricVerifier, error) {
		return newPolkitVerifierForProcess(uint32(os.Getpid()), uint32(os.Geteuid()), func(format string, args ...any) {
			fmt.Fprintf(svc.stderr, "%s  %s\n", time.Now().Format("15:04:05.000"), fmt.Sprintf(format, args...))
		}), nil
	}
	return svc
}

func (s *credentialService) diagf(format string, args ...any) {
	fmt.Fprintf(s.stderr, format+"\n", args...)
}

func (s *credentialService) harden(mlock bool) {
	if s.skipHarden {
		return
	}
	hardenProcess(mlock, func(format string, args ...any) {
		fmt.Fprintf(s.stderr, "%s  %s\n", time.Now().Format("15:04:05.000"), fmt.Sprintf(format, args...))
	})
}

// requireAuth enforces fresh fail-closed PAM/Polkit verification with no fallback or grace window.
func (s *credentialService) requireAuth(reason string) error {
	if s.useTTYAgent {
		stopAgent := startTTYPolkitAgent()
		defer stopAgent()
	}
	v := s.verifier
	if v == nil {
		if s.openAuth == nil {
			return fmt.Errorf("authentication denied: %w", errPolkitUnavailable)
		}
		var err error
		v, err = s.openAuth()
		if err != nil {
			return fmt.Errorf("authentication required and verifier is unavailable: %w", err)
		}
	}
	ok, err := v.verify(reason)
	if err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}
	if !ok {
		return errors.New("authentication denied")
	}
	return nil
}

func (s *credentialService) readSecretFD(fd int, maxBytes int, label string) ([]byte, error) {
	if fd < 0 {
		return nil, fmt.Errorf("invalid file descriptor %d for %s", fd, label)
	}
	var (
		r          io.Reader
		closeAfter bool
		closer     io.Closer
	)
	if s.fdOpener != nil {
		rc, shouldClose, err := s.fdOpener(fd)
		if err != nil {
			return nil, fmt.Errorf("opening %s fd %d: %w", label, fd, err)
		}
		r, closer, closeAfter = rc, rc, shouldClose
	} else {
		f := os.NewFile(uintptr(fd), label)
		if f == nil {
			return nil, fmt.Errorf("file descriptor %d is not open", fd)
		}
		r, closer, closeAfter = f, f, fd != 0
	}
	if closeAfter && closer != nil {
		defer closer.Close()
	}
	line, err := readBoundedLine(r, maxBytes)
	if err != nil && len(line) == 0 {
		return nil, fmt.Errorf("reading %s from fd %d: %w", label, fd, err)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		zero(line)
		return nil, fmt.Errorf("reading %s from fd %d: %w", label, fd, err)
	}
	return line, nil
}

func readBoundedLine(r io.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	buf := make([]byte, 1)
	for {
		n, err := r.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				break
			}
			if len(out) >= maxBytes {
				zero(out)
				return nil, fmt.Errorf("input exceeds maximum length of %d bytes", maxBytes)
			}
			out = append(out, buf[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return bytes.TrimRight(out, "\r"), err
		}
		if n == 0 {
			break
		}
	}
	return bytes.TrimRight(out, "\r"), nil
}

func (s *credentialService) readPassphrase(passFD int, confirm bool, adjective string) ([]byte, error) {
	if passFD >= 0 {
		return s.readSecretFD(passFD, maxPassphraseBytes, adjective+"passphrase")
	}
	if confirm {
		prompt := fmt.Sprintf("Choose a %spassphrase: ", adjective)
		return s.prompter.readSecret(prompt, true, 8)
	}
	return s.prompter.readSecret("Vault passphrase: ", false, 1)
}

func (s *credentialService) readEntryPassphrase(entryPassFD int, confirm bool, label string) ([]byte, error) {
	if entryPassFD >= 0 {
		return s.readSecretFD(entryPassFD, maxPassphraseBytes, "entry passphrase")
	}
	if confirm {
		return s.prompter.readSecret(fmt.Sprintf("Choose level-2 passphrase for %s: ", sanitizeTerminalText(label)), true, 8)
	}
	return s.prompter.readSecret(fmt.Sprintf("Level-2 passphrase for %s: ", sanitizeTerminalText(label)), false, 1)
}

func (s *credentialService) readInputBytes(inputPath string, maxBytes int64) ([]byte, error) {
	if inputPath == "-" {
		lr := io.LimitReader(s.stdin, maxBytes+1)
		raw, err := io.ReadAll(lr)
		if err != nil {
			return nil, fmt.Errorf("reading stdin: %w", err)
		}
		if int64(len(raw)) > maxBytes {
			return nil, fmt.Errorf("stdin input exceeds maximum size of %d bytes", maxBytes)
		}
		return raw, nil
	}
	return readRegularFileLimited(inputPath, maxBytes, true)
}

func (s *credentialService) openExistingVault(kind vaultKind, vaultPath string, passFD int) (*vault, error) {
	canonical, err := canonicalVaultPath(vaultPath)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(canonical); errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s vault does not exist at %s (run `secy %s init` first)", kind, canonical, kind)
	} else if err != nil {
		return nil, err
	}

	mode, err := readVaultHeader(canonical)
	if err != nil {
		return nil, err
	}
	if mode.needsTPM() {
		if err := tpmAvailable(); err != nil {
			return nil, err
		}
	}
	var pass []byte
	if mode.needsPassphrase() {
		pass, err = s.readPassphrase(passFD, false, "")
		if err != nil {
			return nil, err
		}
		defer zero(pass)
	}
	return openTypedVault(canonical, kind, pass)
}

func (s *credentialService) initVault(kind vaultKind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	mode, err := parseUnlockMode(opts.unlock)
	if err != nil {
		return err
	}
	canonical, err := canonicalVaultPath(opts.vaultPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(canonical); err == nil {
		return fmt.Errorf("%s vault already exists at %s", kind, canonical)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if mode.needsTPM() {
		if err := tpmAvailable(); err != nil {
			return err
		}
	}
	var pass []byte
	if mode.needsPassphrase() {
		pass, err = s.readPassphrase(opts.passFD, true, "")
		if err != nil {
			return err
		}
		defer zero(pass)
	}

	v, err := createTypedVault(canonical, kind, mode, pass)
	if err != nil {
		return err
	}
	v.close()
	s.diagf("created %s vault at %s (unlock: %s)", kind, canonical, mode)
	return nil
}

func (s *credentialService) addRecord(kind vaultKind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	switch kind {
	case kindPassword:
		return s.addPasswordRecord(opts)
	case kindPasskey:
		return s.addPasskeyRecord(opts)
	default:
		return fmt.Errorf("unknown credential kind %q", kind)
	}
}

func (s *credentialService) addPasswordRecord(opts credentialCmdOpts) error {
	var rec passwordRecord
	if opts.inputPath != "" {
		raw, err := s.readInputBytes(opts.inputPath, maxRecordFileBytes)
		if err != nil {
			return err
		}
		defer zero(raw)
		rec, err = unmarshalPasswordExport(raw)
		if err != nil {
			return err
		}
		defer zero(rec.Password)
	} else {
		if err := validateTextField("password name", opts.selector, maxNameBytes, false); err != nil {
			return err
		}
		if err := validateTextField("username", opts.username, maxFieldBytes, true); err != nil {
			return err
		}
		if err := validateTextField("url", opts.url, maxFieldBytes, true); err != nil {
			return err
		}
		rec = passwordRecord{
			Name:     opts.selector,
			Username: opts.username,
			URL:      opts.url,
		}
	}
	if opts.levelSet {
		rec.Level = opts.level
	}

	v, err := s.openExistingVault(kindPassword, opts.vaultPath, opts.passFD)
	if err != nil {
		return err
	}
	defer v.close()

	// Replacing a level >= 1 entry requires fresh PAM verification first.
	if existing, findErr := v.getPassword(rec.Name); findErr == nil {
		if !opts.replace {
			return fmt.Errorf("password %q already exists (use --replace to overwrite)", rec.Name)
		}
		if existing.Level >= levelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Replace level-%d password %q", existing.Level, sanitizeTerminalText(rec.Name))); err != nil {
				return err
			}
		}
	}

	if opts.inputPath == "" {
		var pw []byte
		if opts.passwordFD >= 0 {
			pw, err = s.readSecretFD(opts.passwordFD, maxPasswordBytes, "password")
		} else {
			pw, err = s.prompter.readSecret(fmt.Sprintf("Password for %s: ", sanitizeTerminalText(rec.Name)), true, 1)
		}
		if err != nil {
			return err
		}
		defer zero(pw)
		rec.Password = pw
	}

	if rec.Level == levelTPMPAMPhrase {
		entryPass, err := s.readEntryPassphrase(opts.entryPassFD, true, rec.Name)
		if err != nil {
			return err
		}
		defer zero(entryPass)
		locked, err := sealEntrySecret(kindPassword, rec.Name, entryPass, rec.Password)
		if err != nil {
			return err
		}
		rec.Password = nil
		rec.LockedSecret = locked
	}

	if err := v.addPassword(rec, opts.replace); err != nil {
		return err
	}
	s.diagf("stored password %q (level %d)", sanitizeTerminalText(rec.Name), rec.Level)
	return nil
}

func (s *credentialService) addPasskeyRecord(opts credentialCmdOpts) error {
	raw, err := s.readInputBytes(opts.inputPath, maxRecordFileBytes)
	if err != nil {
		return err
	}
	defer zero(raw)

	cred, err := unmarshalPasskeyExport(raw)
	if err != nil {
		return err
	}
	defer zero(cred.PrivateKey)
	if opts.levelSet {
		cred.Level = opts.level
	}

	v, err := s.openExistingVault(kindPasskey, opts.vaultPath, opts.passFD)
	if err != nil {
		return err
	}
	defer v.close()

	// Check existing conflicts so replacing a protected passkey requires PAM.
	if opts.replace {
		for _, c := range v.list() {
			if bytes.Equal(c.ID, cred.ID) || (c.RPID == cred.RPID && bytes.Equal(c.UserID, cred.UserID)) {
				if c.Level >= levelTPMPAM {
					if err := s.requireAuth(fmt.Sprintf("Replace level-%d passkey for %s", c.Level, sanitizeTerminalText(c.RPID))); err != nil {
						return err
					}
					break
				}
			}
		}
	}

	if cred.Level == levelTPMPAMPhrase {
		entryPass, err := s.readEntryPassphrase(opts.entryPassFD, true, cred.RPID)
		if err != nil {
			return err
		}
		defer zero(entryPass)
		locked, err := sealEntrySecret(kindPasskey, passkeyEntryIdentity(cred.ID), entryPass, cred.PrivateKey)
		if err != nil {
			return err
		}
		cred.PrivateKey = nil
		cred.LockedSecret = locked
	}

	if err := v.importPasskey(cred, opts.replace); err != nil {
		return err
	}
	s.diagf("imported passkey for %s (%s, level %d)", sanitizeTerminalText(cred.RPID), credIDPrefix(cred.ID), cred.Level)
	return nil
}

func (s *credentialService) listRecords(kind vaultKind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)

	v, err := s.openExistingVault(kind, opts.vaultPath, opts.passFD)
	if err != nil {
		return err
	}
	defer v.close()

	switch kind {
	case kindPassword:
		entries, err := v.listPasswords()
		if err != nil {
			return err
		}
		if opts.jsonOut {
			meta := make([]passwordMetadata, len(entries))
			for i, e := range entries {
				meta[i] = toPasswordMetadata(e)
				zero(e.Password)
			}
			return writeJSONOutput(s.stdout, meta)
		}
		if len(entries) == 0 {
			fmt.Fprintln(s.stderr, "The password vault is empty.")
			return nil
		}
		fmt.Fprintf(s.stdout, "%-28s  %-22s  %-5s  %-28s  %s\n", "NAME", "USERNAME", "LEVEL", "URL", "UPDATED")
		for _, e := range entries {
			fmt.Fprintf(s.stdout, "%-28s  %-22s  %-5d  %-28s  %s\n",
				truncate(sanitizeTerminalText(e.Name), 28),
				truncate(sanitizeTerminalText(e.Username), 22),
				e.Level,
				truncate(sanitizeTerminalText(e.URL), 28),
				e.UpdatedAt.Local().Format("2006-01-02 15:04"))
			zero(e.Password)
		}
		return nil

	case kindPasskey:
		creds := v.list()
		if opts.jsonOut {
			meta := make([]passkeyMetadata, len(creds))
			for i, c := range creds {
				meta[i] = toPasskeyMetadata(c)
				zero(c.PrivateKey)
			}
			return writeJSONOutput(s.stdout, meta)
		}
		if len(creds) == 0 {
			fmt.Fprintln(s.stderr, "The passkey vault is empty.")
			return nil
		}
		fmt.Fprintf(s.stdout, "%-28s  %-30s  %-16s  %-5s  %5s  %s\n", "SITE", "ACCOUNT", "CREDENTIAL", "LEVEL", "USES", "CREATED")
		for _, c := range creds {
			account := c.UserName
			if account == "" {
				account = c.UserDisplay
			}
			fmt.Fprintf(s.stdout, "%-28s  %-30s  %-16s  %-5d  %5d  %s\n",
				truncate(sanitizeTerminalText(c.RPID), 28),
				truncate(sanitizeTerminalText(account), 30),
				credIDPrefix(c.ID),
				c.Level,
				c.SignCount,
				c.CreatedAt.Local().Format("2006-01-02 15:04"))
			zero(c.PrivateKey)
		}
		return nil

	default:
		return fmt.Errorf("unknown credential kind %q", kind)
	}
}

func (s *credentialService) getRecord(kind vaultKind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	if opts.outputPath != "" {
		if _, err := validateOutputPath(opts.outputPath, opts.vaultPath); err != nil {
			return err
		}
	}

	v, err := s.openExistingVault(kind, opts.vaultPath, opts.passFD)
	if err != nil {
		return err
	}
	defer v.close()

	var payload []byte
	switch kind {
	case kindPassword:
		rec, err := v.getPassword(opts.selector)
		if err != nil {
			return err
		}
		defer zero(rec.Password)

		if rec.Level >= levelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Retrieve password %q", sanitizeTerminalText(rec.Name))); err != nil {
				return err
			}
		}
		if rec.Level == levelTPMPAMPhrase {
			entryPass, err := s.readEntryPassphrase(opts.entryPassFD, false, rec.Name)
			if err != nil {
				return err
			}
			defer zero(entryPass)
			unwrapped, err := unsealEntrySecret(kindPassword, rec.Name, entryPass, rec.LockedSecret)
			if err != nil {
				return err
			}
			rec.Password = unwrapped
			defer zero(unwrapped)
		}

		if opts.jsonOut {
			payload, err = marshalPasswordExport(rec)
			if err != nil {
				return err
			}
		} else {
			payload = append([]byte(nil), rec.Password...)
		}

	case kindPasskey:
		creds := v.list()
		matches := matchPasskeys(creds, opts.selector)
		if len(matches) == 0 {
			return fmt.Errorf("no passkey matches %q", opts.selector)
		}
		if len(matches) > 1 {
			fmt.Fprintf(s.stderr, "Selector %q matched %d passkeys:\n", sanitizeTerminalText(opts.selector), len(matches))
			for _, c := range matches {
				fmt.Fprintf(s.stderr, "  %s  %s  %s\n",
					sanitizeTerminalText(c.RPID), sanitizeTerminalText(c.UserName), hex.EncodeToString(c.ID))
			}
			return fmt.Errorf("ambiguous selector %q; specify a full credential ID or unique prefix", opts.selector)
		}
		cred := matches[0]
		defer zero(cred.PrivateKey)

		if cred.Level >= levelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Export passkey for %s", sanitizeTerminalText(cred.RPID))); err != nil {
				return err
			}
		}
		if cred.Level == levelTPMPAMPhrase {
			entryPass, err := s.readEntryPassphrase(opts.entryPassFD, false, cred.RPID)
			if err != nil {
				return err
			}
			defer zero(entryPass)
			unwrapped, err := unsealEntrySecret(kindPasskey, passkeyEntryIdentity(cred.ID), entryPass, cred.LockedSecret)
			if err != nil {
				return err
			}
			cred.PrivateKey = unwrapped
			defer zero(unwrapped)
		}
		payload, err = marshalPasskeyExport(cred)
		if err != nil {
			return err
		}

	default:
		return fmt.Errorf("unknown credential kind %q", kind)
	}
	defer zero(payload)

	if opts.outputPath != "" {
		if err := writePrivateNewFile(opts.outputPath, payload, opts.vaultPath); err != nil {
			return err
		}
		s.diagf("wrote %s record to %s (mode 0600)", kind, opts.outputPath)
		return nil
	}
	_, err = s.stdout.Write(payload)
	return err
}

func (s *credentialService) deleteRecords(kind vaultKind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)

	v, err := s.openExistingVault(kind, opts.vaultPath, opts.passFD)
	if err != nil {
		return err
	}
	defer v.close()

	switch kind {
	case kindPassword:
		entries, err := v.listPasswords()
		if err != nil {
			return err
		}
		var doomed []passwordRecord
		var maxLvl uint8
		for _, e := range entries {
			if e.Name == opts.selector {
				doomed = append(doomed, e)
				if e.Level > maxLvl {
					maxLvl = e.Level
				}
			}
		}
		if len(doomed) == 0 {
			return fmt.Errorf("no password matches %q", opts.selector)
		}
		if maxLvl >= levelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Delete password %q", sanitizeTerminalText(opts.selector))); err != nil {
				return err
			}
		}
		fmt.Fprintf(s.stderr, "About to delete %d password(s):\n", len(doomed))
		for _, e := range doomed {
			fmt.Fprintf(s.stderr, "  %s  %s  (level %d)\n", sanitizeTerminalText(e.Name), sanitizeTerminalText(e.Username), e.Level)
		}
		if !opts.yes {
			if err := s.confirmDelete(opts.selector, false); err != nil {
				return err
			}
		}
		targetNames := map[string]bool{}
		for _, e := range doomed {
			targetNames[e.Name] = true
		}
		gone, err := v.removePasswords(func(r passwordRecord) bool { return targetNames[r.Name] })
		if err != nil {
			return err
		}
		s.diagf("deleted %d password(s), %d remaining", len(gone), v.count())
		return nil

	case kindPasskey:
		creds := v.list()
		doomed := matchPasskeys(creds, opts.selector)
		if len(doomed) == 0 {
			return fmt.Errorf("no passkey matches %q", opts.selector)
		}
		if len(doomed) > 1 && !opts.all {
			fmt.Fprintf(s.stderr, "Selector %q matched %d passkeys:\n", sanitizeTerminalText(opts.selector), len(doomed))
			for _, c := range doomed {
				fmt.Fprintf(s.stderr, "  %s  %s  %s\n",
					sanitizeTerminalText(c.RPID), sanitizeTerminalText(c.UserName), credIDPrefix(c.ID))
			}
			return fmt.Errorf("selector %q matched %d passkeys; narrow the selector or pass --all", opts.selector, len(doomed))
		}
		var maxLvl uint8
		for _, c := range doomed {
			if c.Level > maxLvl {
				maxLvl = c.Level
			}
		}
		if maxLvl >= levelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Delete passkey %q", sanitizeTerminalText(opts.selector))); err != nil {
				return err
			}
		}
		fmt.Fprintf(s.stderr, "About to delete %d passkey(s):\n", len(doomed))
		for _, c := range doomed {
			fmt.Fprintf(s.stderr, "  %s  %s  %s  (level %d, used %d time(s))\n",
				sanitizeTerminalText(c.RPID), sanitizeTerminalText(c.UserName), credIDPrefix(c.ID), c.Level, c.SignCount)
		}
		if !opts.yes {
			if err := s.confirmDelete(opts.selector, true); err != nil {
				return err
			}
		}
		targetIDs := map[string]bool{}
		for _, c := range doomed {
			targetIDs[hex.EncodeToString(c.ID)] = true
		}
		gone, err := v.remove(func(c storedCredential) bool { return targetIDs[hex.EncodeToString(c.ID)] })
		if err != nil {
			return err
		}
		s.diagf("deleted %d passkey(s), %d remaining", len(gone), v.count())
		return nil

	default:
		return fmt.Errorf("unknown credential kind %q", kind)
	}
}

func (s *credentialService) confirmDelete(selector string, caseInsensitive bool) error {
	typed, err := s.prompter.readLinePrompt(fmt.Sprintf("This cannot be undone. Type %q to confirm: ", sanitizeTerminalText(selector)))
	if err != nil {
		return err
	}
	match := typed == selector
	if caseInsensitive {
		match = strings.EqualFold(typed, selector)
	}
	if !match {
		return fmt.Errorf("confirmation did not match (wanted %q, got %q), nothing was deleted", selector, typed)
	}
	return nil
}

func (s *credentialService) rekeyVault(kind vaultKind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	newMode, err := parseUnlockMode(opts.selector)
	if err != nil {
		return err
	}
	canonical, err := canonicalVaultPath(opts.vaultPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(canonical); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s vault does not exist at %s", kind, canonical)
	} else if err != nil {
		return err
	}
	if opts.backupPath != "" {
		if _, err := validateOutputPath(opts.backupPath, canonical); err != nil {
			return err
		}
	}
	if newMode.needsTPM() {
		if err := tpmAvailable(); err != nil {
			return err
		}
	}

	v, err := s.openExistingVault(kind, canonical, opts.passFD)
	if err != nil {
		return err
	}
	defer v.close()

	if v.maxLevel() >= levelTPMPAM {
		if err := s.requireAuth(fmt.Sprintf("Rekey %s vault to %s", kind, newMode)); err != nil {
			return err
		}
	}

	var newPass []byte
	if newMode.needsPassphrase() {
		newPass, err = s.readPassphrase(opts.newPassFD, true, "new ")
		if err != nil {
			return err
		}
		defer zero(newPass)
	}

	var backupWritten string
	err = v.withExclusiveTx(func() error {
		plain, err := v.marshalPayloadLocked()
		if err != nil {
			return err
		}
		defer zero(plain)

		newVaultBytes, newTPMBlob, newKey, newSalt, err := sealNewVaultMaterial(newMode, newPass, plain)
		if err != nil {
			return err
		}
		defer zero(newKey)

		stagedCheck, err := openTypedVaultFromBytes(canonical, kind, newVaultBytes, newTPMBlob, newPass)
		if err != nil {
			return fmt.Errorf("staged rekey verification failed: %w", err)
		}
		stagedMatch := v.equalRecordsLocked(stagedCheck)
		stagedCheck.close()
		if !stagedMatch {
			return errors.New("staged rekey verification detected record mismatch")
		}

		backupWritten, err = writeBackupFromLiveLocked(canonical, kind, opts.backupPath)
		if err != nil {
			return fmt.Errorf("creating pre-rekey recovery backup: %w", err)
		}

		if err := commitVaultPair(canonical, newVaultBytes, newTPMBlob); err != nil {
			return fmt.Errorf("committing rekeyed vault (recovery backup at %s): %w", backupWritten, err)
		}

		liveCheck, err := openTypedVaultLocked(canonical, kind, newPass)
		if err != nil {
			return fmt.Errorf("verifying committed rekeyed vault (restore from %s): %w", backupWritten, err)
		}
		liveMatch := v.equalRecordsLocked(liveCheck)
		liveCheck.close()
		if !liveMatch {
			return fmt.Errorf("committed rekeyed vault record mismatch (restore from %s)", backupWritten)
		}

		v.clearKeyLocked()
		v.key = append([]byte(nil), newKey...)
		v.salt = newSalt
		v.mode = newMode
		v.upgradedFromV1 = false
		return nil
	})
	if err != nil {
		return err
	}

	s.diagf("backed up previous %s vault to %s", kind, backupWritten)
	s.diagf("rekeyed %s vault to %s (%d record(s) verified)", kind, newMode, v.count())
	return nil
}

func (s *credentialService) backupVaultBytes(kind vaultKind, opts credentialCmdOpts) ([]byte, unlockMode, error) {
	s.harden(opts.mlock)
	canonical, err := canonicalVaultPath(opts.vaultPath)
	if err != nil {
		return nil, 0, err
	}
	if _, err := os.Stat(canonical); errors.Is(err, os.ErrNotExist) {
		return nil, 0, fmt.Errorf("%s vault does not exist at %s", kind, canonical)
	} else if err != nil {
		return nil, 0, err
	}

	v, err := s.openExistingVault(kind, canonical, opts.passFD)
	if err != nil {
		return nil, 0, err
	}
	defer v.close()

	if v.maxLevel() >= levelTPMPAM {
		if err := s.requireAuth(fmt.Sprintf("Back up %s vault", kind)); err != nil {
			return nil, 0, err
		}
	}

	var (
		bundleBytes []byte
		mode        unlockMode
	)
	err = v.withExclusiveTx(func() error {
		vaultBytes, rErr := os.ReadFile(canonical)
		if rErr != nil {
			return fmt.Errorf("reading live vault for backup: %w", rErr)
		}
		m, hErr := parseVaultHeaderBytes(vaultBytes)
		if hErr != nil {
			return hErr
		}
		mode = m
		var tpmBlob []byte
		if mode.needsTPM() {
			tpmBlob, rErr = os.ReadFile(tpmBlobPath(canonical))
			if rErr != nil {
				return fmt.Errorf("reading TPM blob for backup: %w", rErr)
			}
		}
		bundleBytes, rErr = buildVaultBackupBytes(kind, mode, vaultBytes, tpmBlob)
		return rErr
	})
	return bundleBytes, mode, err
}

func (s *credentialService) backupVault(kind vaultKind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	canonical, err := canonicalVaultPath(opts.vaultPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(canonical); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s vault does not exist at %s", kind, canonical)
	} else if err != nil {
		return err
	}
	if _, err := validateOutputPath(opts.outputPath, canonical); err != nil {
		return err
	}

	bundleBytes, mode, err := s.backupVaultBytes(kind, opts)
	if err != nil {
		return err
	}
	if err := writePrivateNewFile(opts.outputPath, bundleBytes, canonical); err != nil {
		return err
	}
	s.diagf("wrote encrypted %s backup to %s (mode 0600)", kind, opts.outputPath)
	if mode.needsTPM() {
		s.diagf("note: this backup is bound to this machine's TPM and will not decrypt on a different computer")
	}
	return nil
}

func (s *credentialService) restoreVault(kind vaultKind, opts credentialCmdOpts) error {
	raw, err := readRegularFileLimited(opts.inputPath, maxBackupBytes, true)
	if err != nil {
		return err
	}
	_, err = s.restoreVaultFromBytes(kind, opts, raw)
	return err
}

func (s *credentialService) restoreVaultFromBytes(kind vaultKind, opts credentialCmdOpts, raw []byte) (string, error) {
	s.harden(opts.mlock)
	canonical, err := canonicalVaultPath(opts.vaultPath)
	if err != nil {
		return "", err
	}
	bundle, err := parseVaultBackupBytes(raw, kind)
	if err != nil {
		return "", err
	}
	if opts.backupPath != "" {
		if _, err := validateOutputPath(opts.backupPath, canonical); err != nil {
			return "", err
		}
	}
	destExists := false
	if _, err := os.Stat(canonical); err == nil {
		if !opts.replace {
			return "", fmt.Errorf("destination %s vault already exists at %s (pass --replace to overwrite after backup)", kind, canonical)
		}
		destExists = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	if bundle.Mode.needsTPM() {
		if err := tpmAvailable(); err != nil {
			return "", err
		}
	}
	var pass []byte
	if bundle.Mode.needsPassphrase() {
		pass, err = s.readPassphrase(opts.passFD, false, "")
		if err != nil {
			return "", err
		}
		defer zero(pass)
	}

	// Prove the backup decrypts and matches expected kind before modifying destination.
	verified, err := openTypedVaultFromBytes(canonical, kind, bundle.VaultBytes, bundle.TPMBlob, pass)
	if err != nil {
		return "", fmt.Errorf("backup verification failed: %w", err)
	}
	defer verified.close()

	if destExists || verified.maxLevelLocked() >= levelTPMPAM {
		if err := s.requireAuth(fmt.Sprintf("Restore %s vault from backup", kind)); err != nil {
			return "", err
		}
	}

	lock, err := acquireVaultLock(canonical)
	if err != nil {
		return "", err
	}
	defer lock.release()

	if err := recoverVaultTx(canonical); err != nil {
		return "", err
	}
	var prevBackup string
	if _, err := os.Stat(canonical); err == nil {
		if !opts.replace {
			return "", fmt.Errorf("destination %s vault already exists at %s (pass --replace to overwrite)", kind, canonical)
		}
		prevBackup, err = writeBackupFromLiveLocked(canonical, kind, opts.backupPath)
		if err != nil {
			return "", fmt.Errorf("backing up existing destination before restore: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	if err := commitVaultPair(canonical, bundle.VaultBytes, bundle.TPMBlob); err != nil {
		return "", fmt.Errorf("committing restored vault: %w", err)
	}

	liveCheck, err := openTypedVaultLocked(canonical, kind, pass)
	if err != nil {
		return "", fmt.Errorf("restored vault failed reopening verification: %w", err)
	}
	equal := verified.equalRecordsLocked(liveCheck)
	liveCheck.close()
	if !equal {
		return "", errors.New("restored vault verification detected record mismatch")
	}

	if prevBackup != "" {
		s.diagf("backed up previous %s vault to %s", kind, prevBackup)
	}
	s.diagf("restored %s vault to %s (unlock: %s)", kind, canonical, bundle.Mode)
	return prevBackup, nil
}

func writeJSONOutput(w io.Writer, v any) error {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(out, '\n'))
	return err
}
