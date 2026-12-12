package cmd

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/termworks/besa/src/pkg/agevault"
	"github.com/termworks/besa/src/pkg/auth"
	"github.com/termworks/besa/src/pkg/harden"
	"github.com/termworks/besa/src/pkg/tpm"
	"github.com/termworks/besa/src/pkg/ui"
	"github.com/termworks/besa/src/pkg/vault"
)

const maxPassphraseBytes = 4096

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
		harden.Zero(first)
		return nil, fmt.Errorf("input must be at least %d characters", minLen)
	}
	if !confirm {
		return first, nil
	}
	fmt.Fprint(p.out, "Confirm: ")
	second, err := term.ReadPassword(int(in.Fd()))
	fmt.Fprintln(p.out)
	if err != nil {
		harden.Zero(first)
		return nil, err
	}
	defer harden.Zero(second)
	if !bytes.Equal(first, second) {
		harden.Zero(first)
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
	verifier      auth.Verifier
	openAuth      func() (auth.Verifier, error)
	fdOpener      func(fd int) (io.ReadCloser, bool, error)
	clipboardFn   func([]byte) error
	editorFn      func([]byte) ([]byte, bool, error)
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
	svc.openAuth = func() (auth.Verifier, error) {
		return auth.NewPolkitVerifierForProcess(uint32(os.Getpid()), uint32(os.Geteuid()), nil), nil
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
	harden.Process(mlock, nil)
}

func (s *credentialService) requireAuth(reason string) error {
	if s.useTTYAgent {
		stopAgent := auth.StartTTYPolkitAgent()
		defer stopAgent()
	}
	v := s.verifier
	if v == nil {
		if s.openAuth == nil {
			return fmt.Errorf("authentication denied: %w", auth.ErrPolkitUnavailable)
		}
		var err error
		v, err = s.openAuth()
		if err != nil {
			return fmt.Errorf("authentication required and verifier is unavailable: %w", err)
		}
	}
	ok, err := v.Verify(reason)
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
		harden.Zero(line)
		return nil, fmt.Errorf("reading %s from fd %d: %w", label, fd, err)
	}
	return line, nil
}

func readBoundedLine(r io.Reader, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		br := bufio.NewReader(r)
		out, err := br.ReadBytes('\n')
		out = bytes.TrimSuffix(out, []byte{'\n'})
		out = bytes.TrimRight(out, "\r")
		if err != nil && !errors.Is(err, io.EOF) {
			return out, err
		}
		return out, nil
	}
	var out []byte
	buf := make([]byte, 1)
	for {
		n, err := r.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				break
			}
			if len(out) >= maxBytes {
				harden.Zero(out)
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
		return s.prompter.readSecret(fmt.Sprintf("Choose level-2 passphrase for %s: ", ui.SanitizeTerminalText(label)), true, 8)
	}
	return s.prompter.readSecret(fmt.Sprintf("Level-2 passphrase for %s: ", ui.SanitizeTerminalText(label)), false, 1)
}

func (s *credentialService) readInputBytes(inputPath string, maxBytes int64) ([]byte, error) {
	if inputPath == "-" {
		if maxBytes <= 0 {
			raw, err := io.ReadAll(s.stdin)
			if err != nil {
				return nil, fmt.Errorf("reading stdin: %w", err)
			}
			return raw, nil
		}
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
	return vault.ReadRegularFileLimited(inputPath, maxBytes, true)
}

func (s *credentialService) openExistingVault(kind vault.Kind, vaultPath string, passFD int) (*vault.Vault, error) {
	return s.openExistingVaultWithOpts(kind, credentialCmdOpts{vaultPath: vaultPath, passFD: passFD})
}

func (s *credentialService) openExistingVaultWithOpts(kind vault.Kind, opts credentialCmdOpts) (*vault.Vault, error) {
	canonical, err := vault.CanonicalPath(opts.vaultPath)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(canonical); errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s vault does not exist at %s (run `besa %s init` first)", kind, canonical, kind)
	} else if err != nil {
		return nil, err
	}

	mode, err := vault.ReadHeader(canonical)
	if err != nil {
		return nil, err
	}
	if mode == vault.ModeAge {
		extraIDs, _ := s.loadAgeIdentities(opts, false)
		return vault.OpenAge(canonical, kind, extraIDs)
	}
	if mode.NeedsTPM() {
		if err := tpm.Available(); err != nil {
			return nil, err
		}
	}
	var pass []byte
	if mode.NeedsPassphrase() {
		pass, err = s.readPassphrase(opts.passFD, false, "")
		if err != nil {
			return nil, err
		}
		defer harden.Zero(pass)
	}
	return vault.OpenTyped(canonical, kind, pass)
}

func (s *credentialService) initVault(kind vault.Kind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	mode, err := vault.ParseUnlockMode(opts.unlock)
	if err != nil {
		return err
	}
	canonical, err := vault.CanonicalPath(opts.vaultPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(canonical); err == nil {
		return fmt.Errorf("%s vault already exists at %s", kind, canonical)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if mode == vault.ModeAge {
		pcrs, err := parsePCRSpecs(opts.pcrs)
		if err != nil {
			return err
		}
		extraRecs, err := parseRecipientFlags(opts.recipients, opts.role)
		if err != nil {
			return err
		}
		v, err := vault.CreateAge(canonical, kind, vault.AgeCreateOptions{
			ExtraRecipients: extraRecs,
			PCRs:            pcrs,
			HostLabel:       opts.label,
			SkipTPM:         opts.noTPM,
		})
		if err != nil {
			return err
		}
		recs, _ := v.Recipients()
		v.Close()
		var all []string
		for _, r := range recs {
			all = append(all, r.Recipient)
		}
		s.diagf("created %s vault at %s (unlock: age, %d recipient(s))", kind, canonical, len(recs))
		if allPQ, classical := agevault.AuditPostQuantum(all); allPQ {
			s.diagf("post-quantum status: 100%% PQ (ML-KEM-768 + X25519)")
		} else if len(classical) > 0 {
			s.diagf("WARNING: %d classical recipient(s) mixed in: %s", len(classical), strings.Join(classical, ", "))
		}
		return nil
	}

	if mode.NeedsTPM() {
		if err := tpm.Available(); err != nil {
			return err
		}
	}
	var pass []byte
	if mode.NeedsPassphrase() {
		pass, err = s.readPassphrase(opts.passFD, true, "")
		if err != nil {
			return err
		}
		defer harden.Zero(pass)
	}

	v, err := vault.CreateTyped(canonical, kind, mode, pass)
	if err != nil {
		return err
	}
	v.Close()
	s.diagf("created %s vault at %s (unlock: %s)", kind, canonical, mode)
	return nil
}

func (s *credentialService) addRecord(kind vault.Kind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	switch kind {
	case vault.KindPassword:
		return s.addPasswordRecord(opts)
	case vault.KindPasskey:
		return s.addPasskeyRecord(opts)
	default:
		return fmt.Errorf("unknown credential kind %q", kind)
	}
}

func (s *credentialService) addPasswordRecord(opts credentialCmdOpts) error {
	var rec vault.PasswordRecord
	if opts.inputPath != "" {
		raw, err := s.readInputBytes(opts.inputPath, 0)
		if err != nil {
			return err
		}
		defer harden.Zero(raw)
		rec, err = vault.UnmarshalPasswordExport(raw)
		if err != nil {
			return err
		}
		defer harden.Zero(rec.Password)
	} else {
		normName, err := vault.NormalizePath(opts.selector)
		if err != nil {
			return err
		}
		if err := vault.ValidateTextField("username", opts.username, vault.MaxFieldBytes, true); err != nil {
			return err
		}
		if err := vault.ValidateTextField("url", opts.url, vault.MaxFieldBytes, true); err != nil {
			return err
		}
		rec = vault.PasswordRecord{
			Name:     normName,
			Username: opts.username,
			URL:      opts.url,
		}
	}
	if opts.levelSet {
		rec.Level = opts.level
	}

	v, err := s.openExistingVaultWithOpts(vault.KindPassword, opts)
	if err != nil {
		return err
	}
	defer v.Close()

	if existing, findErr := v.GetPassword(rec.Name); findErr == nil {
		if !opts.replace {
			return fmt.Errorf("password %q already exists (use --replace to overwrite)", rec.Name)
		}
		if existing.Level >= vault.LevelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Replace level-%d password %q", existing.Level, ui.SanitizeTerminalText(rec.Name))); err != nil {
				return err
			}
		}
	}

	if opts.inputPath == "" {
		var pw []byte
		switch {
		case opts.filePath != "":
			pw, err = s.readInputBytes(opts.filePath, 0)
		case opts.multiline:
			pw, err = s.readInputBytes("-", 0)
			if err == nil {
				pw = normalizeEditorSecret(pw)
			}
		case opts.passwordFD >= 0:
			pw, err = s.readSecretFD(opts.passwordFD, 0, "password")
		default:
			pw, err = s.prompter.readSecret(fmt.Sprintf("Password for %s: ", ui.SanitizeTerminalText(rec.Name)), true, 1)
		}
		if err != nil {
			return err
		}
		defer harden.Zero(pw)
		rec.Password = pw
		if opts.filePath != "" || opts.multiline {
			savedUser, savedURL := rec.Username, rec.URL
			vault.SyncMetadataFromBody(&rec)
			if savedUser != "" {
				rec.Username = savedUser
			}
			if savedURL != "" {
				rec.URL = savedURL
			}
		}
	}

	plainCopy := append([]byte(nil), rec.Password...)
	defer harden.Zero(plainCopy)
	ep, err := s.sealPasswordByLevel(v, &rec, plainCopy, opts, nil)
	if len(ep) > 0 {
		defer harden.Zero(ep)
	}
	if err != nil {
		return err
	}

	if err := v.AddPassword(rec, opts.replace); err != nil {
		return err
	}
	s.diagf("stored password %q (level %d)", ui.SanitizeTerminalText(rec.Name), rec.Level)
	return nil
}

func (s *credentialService) addPasskeyRecord(opts credentialCmdOpts) error {
	raw, err := s.readInputBytes(opts.inputPath, vault.MaxRecordFileBytes)
	if err != nil {
		return err
	}
	defer harden.Zero(raw)

	cred, err := vault.UnmarshalPasskeyExport(raw)
	if err != nil {
		return err
	}
	defer harden.Zero(cred.PrivateKey)
	if opts.levelSet {
		cred.Level = opts.level
	}

	v, err := s.openExistingVaultWithOpts(vault.KindPasskey, opts)
	if err != nil {
		return err
	}
	defer v.Close()

	if opts.replace {
		for _, c := range v.List() {
			if bytes.Equal(c.ID, cred.ID) || (c.RPID == cred.RPID && bytes.Equal(c.UserID, cred.UserID)) {
				if c.Level >= vault.LevelTPMPAM {
					if err := s.requireAuth(fmt.Sprintf("Replace level-%d passkey for %s", c.Level, ui.SanitizeTerminalText(c.RPID))); err != nil {
						return err
					}
					break
				}
			}
		}
	}

	plainKey := append([]byte(nil), cred.PrivateKey...)
	defer harden.Zero(plainKey)
	ep, err := s.sealPasskeyByLevel(v, &cred, plainKey, opts, nil)
	if len(ep) > 0 {
		defer harden.Zero(ep)
	}
	if err != nil {
		return err
	}

	if err := v.ImportPasskey(cred, opts.replace); err != nil {
		return err
	}
	s.diagf("imported passkey for %s (%s, level %d)", ui.SanitizeTerminalText(cred.RPID), vault.CredIDPrefix(cred.ID), cred.Level)
	return nil
}

func (s *credentialService) listRecords(kind vault.Kind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	prefix, err := vault.NormalizePrefix(opts.selector)
	if err != nil {
		return err
	}

	v, err := s.openExistingVaultWithOpts(kind, opts)
	if err != nil {
		return err
	}
	defer v.Close()

	switch kind {
	case vault.KindPassword:
		allEntries, err := v.ListPasswords()
		if err != nil {
			return err
		}
		var entries []vault.PasswordRecord
		for _, e := range allEntries {
			if vault.PathMatchesPrefix(e.Name, prefix) {
				entries = append(entries, e)
			} else {
				harden.Zero(e.Password)
			}
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
		if opts.jsonOut {
			meta := make([]vault.PasswordMetadata, len(entries))
			for i, e := range entries {
				meta[i] = vault.ToPasswordMetadata(e)
				harden.Zero(e.Password)
			}
			return writeJSONOutput(s.stdout, meta)
		}
		if len(entries) == 0 {
			if prefix != "" {
				fmt.Fprintf(s.stderr, "No passwords under %q.\n", ui.SanitizeTerminalText(prefix))
			} else {
				fmt.Fprintln(s.stderr, "The password vault is empty.")
			}
			return nil
		}
		if opts.table {
			nameW := 28
			for _, e := range entries {
				if n := utf8.RuneCountInString(ui.SanitizeTerminalText(e.Name)); n > nameW {
					nameW = n
				}
			}
			fmt.Fprintf(s.stdout, "%-*s  %-22s  %-5s  %-28s  %s\n", nameW, "NAME", "USERNAME", "LEVEL", "URL", "UPDATED")
			for _, e := range entries {
				fmt.Fprintf(s.stdout, "%-*s  %-22s  %-5d  %-28s  %s\n",
					nameW,
					ui.SanitizeTerminalText(e.Name),
					ui.Truncate(ui.SanitizeTerminalText(e.Username), 22),
					e.Level,
					ui.Truncate(ui.SanitizeTerminalText(e.URL), 28),
					e.UpdatedAt.Local().Format("2006-01-02 15:04"))
				harden.Zero(e.Password)
			}
			return nil
		}
		treeItems := make([]treeEntry, len(entries))
		for i, e := range entries {
			suffix := ""
			if e.Level > 0 {
				suffix = fmt.Sprintf("[L%d]", e.Level)
			}
			treeItems[i] = treeEntry{Path: e.Name, Suffix: suffix}
			harden.Zero(e.Password)
		}
		writeTree(s.stdout, treeItems)
		return nil

	case vault.KindPasskey:
		allCreds := v.List()
		var creds []vault.StoredCredential
		for _, c := range allCreds {
			disp := vault.PasskeyDisplayPath(c)
			if prefix == "" ||
				vault.PathMatchesPrefix(strings.ToLower(disp), strings.ToLower(prefix)) ||
				vault.PathMatchesPrefix(strings.ToLower(c.RPID), strings.ToLower(prefix)) {
				creds = append(creds, c)
			} else {
				harden.Zero(c.PrivateKey)
			}
		}
		sort.Slice(creds, func(i, j int) bool {
			return vault.PasskeyDisplayPath(creds[i]) < vault.PasskeyDisplayPath(creds[j])
		})
		if opts.jsonOut {
			meta := make([]vault.PasskeyMetadata, len(creds))
			for i, c := range creds {
				meta[i] = vault.ToPasskeyMetadata(c)
				harden.Zero(c.PrivateKey)
			}
			return writeJSONOutput(s.stdout, meta)
		}
		if len(creds) == 0 {
			if prefix != "" {
				fmt.Fprintf(s.stderr, "No passkeys under %q.\n", ui.SanitizeTerminalText(prefix))
			} else {
				fmt.Fprintln(s.stderr, "The passkey vault is empty.")
			}
			return nil
		}
		if opts.table {
			rpidW, acctW := 28, 30
			for _, c := range creds {
				if n := utf8.RuneCountInString(ui.SanitizeTerminalText(c.RPID)); n > rpidW {
					rpidW = n
				}
				account := c.UserName
				if account == "" {
					account = c.UserDisplay
				}
				if n := utf8.RuneCountInString(ui.SanitizeTerminalText(account)); n > acctW {
					acctW = n
				}
			}
			fmt.Fprintf(s.stdout, "%-*s  %-*s  %-16s  %-5s  %5s  %s\n", rpidW, "SITE", acctW, "ACCOUNT", "CREDENTIAL", "LEVEL", "USES", "CREATED")
			for _, c := range creds {
				account := c.UserName
				if account == "" {
					account = c.UserDisplay
				}
				fmt.Fprintf(s.stdout, "%-*s  %-*s  %-16s  %-5d  %5d  %s\n",
					rpidW, ui.SanitizeTerminalText(c.RPID),
					acctW, ui.SanitizeTerminalText(account),
					vault.CredIDPrefix(c.ID),
					c.Level,
					c.SignCount,
					c.CreatedAt.Local().Format("2006-01-02 15:04"))
				harden.Zero(c.PrivateKey)
			}
			return nil
		}
		treeItems := make([]treeEntry, len(creds))
		for i, c := range creds {
			usesLabel := fmt.Sprintf("%d uses", c.SignCount)
			if c.SignCount == 1 {
				usesLabel = "1 use"
			}
			suffix := fmt.Sprintf("(%s, %s)", vault.CredIDPrefix(c.ID), usesLabel)
			if c.Level > 0 {
				suffix = fmt.Sprintf("(%s, L%d, %s)", vault.CredIDPrefix(c.ID), c.Level, usesLabel)
			}
			treeItems[i] = treeEntry{Path: vault.PasskeyDisplayPath(c), Suffix: suffix}
			harden.Zero(c.PrivateKey)
		}
		writeTree(s.stdout, treeItems)
		return nil

	default:
		return fmt.Errorf("unknown credential kind %q", kind)
	}
}

func (s *credentialService) getRecord(kind vault.Kind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	if opts.outputPath != "" {
		if _, err := vault.ValidateOutputPath(opts.outputPath, opts.vaultPath); err != nil {
			return err
		}
	}

	v, err := s.openExistingVaultWithOpts(kind, opts)
	if err != nil {
		return err
	}
	defer v.Close()

	var payload []byte
	switch kind {
	case vault.KindPassword:
		normName, err := vault.NormalizePath(opts.selector)
		if err != nil {
			return err
		}
		rec, err := v.GetPassword(normName)
		if err != nil {
			return err
		}
		defer harden.Zero(rec.Password)

		if rec.Level >= vault.LevelTPMPAM && rec.Level < vault.LevelYubiKey {
			if err := s.requireAuth(fmt.Sprintf("Retrieve password %q", ui.SanitizeTerminalText(rec.Name))); err != nil {
				return err
			}
		}
		unwrapped, ep, err := s.unsealPasswordByLevel(v, &rec, opts)
		if len(ep) > 0 {
			defer harden.Zero(ep)
		}
		if err != nil {
			return err
		}
		rec.Password = unwrapped
		defer harden.Zero(unwrapped)

		switch {
		case opts.jsonOut:
			payload, err = vault.MarshalPasswordExport(rec)
			if err != nil {
				return err
			}
		case opts.field != "":
			val, ok := extractRecordField(rec, opts.field)
			if !ok {
				return fmt.Errorf("field %q not found in %q", opts.field, rec.Name)
			}
			payload = []byte(val)
		case opts.full:
			payload = append([]byte(nil), rec.Password...)
		default:
			payload = append([]byte(nil), vault.FirstLine(rec.Password)...)
		}

	case vault.KindPasskey:
		creds := v.List()
		matches := vault.MatchPasskeys(creds, opts.selector)
		if len(matches) == 0 {
			return fmt.Errorf("no passkey matches %q", opts.selector)
		}
		if len(matches) > 1 {
			fmt.Fprintf(s.stderr, "Selector %q matched %d passkeys:\n", ui.SanitizeTerminalText(opts.selector), len(matches))
			for _, c := range matches {
				fmt.Fprintf(s.stderr, "  %s  %s  %s\n",
					ui.SanitizeTerminalText(c.RPID), ui.SanitizeTerminalText(c.UserName), hex.EncodeToString(c.ID))
			}
			return fmt.Errorf("ambiguous selector %q; specify a full credential ID or unique prefix", opts.selector)
		}
		cred := matches[0]
		defer harden.Zero(cred.PrivateKey)

		if cred.Level >= vault.LevelTPMPAM && cred.Level < vault.LevelYubiKey {
			if err := s.requireAuth(fmt.Sprintf("Export passkey for %s", ui.SanitizeTerminalText(cred.RPID))); err != nil {
				return err
			}
		}
		unwrapped, ep, err := s.unsealPasskeyByLevel(v, &cred, opts)
		if len(ep) > 0 {
			defer harden.Zero(ep)
		}
		if err != nil {
			return err
		}
		cred.PrivateKey = unwrapped
		defer harden.Zero(unwrapped)
		payload, err = vault.MarshalPasskeyExport(cred)
		if err != nil {
			return err
		}

	default:
		return fmt.Errorf("unknown credential kind %q", kind)
	}
	defer harden.Zero(payload)

	if opts.clip {
		if err := s.copyClipboard(payload); err != nil {
			return err
		}
		s.diagf("copied %q to clipboard (clears in %ds)", ui.SanitizeTerminalText(opts.selector), int(clipboardClearDelay.Seconds()))
		return nil
	}
	if opts.outputPath != "" {
		if err := vault.WritePrivateNewFile(opts.outputPath, payload, opts.vaultPath); err != nil {
			return err
		}
		s.diagf("wrote %s record to %s (mode 0600)", kind, opts.outputPath)
		return nil
	}
	_, err = s.stdout.Write(payload)
	return err
}

func (s *credentialService) deleteRecords(kind vault.Kind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)

	v, err := s.openExistingVaultWithOpts(kind, opts)
	if err != nil {
		return err
	}
	defer v.Close()

	switch kind {
	case vault.KindPassword:
		normSel, err := vault.NormalizePath(opts.selector)
		if err != nil {
			return err
		}
		entries, err := v.ListPasswords()
		if err != nil {
			return err
		}
		var doomed []vault.PasswordRecord
		var folderMatches []vault.PasswordRecord
		var maxLvl uint8
		for _, e := range entries {
			if e.Name == normSel {
				doomed = append(doomed, e)
				if e.Level > maxLvl {
					maxLvl = e.Level
				}
			} else if vault.PathMatchesPrefix(e.Name, normSel) {
				folderMatches = append(folderMatches, e)
			}
		}
		if len(doomed) == 0 && len(folderMatches) > 0 {
			if !opts.all {
				return fmt.Errorf("folder %q contains %d password(s); pass --all to delete them", normSel, len(folderMatches))
			}
			doomed = folderMatches
			for _, e := range doomed {
				if e.Level > maxLvl {
					maxLvl = e.Level
				}
			}
		}
		if len(doomed) == 0 {
			return fmt.Errorf("no password matches %q", normSel)
		}
		if maxLvl >= vault.LevelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Delete password %q", ui.SanitizeTerminalText(normSel))); err != nil {
				return err
			}
		}
		fmt.Fprintf(s.stderr, "About to delete %d password(s):\n", len(doomed))
		for _, e := range doomed {
			fmt.Fprintf(s.stderr, "  %s  %s  (level %d)\n", ui.SanitizeTerminalText(e.Name), ui.SanitizeTerminalText(e.Username), e.Level)
		}
		if !opts.yes {
			if err := s.confirmDelete(normSel, false); err != nil {
				return err
			}
		}
		targetNames := map[string]bool{}
		for _, e := range doomed {
			targetNames[e.Name] = true
		}
		gone, err := v.RemovePasswords(func(r vault.PasswordRecord) bool { return targetNames[r.Name] })
		if err != nil {
			return err
		}
		s.diagf("deleted %d password(s), %d remaining", len(gone), v.Count())
		return nil

	case vault.KindPasskey:
		creds := v.List()
		doomed := vault.MatchPasskeys(creds, opts.selector)
		if len(doomed) == 0 {
			return fmt.Errorf("no passkey matches %q", opts.selector)
		}
		if len(doomed) > 1 && !opts.all {
			fmt.Fprintf(s.stderr, "Selector %q matched %d passkeys:\n", ui.SanitizeTerminalText(opts.selector), len(doomed))
			for _, c := range doomed {
				fmt.Fprintf(s.stderr, "  %s  %s  %s\n",
					ui.SanitizeTerminalText(c.RPID), ui.SanitizeTerminalText(c.UserName), vault.CredIDPrefix(c.ID))
			}
			return fmt.Errorf("selector %q matched %d passkeys; narrow the selector or pass --all", opts.selector, len(doomed))
		}
		var maxLvl uint8
		for _, c := range doomed {
			if c.Level > maxLvl {
				maxLvl = c.Level
			}
		}
		if maxLvl >= vault.LevelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Delete passkey %q", ui.SanitizeTerminalText(opts.selector))); err != nil {
				return err
			}
		}
		fmt.Fprintf(s.stderr, "About to delete %d passkey(s):\n", len(doomed))
		for _, c := range doomed {
			fmt.Fprintf(s.stderr, "  %s  %s  %s  (level %d, used %d time(s))\n",
				ui.SanitizeTerminalText(c.RPID), ui.SanitizeTerminalText(c.UserName), vault.CredIDPrefix(c.ID), c.Level, c.SignCount)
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
		gone, err := v.Remove(func(c vault.StoredCredential) bool { return targetIDs[hex.EncodeToString(c.ID)] })
		if err != nil {
			return err
		}
		s.diagf("deleted %d passkey(s), %d remaining", len(gone), v.Count())
		return nil

	default:
		return fmt.Errorf("unknown credential kind %q", kind)
	}
}

func (s *credentialService) confirmDelete(selector string, caseInsensitive bool) error {
	typed, err := s.prompter.readLinePrompt(fmt.Sprintf("This cannot be undone. Type %q to confirm: ", ui.SanitizeTerminalText(selector)))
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

func (s *credentialService) rekeyVault(kind vault.Kind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	newMode, err := vault.ParseUnlockMode(opts.selector)
	if err != nil {
		return err
	}
	canonical, err := vault.CanonicalPath(opts.vaultPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(canonical); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s vault does not exist at %s", kind, canonical)
	} else if err != nil {
		return err
	}
	if opts.backupPath != "" {
		if _, err := vault.ValidateOutputPath(opts.backupPath, canonical); err != nil {
			return err
		}
	}
	if newMode.NeedsTPM() {
		if err := tpm.Available(); err != nil {
			return err
		}
	}

	v, err := s.openExistingVaultWithOpts(kind, opts)
	if err != nil {
		return err
	}
	defer v.Close()

	if v.MaxLevel() >= vault.LevelTPMPAM {
		if err := s.requireAuth(fmt.Sprintf("Rekey %s vault to %s", kind, newMode)); err != nil {
			return err
		}
	}

	if newMode == vault.ModeAge {
		pcrs, err := parsePCRSpecs(opts.pcrs)
		if err != nil {
			return err
		}
		extraRecs, err := parseRecipientFlags(opts.recipients, opts.role)
		if err != nil {
			return err
		}
		backupWritten, err := v.RekeyToAge(vault.AgeCreateOptions{
			ExtraRecipients: extraRecs,
			PCRs:            pcrs,
			HostLabel:       opts.label,
			SkipTPM:         opts.noTPM,
		}, opts.backupPath)
		if err != nil {
			return err
		}
		if backupWritten != "" {
			s.diagf("backed up previous %s vault to %s", kind, backupWritten)
		}
		s.diagf("rekeyed %s vault to age (%d record(s) verified)", kind, v.Count())
		return nil
	}

	var newPass []byte
	if newMode.NeedsPassphrase() {
		newPass, err = s.readPassphrase(opts.newPassFD, true, "new ")
		if err != nil {
			return err
		}
		defer harden.Zero(newPass)
	}

	backupWritten, err := v.RekeyWithBackup(newMode, newPass, opts.backupPath)
	if err != nil {
		return err
	}

	s.diagf("backed up previous %s vault to %s", kind, backupWritten)
	s.diagf("rekeyed %s vault to %s (%d record(s) verified)", kind, newMode, v.Count())
	return nil
}

func (s *credentialService) backupVaultBytes(kind vault.Kind, opts credentialCmdOpts) ([]byte, vault.UnlockMode, error) {
	s.harden(opts.mlock)
	canonical, err := vault.CanonicalPath(opts.vaultPath)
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
	defer v.Close()

	if v.MaxLevel() >= vault.LevelTPMPAM {
		if err := s.requireAuth(fmt.Sprintf("Back up %s vault", kind)); err != nil {
			return nil, 0, err
		}
	}

	return v.SnapshotBackupBytes()
}

func (s *credentialService) backupVault(kind vault.Kind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	canonical, err := vault.CanonicalPath(opts.vaultPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(canonical); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s vault does not exist at %s", kind, canonical)
	} else if err != nil {
		return err
	}
	if _, err := vault.ValidateOutputPath(opts.outputPath, canonical); err != nil {
		return err
	}

	bundleBytes, mode, err := s.backupVaultBytes(kind, opts)
	if err != nil {
		return err
	}
	if err := vault.WritePrivateNewFile(opts.outputPath, bundleBytes, canonical); err != nil {
		return err
	}
	s.diagf("wrote encrypted %s backup to %s (mode 0600)", kind, opts.outputPath)
	if mode.NeedsTPM() {
		s.diagf("note: this backup is bound to this machine's TPM and will not decrypt on a different computer")
	}
	return nil
}

func (s *credentialService) restoreVault(kind vault.Kind, opts credentialCmdOpts) error {
	raw, err := vault.ReadRegularFileLimited(opts.inputPath, 0, true)
	if err != nil {
		return err
	}
	_, err = s.restoreVaultFromBytes(kind, opts, raw)
	return err
}

func (s *credentialService) restoreVaultFromBytes(kind vault.Kind, opts credentialCmdOpts, raw []byte) (string, error) {
	s.harden(opts.mlock)
	canonical, err := vault.CanonicalPath(opts.vaultPath)
	if err != nil {
		return "", err
	}
	bundle, err := vault.ParseBackupBytes(raw, kind)
	if err != nil {
		return "", err
	}
	if opts.backupPath != "" {
		if _, err := vault.ValidateOutputPath(opts.backupPath, canonical); err != nil {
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

	if bundle.Mode.NeedsTPM() {
		if err := tpm.Available(); err != nil {
			return "", err
		}
	}
	var pass []byte
	if bundle.Mode.NeedsPassphrase() {
		pass, err = s.readPassphrase(opts.passFD, false, "")
		if err != nil {
			return "", err
		}
		defer harden.Zero(pass)
	}

	verified, err := vault.OpenTypedFromBytes(canonical, kind, bundle.VaultBytes, bundle.TPMBlob, pass)
	if err != nil {
		return "", fmt.Errorf("backup verification failed: %w", err)
	}
	defer verified.Close()

	if destExists || verified.MaxLevelInMemory() >= vault.LevelTPMPAM {
		if err := s.requireAuth(fmt.Sprintf("Restore %s vault from backup", kind)); err != nil {
			return "", err
		}
	}

	lock, err := vault.AcquireLock(canonical)
	if err != nil {
		return "", err
	}
	defer lock.Release()

	if err := vault.RecoverTx(canonical); err != nil {
		return "", err
	}
	var prevBackup string
	if _, err := os.Stat(canonical); err == nil {
		if !opts.replace {
			return "", fmt.Errorf("destination %s vault already exists at %s (pass --replace to overwrite)", kind, canonical)
		}
		prevBackup, err = vault.WriteBackupFromLiveLocked(canonical, kind, opts.backupPath)
		if err != nil {
			return "", fmt.Errorf("backing up existing destination before restore: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	if err := vault.CommitPair(canonical, bundle.VaultBytes, bundle.TPMBlob); err != nil {
		return "", fmt.Errorf("committing restored vault: %w", err)
	}

	liveCheck, err := vault.OpenTypedLocked(canonical, kind, pass)
	if err != nil {
		return "", fmt.Errorf("restored vault failed reopening verification: %w", err)
	}
	equal := verified.EqualRecords(liveCheck)
	liveCheck.Close()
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
