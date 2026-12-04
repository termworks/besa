package cmd

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/termworks/secy/src/pkg/harden"
	"github.com/termworks/secy/src/pkg/ui"
	"github.com/termworks/secy/src/pkg/vault"
)

const clipboardClearDelay = 45 * time.Second

func (s *credentialService) copyClipboard(secret []byte) error {
	if s.clipboardFn != nil {
		return s.clipboardFn(append([]byte(nil), secret...))
	}
	return copyToSystemClipboard(secret, clipboardClearDelay)
}

func copyToSystemClipboard(secret []byte, clearAfter time.Duration) error {
	var copyCmd *exec.Cmd
	var clearShell string

	if os.Getenv("WAYLAND_DISPLAY") != "" {
		if path, err := exec.LookPath("wl-copy"); err == nil {
			copyCmd = exec.Command(path)
			clearShell = fmt.Sprintf("sleep %d; %s --clear >/dev/null 2>&1", int(clearAfter.Seconds()), path)
		}
	}
	if copyCmd == nil {
		if path, err := exec.LookPath("xclip"); err == nil {
			copyCmd = exec.Command(path, "-selection", "clipboard")
			clearShell = fmt.Sprintf("sleep %d; %s -selection clipboard </dev/null >/dev/null 2>&1", int(clearAfter.Seconds()), path)
		} else if path, err := exec.LookPath("xsel"); err == nil {
			copyCmd = exec.Command(path, "--clipboard", "--input")
			clearShell = fmt.Sprintf("sleep %d; %s --clipboard --clear >/dev/null 2>&1", int(clearAfter.Seconds()), path)
		}
	}
	if copyCmd == nil {
		return errors.New("no clipboard tool found (install wl-clipboard, xclip, or xsel)")
	}

	copyCmd.Stdin = bytes.NewReader(secret)
	if out, err := copyCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("copying to clipboard: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	if clearAfter > 0 && clearShell != "" {
		clearCmd := exec.Command("sh", "-c", clearShell)
		clearCmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		_ = clearCmd.Start()
	}
	return nil
}

func (s *credentialService) runEditor(initial []byte) ([]byte, bool, error) {
	if s.editorFn != nil {
		return s.editorFn(append([]byte(nil), initial...))
	}
	return openSecretInEditor(initial)
}

func openSecretInEditor(initial []byte) ([]byte, bool, error) {
	baseDir := "/dev/shm"
	if fi, err := os.Stat(baseDir); err != nil || !fi.IsDir() {
		baseDir = os.TempDir()
	}
	tmpDir, err := os.MkdirTemp(baseDir, "secy-edit-*")
	if err != nil {
		return nil, false, fmt.Errorf("creating secure temp directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)

	tmpPath := filepath.Join(tmpDir, "secret")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("creating temp secret file: %w", err)
	}
	if _, err := f.Write(initial); err != nil {
		_ = f.Close()
		wipeFile(tmpPath)
		return nil, false, fmt.Errorf("writing temp secret file: %w", err)
	}
	if err := f.Close(); err != nil {
		wipeFile(tmpPath)
		return nil, false, err
	}
	defer wipeFile(tmpPath)

	editor := strings.TrimSpace(os.Getenv("VISUAL"))
	if editor == "" {
		editor = strings.TrimSpace(os.Getenv("EDITOR"))
	}
	if editor == "" {
		editor = "vi"
	}
	parts := strings.Fields(editor)
	cmd := exec.Command(parts[0], append(parts[1:], tmpPath)...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, false, fmt.Errorf("editor %q failed: %w", parts[0], err)
	}

	edited, err := vault.ReadRegularFileLimited(tmpPath, vault.MaxPasswordBytes, true)
	if err != nil {
		return nil, false, fmt.Errorf("reading edited secret: %w", err)
	}
	return edited, !bytes.Equal(edited, initial), nil
}

func wipeFile(path string) {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		_ = os.Remove(path)
		return
	}
	if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
		if fi.Size() > 0 {
			zeros := make([]byte, fi.Size())
			_, _ = f.WriteAt(zeros, 0)
			_ = f.Sync()
		}
		_ = f.Close()
	}
	_ = os.Remove(path)
}

func extractRecordField(rec vault.PasswordRecord, field string) (string, bool) {
	if v, ok := vault.ExtractDocumentField(rec.Password, field); ok {
		return v, true
	}
	switch strings.ToLower(strings.TrimSpace(field)) {
	case "username", "user", "login":
		if rec.Username != "" {
			return rec.Username, true
		}
	case "url":
		if rec.URL != "" {
			return rec.URL, true
		}
	}
	for k, v := range rec.Attributes {
		if strings.EqualFold(k, field) {
			return v, true
		}
	}
	return "", false
}

func normalizeEditorSecret(edited []byte) []byte {
	trimmed := bytes.TrimSuffix(edited, []byte{'\n'})
	trimmed = bytes.TrimSuffix(trimmed, []byte{'\r'})
	return trimmed
}

func resolveDestinationPath(src, rawDst string) (string, error) {
	trailingSlash := strings.HasSuffix(strings.TrimSpace(rawDst), "/")
	dst, err := vault.NormalizePath(rawDst)
	if err != nil {
		return "", err
	}
	if trailingSlash {
		base := src
		if idx := strings.LastIndexByte(src, '/'); idx >= 0 {
			base = src[idx+1:]
		}
		return vault.NormalizePath(dst + "/" + base)
	}
	return dst, nil
}

func (s *credentialService) showPassword(opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	name, err := vault.NormalizePath(opts.selector)
	if err != nil {
		return err
	}
	if opts.outputPath != "" {
		if _, err := vault.ValidateOutputPath(opts.outputPath, opts.vaultPath); err != nil {
			return err
		}
	}

	v, err := s.openExistingVault(vault.KindPassword, opts.vaultPath, opts.passFD)
	if err != nil {
		return err
	}
	defer v.Close()

	rec, err := v.GetPassword(name)
	if err != nil {
		return err
	}
	defer harden.Zero(rec.Password)

	if rec.Level >= vault.LevelTPMPAM {
		if err := s.requireAuth(fmt.Sprintf("Retrieve password %q", ui.SanitizeTerminalText(rec.Name))); err != nil {
			return err
		}
	}
	if rec.Level == vault.LevelTPMPAMPhrase {
		entryPass, err := s.readEntryPassphrase(opts.entryPassFD, false, rec.Name)
		if err != nil {
			return err
		}
		defer harden.Zero(entryPass)
		unwrapped, err := vault.UnsealEntrySecret(vault.KindPassword, rec.Name, entryPass, rec.LockedSecret)
		if err != nil {
			return err
		}
		rec.Password = unwrapped
		defer harden.Zero(unwrapped)
	}

	var payload []byte
	switch {
	case opts.field != "":
		val, ok := extractRecordField(rec, opts.field)
		if !ok {
			return fmt.Errorf("field %q not found in %q", opts.field, rec.Name)
		}
		payload = []byte(val)
	case opts.only:
		payload = append([]byte(nil), vault.FirstLine(rec.Password)...)
	default:
		payload = vault.RenderRecordDocument(rec)
		if len(payload) > 0 && payload[len(payload)-1] != '\n' {
			payload = append(payload, '\n')
		}
	}
	defer harden.Zero(payload)

	if opts.clip {
		clipData := payload
		if !opts.only && opts.field == "" {
			clipData = vault.FirstLine(rec.Password)
		}
		if err := s.copyClipboard(clipData); err != nil {
			return err
		}
		s.diagf("copied %q to clipboard (clears in %ds)", ui.SanitizeTerminalText(rec.Name), int(clipboardClearDelay.Seconds()))
		return nil
	}
	if opts.outputPath != "" {
		if err := vault.WritePrivateNewFile(opts.outputPath, payload, opts.vaultPath); err != nil {
			return err
		}
		s.diagf("wrote password record to %s (mode 0600)", opts.outputPath)
		return nil
	}
	_, err = s.stdout.Write(payload)
	return err
}

func (s *credentialService) editPassword(opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	name, err := vault.NormalizePath(opts.selector)
	if err != nil {
		return err
	}

	v, err := s.openExistingVault(vault.KindPassword, opts.vaultPath, opts.passFD)
	if err != nil {
		return err
	}
	defer v.Close()

	var (
		rec       vault.PasswordRecord
		exists    bool
		entryPass []byte
	)
	if existing, gErr := v.GetPassword(name); gErr == nil {
		exists = true
		rec = existing
		defer harden.Zero(rec.Password)
		if rec.Level >= vault.LevelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Edit password %q", ui.SanitizeTerminalText(rec.Name))); err != nil {
				return err
			}
		}
		if rec.Level == vault.LevelTPMPAMPhrase {
			ep, err := s.readEntryPassphrase(opts.entryPassFD, false, rec.Name)
			if err != nil {
				return err
			}
			entryPass = ep
			defer harden.Zero(entryPass)
			unwrapped, err := vault.UnsealEntrySecret(vault.KindPassword, rec.Name, entryPass, rec.LockedSecret)
			if err != nil {
				return err
			}
			rec.Password = unwrapped
			defer harden.Zero(unwrapped)
		}
	} else {
		rec = vault.PasswordRecord{
			Name:  name,
			Level: opts.level,
		}
		if !opts.levelSet {
			rec.Level = vault.LevelTPMOnly
		}
	}

	var initial []byte
	if exists {
		initial = vault.RenderRecordDocument(rec)
		if len(initial) > 0 && initial[len(initial)-1] != '\n' {
			initial = append(initial, '\n')
		}
	}
	defer harden.Zero(initial)

	edited, changed, err := s.runEditor(initial)
	if err != nil {
		return err
	}
	defer harden.Zero(edited)

	if !changed {
		s.diagf("unchanged: %q", ui.SanitizeTerminalText(name))
		return nil
	}
	clean := normalizeEditorSecret(edited)
	if len(clean) == 0 {
		return errors.New("aborted: empty secret")
	}

	rec.Password = append([]byte(nil), clean...)
	rec.LockedSecret = nil
	vault.SyncMetadataFromBody(&rec)

	if rec.Level == vault.LevelTPMPAMPhrase {
		if len(entryPass) == 0 {
			ep, err := s.readEntryPassphrase(opts.entryPassFD, true, rec.Name)
			if err != nil {
				return err
			}
			entryPass = ep
			defer harden.Zero(entryPass)
		}
		locked, err := vault.SealEntrySecret(vault.KindPassword, rec.Name, entryPass, rec.Password)
		if err != nil {
			return err
		}
		harden.Zero(rec.Password)
		rec.Password = nil
		rec.LockedSecret = locked
	}

	if err := v.AddPassword(rec, exists); err != nil {
		return err
	}
	s.diagf("saved password %q (level %d)", ui.SanitizeTerminalText(rec.Name), rec.Level)
	return nil
}

func (s *credentialService) generatePassword(opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	name, err := vault.NormalizePath(opts.selector)
	if err != nil {
		return err
	}

	v, err := s.openExistingVault(vault.KindPassword, opts.vaultPath, opts.passFD)
	if err != nil {
		return err
	}
	defer v.Close()

	var (
		rec       vault.PasswordRecord
		exists    bool
		entryPass []byte
	)
	if existing, gErr := v.GetPassword(name); gErr == nil {
		if !opts.replace {
			return fmt.Errorf("password %q already exists (use --replace to overwrite)", name)
		}
		exists = true
		rec = existing
		defer harden.Zero(rec.Password)
		if rec.Level >= vault.LevelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Replace password %q", ui.SanitizeTerminalText(rec.Name))); err != nil {
				return err
			}
		}
		if rec.Level == vault.LevelTPMPAMPhrase {
			ep, err := s.readEntryPassphrase(opts.entryPassFD, false, rec.Name)
			if err != nil {
				return err
			}
			entryPass = ep
			defer harden.Zero(entryPass)
			unwrapped, err := vault.UnsealEntrySecret(vault.KindPassword, rec.Name, entryPass, rec.LockedSecret)
			if err != nil {
				return err
			}
			rec.Password = unwrapped
			defer harden.Zero(unwrapped)
		}
	} else {
		rec = vault.PasswordRecord{
			Name:     name,
			Username: opts.username,
			URL:      opts.url,
			Level:    opts.level,
		}
	}
	if opts.levelSet {
		rec.Level = opts.level
	}

	pw, err := vault.GeneratePassword(opts.genLength, !opts.noSymbols)
	if err != nil {
		return err
	}
	defer harden.Zero(pw)

	if exists && len(rec.Password) > 0 {
		rec.Password = vault.ReplaceFirstLine(rec.Password, pw)
	} else {
		rec.Password = append([]byte(nil), pw...)
	}
	rec.LockedSecret = nil

	if rec.Level == vault.LevelTPMPAMPhrase {
		if len(entryPass) == 0 {
			ep, err := s.readEntryPassphrase(opts.entryPassFD, true, rec.Name)
			if err != nil {
				return err
			}
			entryPass = ep
			defer harden.Zero(entryPass)
		}
		locked, err := vault.SealEntrySecret(vault.KindPassword, rec.Name, entryPass, rec.Password)
		if err != nil {
			return err
		}
		harden.Zero(rec.Password)
		rec.Password = nil
		rec.LockedSecret = locked
	}

	if err := v.AddPassword(rec, exists); err != nil {
		return err
	}
	if opts.clip {
		if err := s.copyClipboard(pw); err != nil {
			return err
		}
		s.diagf("generated password %q (level %d) and copied to clipboard (clears in %ds)",
			ui.SanitizeTerminalText(rec.Name), rec.Level, int(clipboardClearDelay.Seconds()))
		return nil
	}
	s.diagf("generated password %q (level %d)", ui.SanitizeTerminalText(rec.Name), rec.Level)
	_, err = s.stdout.Write(pw)
	return err
}

func (s *credentialService) copyPassword(opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	src, err := vault.NormalizePath(opts.selector)
	if err != nil {
		return err
	}
	dst, err := resolveDestinationPath(src, opts.target)
	if err != nil {
		return err
	}
	if src == dst {
		return errors.New("source and destination are identical")
	}

	v, err := s.openExistingVault(vault.KindPassword, opts.vaultPath, opts.passFD)
	if err != nil {
		return err
	}
	defer v.Close()

	rec, err := v.GetPassword(src)
	if err != nil {
		return err
	}
	defer harden.Zero(rec.Password)

	if rec.Level >= vault.LevelTPMPAM {
		if err := s.requireAuth(fmt.Sprintf("Copy password %q to %q", ui.SanitizeTerminalText(src), ui.SanitizeTerminalText(dst))); err != nil {
			return err
		}
	}
	if existing, gErr := v.GetPassword(dst); gErr == nil {
		harden.Zero(existing.Password)
		if !opts.replace {
			return fmt.Errorf("password %q already exists (use --replace to overwrite)", dst)
		}
		if existing.Level >= vault.LevelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Replace password %q", ui.SanitizeTerminalText(dst))); err != nil {
				return err
			}
		}
	}

	cp := rec
	cp.Name = dst
	cp.CreatedAt = time.Time{}
	cp.UpdatedAt = time.Time{}

	if cp.Level == vault.LevelTPMPAMPhrase {
		ep, err := s.readEntryPassphrase(opts.entryPassFD, false, src)
		if err != nil {
			return err
		}
		defer harden.Zero(ep)
		plain, err := vault.UnsealEntrySecret(vault.KindPassword, src, ep, rec.LockedSecret)
		if err != nil {
			return err
		}
		defer harden.Zero(plain)
		locked, err := vault.SealEntrySecret(vault.KindPassword, dst, ep, plain)
		if err != nil {
			return err
		}
		cp.Password = nil
		cp.LockedSecret = locked
	}

	if err := v.AddPassword(cp, opts.replace); err != nil {
		return err
	}
	s.diagf("copied %q -> %q", ui.SanitizeTerminalText(src), ui.SanitizeTerminalText(dst))
	return nil
}

func (s *credentialService) moveRecords(kind vault.Kind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)

	v, err := s.openExistingVault(kind, opts.vaultPath, opts.passFD)
	if err != nil {
		return err
	}
	defer v.Close()

	switch kind {
	case vault.KindPassword:
		src, err := vault.NormalizePath(opts.selector)
		if err != nil {
			return err
		}

		if rec, gErr := v.GetPassword(src); gErr == nil {
			defer harden.Zero(rec.Password)
			dst, err := resolveDestinationPath(src, opts.target)
			if err != nil {
				return err
			}
			if src == dst {
				return errors.New("source and destination are identical")
			}
			if rec.Level >= vault.LevelTPMPAM {
				if err := s.requireAuth(fmt.Sprintf("Move password %q to %q", ui.SanitizeTerminalText(src), ui.SanitizeTerminalText(dst))); err != nil {
					return err
				}
			}
			if existing, dErr := v.GetPassword(dst); dErr == nil {
				harden.Zero(existing.Password)
				if !opts.replace {
					return fmt.Errorf("password %q already exists (use --replace to overwrite)", dst)
				}
				if existing.Level >= vault.LevelTPMPAM {
					if err := s.requireAuth(fmt.Sprintf("Replace password %q", ui.SanitizeTerminalText(dst))); err != nil {
						return err
					}
				}
			}

			moved := rec
			moved.Name = dst
			if moved.Level == vault.LevelTPMPAMPhrase {
				ep, err := s.readEntryPassphrase(opts.entryPassFD, false, src)
				if err != nil {
					return err
				}
				defer harden.Zero(ep)
				plain, err := vault.UnsealEntrySecret(vault.KindPassword, src, ep, rec.LockedSecret)
				if err != nil {
					return err
				}
				defer harden.Zero(plain)
				locked, err := vault.SealEntrySecret(vault.KindPassword, dst, ep, plain)
				if err != nil {
					return err
				}
				moved.Password = nil
				moved.LockedSecret = locked
			}

			if err := v.AddPassword(moved, opts.replace); err != nil {
				return err
			}
			if _, err := v.RemovePasswords(func(r vault.PasswordRecord) bool { return r.Name == src }); err != nil {
				return err
			}
			s.diagf("moved %q -> %q", ui.SanitizeTerminalText(src), ui.SanitizeTerminalText(dst))
			return nil
		}

		dstPrefix, err := vault.NormalizePath(opts.target)
		if err != nil {
			return err
		}
		entries, err := v.ListPasswords()
		if err != nil {
			return err
		}
		var maxLvl uint8
		var count int
		for _, e := range entries {
			harden.Zero(e.Password)
			if vault.PathMatchesPrefix(e.Name, src) {
				count++
				if e.Level > maxLvl {
					maxLvl = e.Level
				}
			}
		}
		if count == 0 {
			return fmt.Errorf("no password matches %q", src)
		}
		if maxLvl >= vault.LevelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Move %d password(s) under %q to %q", count, ui.SanitizeTerminalText(src), ui.SanitizeTerminalText(dstPrefix))); err != nil {
				return err
			}
		}
		n, err := v.MovePasswordFolder(src, dstPrefix, opts.replace)
		if err != nil {
			return err
		}
		s.diagf("moved %d password(s): %q -> %q", n, ui.SanitizeTerminalText(src), ui.SanitizeTerminalText(dstPrefix))
		return nil

	case vault.KindPasskey:
		matches := vault.MatchPasskeys(v.List(), opts.selector)
		if len(matches) == 0 {
			return fmt.Errorf("no passkey matches %q", opts.selector)
		}
		if len(matches) > 1 {
			fmt.Fprintf(s.stderr, "Selector %q matched %d passkeys:\n", ui.SanitizeTerminalText(opts.selector), len(matches))
			for _, c := range matches {
				fmt.Fprintf(s.stderr, "  %s  %s\n", ui.SanitizeTerminalText(vault.PasskeyDisplayPath(c)), hex.EncodeToString(c.ID))
			}
			return fmt.Errorf("ambiguous selector %q; specify a full credential ID, unique prefix, or path", opts.selector)
		}
		cred := matches[0]
		defer harden.Zero(cred.PrivateKey)

		rawGroup := strings.TrimSpace(opts.target)
		if rawGroup == "-" || rawGroup == "/" {
			rawGroup = ""
		}
		group, err := vault.NormalizePrefix(rawGroup)
		if err != nil {
			return err
		}
		if cred.Level >= vault.LevelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Move passkey %s to group %q", ui.SanitizeTerminalText(cred.RPID), ui.SanitizeTerminalText(group))); err != nil {
				return err
			}
		}
		updated, err := v.UpdatePasskey(cred.ID, func(c *vault.StoredCredential) error {
			c.Group = group
			return nil
		})
		if err != nil {
			return err
		}
		harden.Zero(updated.PrivateKey)
		s.diagf("moved passkey -> %s", ui.SanitizeTerminalText(vault.PasskeyDisplayPath(updated)))
		return nil

	default:
		return fmt.Errorf("unknown credential kind %q", kind)
	}
}

func (s *credentialService) findRecords(kind vault.Kind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	needle := strings.ToLower(strings.TrimSpace(opts.selector))
	if needle == "" {
		return errors.New("search query must not be empty")
	}

	v, err := s.openExistingVault(kind, opts.vaultPath, opts.passFD)
	if err != nil {
		return err
	}
	defer v.Close()

	switch kind {
	case vault.KindPassword:
		entries, err := v.ListPasswords()
		if err != nil {
			return err
		}
		var matched []vault.PasswordMetadata
		for _, e := range entries {
			harden.Zero(e.Password)
			if strings.Contains(strings.ToLower(e.Name), needle) ||
				strings.Contains(strings.ToLower(e.Username), needle) ||
				strings.Contains(strings.ToLower(e.URL), needle) {
				matched = append(matched, vault.ToPasswordMetadata(e))
			}
		}
		sort.Slice(matched, func(i, j int) bool { return matched[i].Name < matched[j].Name })
		if opts.jsonOut {
			if matched == nil {
				matched = []vault.PasswordMetadata{}
			}
			return writeJSONOutput(s.stdout, matched)
		}
		if len(matched) == 0 {
			fmt.Fprintf(s.stderr, "No passwords matching %q.\n", ui.SanitizeTerminalText(opts.selector))
			return nil
		}
		for _, m := range matched {
			fmt.Fprintln(s.stdout, ui.SanitizeTerminalText(m.Name))
		}
		return nil

	case vault.KindPasskey:
		creds := v.List()
		var matched []vault.PasskeyMetadata
		var paths []string
		for _, c := range creds {
			harden.Zero(c.PrivateKey)
			disp := vault.PasskeyDisplayPath(c)
			if strings.Contains(strings.ToLower(disp), needle) ||
				strings.Contains(strings.ToLower(c.RPID), needle) ||
				strings.Contains(strings.ToLower(c.UserName), needle) ||
				strings.Contains(strings.ToLower(c.UserDisplay), needle) ||
				strings.Contains(strings.ToLower(c.Group), needle) ||
				strings.Contains(hex.EncodeToString(c.ID), needle) {
				matched = append(matched, vault.ToPasskeyMetadata(c))
				paths = append(paths, disp)
			}
		}
		if opts.jsonOut {
			if matched == nil {
				matched = []vault.PasskeyMetadata{}
			}
			return writeJSONOutput(s.stdout, matched)
		}
		if len(matched) == 0 {
			fmt.Fprintf(s.stderr, "No passkeys matching %q.\n", ui.SanitizeTerminalText(opts.selector))
			return nil
		}
		sort.Strings(paths)
		for _, p := range paths {
			fmt.Fprintln(s.stdout, ui.SanitizeTerminalText(p))
		}
		return nil

	default:
		return fmt.Errorf("unknown credential kind %q", kind)
	}
}

func (s *credentialService) setRecordLevel(kind vault.Kind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	targetLevel, err := vault.ParseSecurityLevel(opts.target)
	if err != nil {
		return err
	}

	v, err := s.openExistingVault(kind, opts.vaultPath, opts.passFD)
	if err != nil {
		return err
	}
	defer v.Close()

	switch kind {
	case vault.KindPassword:
		name, err := vault.NormalizePath(opts.selector)
		if err != nil {
			return err
		}
		rec, err := v.GetPassword(name)
		if err != nil {
			return err
		}
		defer harden.Zero(rec.Password)
		if rec.Level == targetLevel {
			s.diagf("password %q is already at level %d", ui.SanitizeTerminalText(rec.Name), targetLevel)
			return nil
		}
		if rec.Level >= vault.LevelTPMPAM || targetLevel >= vault.LevelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Change level of password %q (%d -> %d)", ui.SanitizeTerminalText(rec.Name), rec.Level, targetLevel)); err != nil {
				return err
			}
		}

		plain := rec.Password
		if rec.Level == vault.LevelTPMPAMPhrase {
			ep, err := s.readEntryPassphrase(opts.entryPassFD, false, rec.Name)
			if err != nil {
				return err
			}
			defer harden.Zero(ep)
			unwrapped, err := vault.UnsealEntrySecret(vault.KindPassword, rec.Name, ep, rec.LockedSecret)
			if err != nil {
				return err
			}
			defer harden.Zero(unwrapped)
			plain = unwrapped
		}

		var newLocked []byte
		if targetLevel == vault.LevelTPMPAMPhrase {
			ep, err := s.readEntryPassphrase(opts.entryPassFD, true, rec.Name)
			if err != nil {
				return err
			}
			defer harden.Zero(ep)
			locked, err := vault.SealEntrySecret(vault.KindPassword, rec.Name, ep, plain)
			if err != nil {
				return err
			}
			newLocked = locked
		}

		if _, err := v.UpdatePassword(name, func(r *vault.PasswordRecord) error {
			r.Level = targetLevel
			if targetLevel == vault.LevelTPMPAMPhrase {
				r.Password = nil
				r.LockedSecret = newLocked
			} else {
				r.Password = append([]byte(nil), plain...)
				r.LockedSecret = nil
			}
			return nil
		}); err != nil {
			return err
		}
		s.diagf("updated password %q level: %d -> %d", ui.SanitizeTerminalText(rec.Name), rec.Level, targetLevel)
		return nil

	case vault.KindPasskey:
		matches := vault.MatchPasskeys(v.List(), opts.selector)
		if len(matches) == 0 {
			return fmt.Errorf("no passkey matches %q", opts.selector)
		}
		if len(matches) > 1 {
			fmt.Fprintf(s.stderr, "Selector %q matched %d passkeys:\n", ui.SanitizeTerminalText(opts.selector), len(matches))
			for _, c := range matches {
				fmt.Fprintf(s.stderr, "  %s  %s\n", ui.SanitizeTerminalText(vault.PasskeyDisplayPath(c)), hex.EncodeToString(c.ID))
			}
			return fmt.Errorf("ambiguous selector %q; specify a full credential ID, unique prefix, or path", opts.selector)
		}
		cred := matches[0]
		defer harden.Zero(cred.PrivateKey)
		if cred.Level == targetLevel {
			s.diagf("passkey %s is already at level %d", ui.SanitizeTerminalText(vault.PasskeyDisplayPath(cred)), targetLevel)
			return nil
		}
		if cred.Level >= vault.LevelTPMPAM || targetLevel >= vault.LevelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Change level of passkey %s (%d -> %d)", ui.SanitizeTerminalText(cred.RPID), cred.Level, targetLevel)); err != nil {
				return err
			}
		}

		plainKey := cred.PrivateKey
		if cred.Level == vault.LevelTPMPAMPhrase {
			ep, err := s.readEntryPassphrase(opts.entryPassFD, false, cred.RPID)
			if err != nil {
				return err
			}
			defer harden.Zero(ep)
			unwrapped, err := vault.UnsealEntrySecret(vault.KindPasskey, vault.PasskeyEntryIdentity(cred.ID), ep, cred.LockedSecret)
			if err != nil {
				return err
			}
			defer harden.Zero(unwrapped)
			plainKey = unwrapped
		}

		var newLocked []byte
		if targetLevel == vault.LevelTPMPAMPhrase {
			ep, err := s.readEntryPassphrase(opts.entryPassFD, true, cred.RPID)
			if err != nil {
				return err
			}
			defer harden.Zero(ep)
			locked, err := vault.SealEntrySecret(vault.KindPasskey, vault.PasskeyEntryIdentity(cred.ID), ep, plainKey)
			if err != nil {
				return err
			}
			newLocked = locked
		}

		if _, err := v.UpdatePasskey(cred.ID, func(c *vault.StoredCredential) error {
			c.Level = targetLevel
			if targetLevel == vault.LevelTPMPAMPhrase {
				c.PrivateKey = nil
				c.LockedSecret = newLocked
			} else {
				c.PrivateKey = append([]byte(nil), plainKey...)
				c.LockedSecret = nil
			}
			return nil
		}); err != nil {
			return err
		}
		s.diagf("updated passkey %s level: %d -> %d", ui.SanitizeTerminalText(vault.PasskeyDisplayPath(cred)), cred.Level, targetLevel)
		return nil

	default:
		return fmt.Errorf("unknown credential kind %q", kind)
	}
}
