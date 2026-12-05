package cmd

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/termworks/besa/src/pkg/agevault"
	"github.com/termworks/besa/src/pkg/harden"
	"github.com/termworks/besa/src/pkg/ui"
	"github.com/termworks/besa/src/pkg/vault"
)

func (s *credentialService) loadAgeIdentities(opts credentialCmdOpts, required bool) ([]age.Identity, error) {
	if len(opts.identityBytes) > 0 {
		return agevault.ParseIdentitiesBytes(opts.identityBytes)
	}
	if opts.identityPath != "" {
		return agevault.ParseIdentitiesFile(opts.identityPath)
	}
	def := agevault.DefaultIdentityPath()
	if _, err := os.Stat(def); err == nil {
		return agevault.ParseIdentitiesFile(def)
	}
	if required {
		return nil, fmt.Errorf("age/YubiKey identity required (pass --identity FILE, set BESA_AGE_IDENTITY, or create %s)", def)
	}
	return nil, nil
}

func parsePCRSpecs(specs []string) ([]int, error) {
	var out []int
	for _, spec := range specs {
		for _, tok := range strings.Split(spec, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			n, err := strconv.Atoi(tok)
			if err != nil || n < 0 || n > 23 {
				return nil, fmt.Errorf("invalid PCR index %q (want 0..23)", tok)
			}
			out = append(out, n)
		}
	}
	return out, nil
}

func shortRecipient(s string) string {
	if len(s) <= 44 {
		return s
	}
	return s[:24] + "..." + s[len(s)-12:]
}

func parseRecipientFlags(raws []string, defaultRole string) ([]vault.RecipientRecord, error) {
	if defaultRole == "" {
		defaultRole = agevault.RoleYubiKey
	}
	now := time.Now().UTC()
	out := make([]vault.RecipientRecord, 0, len(raws))
	for i, raw := range raws {
		s := strings.TrimSpace(raw)
		label := ""
		rec := s
		if eq := strings.IndexByte(s, '='); eq > 0 && !strings.HasPrefix(s, "age1") && !strings.HasPrefix(s, "ssh-") {
			label = strings.TrimSpace(s[:eq])
			rec = strings.TrimSpace(s[eq+1:])
		}
		if _, _, err := agevault.ParseRecipient(rec); err != nil {
			return nil, err
		}
		if label == "" {
			if len(raws) == 1 {
				label = defaultRole
			} else {
				label = fmt.Sprintf("%s-%d", defaultRole, i+1)
			}
		}
		out = append(out, vault.RecipientRecord{
			Label:     label,
			Role:      defaultRole,
			Recipient: rec,
			AddedAt:   now,
		})
	}
	return out, nil
}

func (s *credentialService) sealPasswordByLevel(v *vault.Vault, rec *vault.PasswordRecord, plain []byte, opts credentialCmdOpts, entryPass []byte) ([]byte, error) {
	switch rec.Level {
	case vault.LevelTPMOnly:
		rec.Password = append([]byte(nil), plain...)
		rec.LockedSecret = nil
		rec.RecoverySecret = nil
		return entryPass, nil
	case vault.LevelTPMPAM:
		if v.Mode() == vault.ModeAge {
			locked, err := v.SealLevel1Secret(plain)
			if err != nil {
				return entryPass, err
			}
			rec.Password = nil
			rec.LockedSecret = locked
			rec.RecoverySecret = nil
			return entryPass, nil
		}
		rec.Password = append([]byte(nil), plain...)
		rec.LockedSecret = nil
		rec.RecoverySecret = nil
		return entryPass, nil
	case vault.LevelTPMPAMPhrase:
		if len(entryPass) == 0 {
			ep, err := s.readEntryPassphrase(opts.entryPassFD, true, rec.Name)
			if err != nil {
				return nil, err
			}
			entryPass = ep
		}
		locked, err := vault.SealEntrySecret(vault.KindPassword, rec.Name, entryPass, plain)
		if err != nil {
			return entryPass, err
		}
		var recovery []byte
		if !opts.noRecovery {
			recovery, err = v.SealLevel2Recovery(plain)
			if err != nil {
				return entryPass, err
			}
		}
		rec.Password = nil
		rec.LockedSecret = locked
		rec.RecoverySecret = recovery
		return entryPass, nil
	case vault.LevelYubiKey:
		locked, err := v.SealLevel3Secret(plain)
		if err != nil {
			return entryPass, err
		}
		rec.Password = nil
		rec.LockedSecret = locked
		rec.RecoverySecret = nil
		return entryPass, nil
	default:
		return entryPass, fmt.Errorf("invalid security level %d", rec.Level)
	}
}

func (s *credentialService) unsealPasswordByLevel(v *vault.Vault, rec *vault.PasswordRecord, opts credentialCmdOpts) ([]byte, []byte, error) {
	switch rec.Level {
	case vault.LevelTPMOnly:
		return append([]byte(nil), rec.Password...), nil, nil
	case vault.LevelTPMPAM:
		if len(rec.LockedSecret) > 0 {
			extraIDs, _ := s.loadAgeIdentities(opts, false)
			plain, err := v.UnsealLevel1Secret(rec.LockedSecret, extraIDs)
			if err != nil {
				return nil, nil, err
			}
			return plain, nil, nil
		}
		return append([]byte(nil), rec.Password...), nil, nil
	case vault.LevelTPMPAMPhrase:
		if opts.recover {
			ids, err := s.loadAgeIdentities(opts, true)
			if err != nil {
				return nil, nil, err
			}
			plain, err := v.UnsealLevel2Recovery(rec.RecoverySecret, ids)
			if err != nil {
				return nil, nil, err
			}
			return plain, nil, nil
		}
		ep, err := s.readEntryPassphrase(opts.entryPassFD, false, rec.Name)
		if err != nil {
			return nil, nil, err
		}
		plain, err := vault.UnsealEntrySecret(vault.KindPassword, rec.Name, ep, rec.LockedSecret)
		if err != nil {
			harden.Zero(ep)
			return nil, nil, err
		}
		return plain, ep, nil
	case vault.LevelYubiKey:
		ykIDs, err := s.loadAgeIdentities(opts, true)
		if err != nil {
			return nil, nil, err
		}
		plain, err := v.UnsealLevel3Secret(rec.LockedSecret, ykIDs)
		if err != nil {
			return nil, nil, err
		}
		return plain, nil, nil
	default:
		return nil, nil, fmt.Errorf("invalid security level %d", rec.Level)
	}
}

func (s *credentialService) sealPasskeyByLevel(v *vault.Vault, cred *vault.StoredCredential, plainKey []byte, opts credentialCmdOpts, entryPass []byte) ([]byte, error) {
	switch cred.Level {
	case vault.LevelTPMOnly:
		cred.PrivateKey = append([]byte(nil), plainKey...)
		cred.LockedSecret = nil
		cred.RecoverySecret = nil
		return entryPass, nil
	case vault.LevelTPMPAM:
		if v.Mode() == vault.ModeAge {
			locked, err := v.SealLevel1Secret(plainKey)
			if err != nil {
				return entryPass, err
			}
			cred.PrivateKey = nil
			cred.LockedSecret = locked
			cred.RecoverySecret = nil
			return entryPass, nil
		}
		cred.PrivateKey = append([]byte(nil), plainKey...)
		cred.LockedSecret = nil
		cred.RecoverySecret = nil
		return entryPass, nil
	case vault.LevelTPMPAMPhrase:
		if len(entryPass) == 0 {
			ep, err := s.readEntryPassphrase(opts.entryPassFD, true, cred.RPID)
			if err != nil {
				return nil, err
			}
			entryPass = ep
		}
		locked, err := vault.SealEntrySecret(vault.KindPasskey, vault.PasskeyEntryIdentity(cred.ID), entryPass, plainKey)
		if err != nil {
			return entryPass, err
		}
		var recovery []byte
		if !opts.noRecovery {
			recovery, err = v.SealLevel2Recovery(plainKey)
			if err != nil {
				return entryPass, err
			}
		}
		cred.PrivateKey = nil
		cred.LockedSecret = locked
		cred.RecoverySecret = recovery
		return entryPass, nil
	case vault.LevelYubiKey:
		locked, err := v.SealLevel3Secret(plainKey)
		if err != nil {
			return entryPass, err
		}
		cred.PrivateKey = nil
		cred.LockedSecret = locked
		cred.RecoverySecret = nil
		return entryPass, nil
	default:
		return entryPass, fmt.Errorf("invalid security level %d", cred.Level)
	}
}

func (s *credentialService) unsealPasskeyByLevel(v *vault.Vault, cred *vault.StoredCredential, opts credentialCmdOpts) ([]byte, []byte, error) {
	switch cred.Level {
	case vault.LevelTPMOnly:
		return append([]byte(nil), cred.PrivateKey...), nil, nil
	case vault.LevelTPMPAM:
		if len(cred.LockedSecret) > 0 {
			extraIDs, _ := s.loadAgeIdentities(opts, false)
			plain, err := v.UnsealLevel1Secret(cred.LockedSecret, extraIDs)
			if err != nil {
				return nil, nil, err
			}
			return plain, nil, nil
		}
		return append([]byte(nil), cred.PrivateKey...), nil, nil
	case vault.LevelTPMPAMPhrase:
		if opts.recover {
			ids, err := s.loadAgeIdentities(opts, true)
			if err != nil {
				return nil, nil, err
			}
			plain, err := v.UnsealLevel2Recovery(cred.RecoverySecret, ids)
			if err != nil {
				return nil, nil, err
			}
			return plain, nil, nil
		}
		ep, err := s.readEntryPassphrase(opts.entryPassFD, false, cred.RPID)
		if err != nil {
			return nil, nil, err
		}
		plain, err := vault.UnsealEntrySecret(vault.KindPasskey, vault.PasskeyEntryIdentity(cred.ID), ep, cred.LockedSecret)
		if err != nil {
			harden.Zero(ep)
			return nil, nil, err
		}
		return plain, ep, nil
	case vault.LevelYubiKey:
		ykIDs, err := s.loadAgeIdentities(opts, true)
		if err != nil {
			return nil, nil, err
		}
		plain, err := v.UnsealLevel3Secret(cred.LockedSecret, ykIDs)
		if err != nil {
			return nil, nil, err
		}
		return plain, nil, nil
	default:
		return nil, nil, fmt.Errorf("invalid security level %d", cred.Level)
	}
}

func (s *credentialService) manageRecipients(kind vault.Kind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	v, err := s.openExistingVaultWithOpts(kind, opts)
	if err != nil {
		return err
	}
	defer v.Close()
	if v.Mode() != vault.ModeAge {
		return fmt.Errorf("%s vault is in %s mode (run `besa %s rekey age` to enable multi-recipient PQ age)", kind, v.Mode(), kind)
	}

	sub := opts.selector
	if sub == "" {
		sub = "list"
	}

	switch sub {
	case "list", "ls":
		recs, err := v.Recipients()
		if err != nil {
			return err
		}
		if opts.jsonOut {
			return writeJSONOutput(s.stdout, recs)
		}
		if len(recs) == 0 {
			fmt.Fprintln(s.stderr, "No recipients configured.")
			return nil
		}
		fmt.Fprintf(s.stdout, "%-18s  %-10s  %-4s  %-10s  %s\n", "LABEL", "ROLE", "PQ", "PCRS", "RECIPIENT")
		var allStrings []string
		for _, r := range recs {
			allStrings = append(allStrings, r.Recipient)
			pqFlag := "no"
			if agevault.IsPostQuantumRecipient(r.Recipient) {
				pqFlag = "yes"
			}
			pcrStr := "-"
			if len(r.PCRs) > 0 {
				parts := make([]string, len(r.PCRs))
				for i, p := range r.PCRs {
					parts[i] = strconv.Itoa(p)
				}
				pcrStr = strings.Join(parts, ",")
			}
			fmt.Fprintf(s.stdout, "%-18s  %-10s  %-4s  %-10s  %s\n",
				ui.Truncate(ui.SanitizeTerminalText(r.Label), 18),
				ui.SanitizeTerminalText(r.Role),
				pqFlag,
				pcrStr,
				shortRecipient(ui.SanitizeTerminalText(r.Recipient)))
		}
		if allPQ, classical := agevault.AuditPostQuantum(allStrings); allPQ {
			s.diagf("post-quantum status: 100%% PQ (ML-KEM-768 + X25519)")
		} else {
			s.diagf("WARNING: %d classical recipient(s) reduce post-quantum guarantee: %s", len(classical), strings.Join(classical, ", "))
		}
		return nil

	case "add":
		if opts.target == "" {
			return errors.New("`recipients add` requires a RECIPIENT string")
		}
		role := opts.role
		if role == "" {
			role = agevault.RoleYubiKey
		}
		if role != agevault.RoleYubiKey && role != agevault.RoleRecovery && role != agevault.RoleTPML0 && role != agevault.RoleTPML1 {
			return fmt.Errorf("unknown recipient role %q (want yubikey, recovery, tpm-l0, or tpm-l1)", role)
		}
		if v.MaxLevel() >= vault.LevelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Add recipient to %s vault", kind)); err != nil {
				return err
			}
		}
		extraIDs, _ := s.loadAgeIdentities(opts, false)
		label := opts.label
		if label == "" {
			label = role
		}
		if err := v.AddRecipient(vault.RecipientRecord{
			Label:     label,
			Role:      role,
			Recipient: strings.TrimSpace(opts.target),
			AddedAt:   time.Now().UTC(),
		}, extraIDs); err != nil {
			return err
		}
		if !agevault.IsPostQuantumRecipient(opts.target) {
			s.diagf("WARNING: added classical (non-PQ) recipient %q", ui.SanitizeTerminalText(label))
		}
		s.diagf("added %s recipient %q", role, ui.SanitizeTerminalText(label))
		return nil

	case "remove", "rm", "delete":
		if opts.target == "" {
			return errors.New("`recipients remove` requires a label or recipient prefix")
		}
		if v.MaxLevel() >= vault.LevelTPMPAM {
			if err := s.requireAuth(fmt.Sprintf("Remove recipient %q from %s vault", ui.SanitizeTerminalText(opts.target), kind)); err != nil {
				return err
			}
		}
		extraIDs, _ := s.loadAgeIdentities(opts, false)
		n, err := v.RemoveRecipient(opts.target, extraIDs)
		if err != nil {
			return err
		}
		s.diagf("removed %d recipient(s) and re-encrypted %s vault", n, kind)
		return nil

	default:
		return fmt.Errorf("unknown recipients subcommand %q (want list, add, or remove)", sub)
	}
}

func (s *credentialService) enrollMachine(kind vault.Kind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	canonical, err := vault.CanonicalPath(opts.vaultPath)
	if err != nil {
		return err
	}
	pcrs, err := parsePCRSpecs(opts.pcrs)
	if err != nil {
		return err
	}
	ids, err := s.loadAgeIdentities(opts, true)
	if err != nil {
		return err
	}
	l0Rec, l1Rec, err := vault.EnrollMachine(canonical, kind, ids, opts.label, pcrs)
	if err != nil {
		return err
	}
	s.diagf("enrolled this machine into %s vault:", kind)
	s.diagf("  L0 TPM (PQ): %s", l0Rec)
	s.diagf("  L1 TPM (PolicySigned PQ): %s", l1Rec)
	return nil
}

func (s *credentialService) mergeVault(kind vault.Kind, opts credentialCmdOpts) error {
	s.harden(opts.mlock)
	v, err := s.openExistingVaultWithOpts(kind, opts)
	if err != nil {
		return err
	}
	defer v.Close()

	otherOpts := opts
	otherOpts.vaultPath = opts.selector
	other, err := s.openExistingVaultWithOpts(kind, otherOpts)
	if err != nil {
		return fmt.Errorf("opening source vault %q: %w", opts.selector, err)
	}
	defer other.Close()

	stats, err := v.MergeFrom(other)
	if err != nil {
		return err
	}
	s.diagf("merged %s vault: %d added, %d updated, %d deleted, %d kept", kind, stats.Added, stats.Updated, stats.Deleted, stats.Kept)
	return nil
}
