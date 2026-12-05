package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/termworks/besa/src/pkg/vault"
)

type credentialActionSpec struct {
	Name         string
	Summary      string
	Usage        string
	Notes        string
	PasswordOnly bool
}

var credentialActions = []credentialActionSpec{
	{
		Name:    "init",
		Summary: "create an empty encrypted vault",
		Usage:   "besa %s init [--vault PATH] [--unlock tpm|age|passphrase|tpm+passphrase] [--recipient REC]... [--pcr 7] [--passphrase-fd N] [--mlock=false]",
		Notes:   "Creation only. `--unlock age` creates a multi-recipient post-quantum ML-KEM-768+X25519 vault sealed to this PC's TPM plus optional YubiKey/recovery recipients. Changing mode later requires `rekey`.",
	},
	{
		Name:    "add",
		Summary: "store or import a credential record (aliases: insert, import)",
		Usage:   "besa %s add [OPTIONS] [NAME]",
		Notes:   "Passwords accept hidden entry (`add path/to/secret`), `--multiline` (stdin), `--file FILE`, or `--input FILE` (JSON). Passkeys require `--input FILE` and import the complete record including private key. Use `--replace` to overwrite an existing record.",
	},
	{
		Name:    "list",
		Summary: "list non-secret metadata as a tree or table (alias: ls)",
		Usage:   "besa %s list [--vault PATH] [--table|--json] [--passphrase-fd N] [--mlock=false] [PREFIX]",
		Notes:   "Renders a gopass-style hierarchy tree by default. Pass `--table` for aligned columns or `--json` for machine output (prints `[]` when empty). Never outputs secrets.",
	},
	{
		Name:    "get",
		Summary: "retrieve or export a secret record (alias: export)",
		Usage:   "besa %s get [--vault PATH] [--full|--field KEY|--json] [--clip] [--output FILE] [--passphrase-fd N] [--entry-passphrase-fd N] SELECTOR",
		Notes:   "For passwords, prints line 1 (exact bytes, no newline) by default; use `--full` for the entire multi-line body, `--field KEY` for a `key: value` header, `--clip` to copy to clipboard, or `--json` to export JSON. For passkeys, exports the complete record including private key.",
	},
	{
		Name:    "delete",
		Summary: "delete selected records (alias: rm)",
		Usage:   "besa %s delete [--vault PATH] [--all] [--yes] [--passphrase-fd N] [--mlock=false] SELECTOR",
		Notes:   "Shows affected records before deleting. Deleting a folder prefix or multiple matches requires `--all`. Requires typed confirmation unless `--yes` is set (never skips PAM authentication on level 1/2 entries).",
	},
	{
		Name:    "find",
		Summary: "search entries by path or metadata (aliases: search, grep)",
		Usage:   "besa %s find [--vault PATH] [--json] [--passphrase-fd N] QUERY",
		Notes:   "Case-insensitive substring search over non-secret metadata (paths, usernames, URLs, sites, accounts, groups).",
	},
	{
		Name:    "mv",
		Summary: "move or rename an entry, folder, or passkey group (aliases: move, rename)",
		Usage:   "besa %s mv [--vault PATH] [--replace] [--passphrase-fd N] [--entry-passphrase-fd N] SRC DST",
		Notes:   "For passwords, renames an entry (trailing `/` moves into folder) or moves a whole folder prefix. For passkeys, moves a passkey into a display group folder (use `-` or `/` to clear the group).",
	},
	{
		Name:    "level",
		Summary: "change security level for one or more entries (0, 1, 2, or 3)",
		Usage:   "besa %s level [--vault PATH] [--passphrase-fd N] [--entry-passphrase-fd N] [--identity FILE] [--recover] [--all] SELECTOR... 0|1|2|3",
		Notes:   "Transitions entries between level 0 (TPM), level 1 (PolicySigned TPM + PAM), level 2 (PAM + passphrase + YubiKey recovery), and level 3 (YubiKey-only PQ age). Selectors support exact paths, folder prefixes (`devices/`), globs (`devices/*/bresilla`, `services/**/db`), or multiple paths in one atomic update.",
	},
	{
		Name:    "recipients",
		Summary: "list, add, or remove age recipients and audit PQ status",
		Usage:   "besa %s recipients [--vault PATH] [--role yubikey|recovery|tpm-l0|tpm-l1] [--label NAME] [--identity FILE] [--json] [list|add REC|remove SEL]",
		Notes:   "Inspects configured age recipients, warns if any classical recipient weakens PQ guarantees, and adds/revokes machines or YubiKeys with immediate re-encryption.",
	},
	{
		Name:    "enroll",
		Summary: "enroll this machine's PQ TPM keys into a synced age vault",
		Usage:   "besa %s enroll [--vault PATH] [--identity FILE] [--label HOST] [--pcr 7]",
		Notes:   "Unlocks an existing age vault with your YubiKey/external identity, seals fresh L0 and PolicySigned L1 PQ TPM keys for this PC, and re-encrypts the vault.",
	},
	{
		Name:    "merge",
		Summary: "merge entries and recipients from another vault file",
		Usage:   "besa %s merge [--vault PATH] [--identity FILE] OTHER_VAULT",
		Notes:   "Merges two diverged copies of a vault per entry (newer UpdatedAt for passwords, union + max SignCount for passkeys) and unions recipients.",
	},
	{
		Name:    "rekey",
		Summary: "change unlock mode and/or master passphrase",
		Usage:   "besa %s rekey [--vault PATH] [--recipient REC]... [--pcr 7] [--passphrase-fd N] [--new-passphrase-fd N] [--backup PATH] [--mlock=false] MODE",
		Notes:   "Supports all transitions (passphrase, tpm, tpm+passphrase, age). Stages and verifies records and writes an encrypted recovery backup before committing.",
	},
	{
		Name:    "backup",
		Summary: "write one encrypted backup bundle containing all required vault components",
		Usage:   "besa %s backup [--vault PATH] [--passphrase-fd N] [--mlock=false] --output FILE",
		Notes:   "Writes a mode-0600 versioned backup containing encrypted vault bytes and required TPM blob. TPM-bound backups remain tied to this machine's TPM; use `export`/`get` for portable plaintext transfer.",
	},
	{
		Name:    "restore",
		Summary: "validate and restore an encrypted backup bundle",
		Usage:   "besa %s restore [--vault PATH] [--passphrase-fd N] [--replace] [--backup PATH] [--mlock=false] --input FILE",
		Notes:   "Verifies backup kind and decryption before touching destination. Refuses existing destinations unless `--replace` is given (which backs up the existing destination first).",
	},
}

var passwordOnlyActions = []credentialActionSpec{
	{
		Name:         "show",
		Summary:      "print a full multi-line password entry",
		Usage:        "besa %s show [--only|--field KEY] [--clip] [--output FILE] [--entry-passphrase-fd N] PATH",
		Notes:        "Prints the full gopass-style secret document (line 1 password plus lines 2+ metadata/notes). Pass `--only` (`-o`) for line 1 only or `--clip` (`-c`) to copy line 1 to clipboard.",
		PasswordOnly: true,
	},
	{
		Name:         "edit",
		Summary:      "edit a password entry in $EDITOR (RAM-only temp file)",
		Usage:        "besa %s edit [--level 0|1|2] [--entry-passphrase-fd N] PATH",
		Notes:        "Decrypts into a mode-0600 file under /dev/shm, launches $VISUAL/$EDITOR, syncs `username:`/`url:` headers from lines 2+, re-encrypts into the vault, and zeroes the temp file.",
		PasswordOnly: true,
	},
	{
		Name:         "generate",
		Summary:      "generate a random password and store it (alias: gen)",
		Usage:        "besa %s generate [--length N] [--no-symbols] [--replace] [--clip] [--level 0|1|2] PATH [LEN]",
		Notes:        "Generates a CSPRNG password (default 24 chars) and stores it at PATH. With `--replace`, preserves lines 2+ of an existing multi-line entry.",
		PasswordOnly: true,
	},
	{
		Name:         "cp",
		Summary:      "copy a password entry to a new path (alias: copy)",
		Usage:        "besa %s cp [--replace] [--entry-passphrase-fd N] SRC DST",
		Notes:        "Copies a password entry to DST (trailing `/` copies into folder). Enforces PAM auth on level 1/2 and re-seals level-2 entries for DST.",
		PasswordOnly: true,
	},
}

var credentialAliases = map[string]string{
	"export": "get",
	"import": "add",
	"ls":     "list",
	"rm":     "delete",
	"insert": "add",
	"search": "find",
	"grep":   "find",
	"move":   "mv",
	"rename": "mv",
	"gen":    "generate",
	"copy":   "cp",
}

func credentialActionNames() []string {
	out := make([]string, len(credentialActions))
	for i, a := range credentialActions {
		out[i] = a.Name
	}
	return out
}

func passwordOnlyActionNames() []string {
	out := make([]string, len(passwordOnlyActions))
	for i, a := range passwordOnlyActions {
		out[i] = a.Name
	}
	return out
}

func credentialAliasNames() []string {
	return []string{"export", "import", "ls", "rm", "insert", "search", "grep", "move", "rename"}
}

func findCredentialAction(kind vault.Kind, name string) (*credentialActionSpec, string, bool) {
	canonical := name
	aliasUsed := ""
	if target, ok := credentialAliases[name]; ok {
		canonical = target
		aliasUsed = name
	}
	for i := range credentialActions {
		if credentialActions[i].Name == canonical {
			return &credentialActions[i], aliasUsed, true
		}
	}
	for i := range passwordOnlyActions {
		if passwordOnlyActions[i].Name == canonical {
			if kind != vault.KindPassword {
				return &passwordOnlyActions[i], aliasUsed, false
			}
			return &passwordOnlyActions[i], aliasUsed, true
		}
	}
	return nil, "", false
}

type credentialCmdOpts struct {
	vaultPath     string
	vaultSet      bool
	socketPath    string
	local         bool
	unlock        string
	level         uint8
	levelSet      bool
	passFD        int
	newPassFD     int
	entryPassFD   int
	passwordFD    int
	inputPath     string
	filePath      string
	outputPath    string
	backupPath    string
	username      string
	url           string
	field         string
	jsonOut       bool
	table         bool
	full          bool
	only          bool
	clip          bool
	multiline     bool
	noSymbols     bool
	genLength     int
	replace       bool
	yes           bool
	all           bool
	mlock         bool
	selector      string
	selectors     []string
	target        string
	recipients    []string
	identityPath  string
	identityBytes []byte
	pcrs          []string
	role          string
	label         string
	noTPM         bool
	recover       bool
	noRecovery    bool
}

func resolveBrokerSocketForCmd(svc *credentialService, opts credentialCmdOpts) string {
	if opts.socketPath != "" {
		return opts.socketPath
	}
	if opts.local || opts.vaultSet {
		return ""
	}
	if envSock := os.Getenv("BESA_BROKER_SOCKET"); envSock != "" {
		return envSock
	}
	cand := defaultBrokerSocket
	if svc != nil && svc.defaultSocket != "" {
		cand = svc.defaultSocket
	}
	if brokerSocketAvailable(cand) {
		return cand
	}
	return ""
}

func runCredentialCommand(svc *credentialService, kind vault.Kind, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printGroupHelp(svc.stderr, kind)
		return nil
	}

	actionArg := args[0]
	spec, aliasUsed, ok := findCredentialAction(kind, actionArg)
	if !ok {
		if spec != nil && spec.PasswordOnly {
			return fmt.Errorf("action %q is only valid for `besa password`, not `besa passkey`", actionArg)
		}
		return fmt.Errorf("unknown %s action %q (run `besa %s --help`)", kind, actionArg, kind)
	}

	rest := args[1:]
	for _, a := range rest {
		if a == "--" {
			break
		}
		if isHelpArg(a) {
			printActionHelp(svc.stderr, kind, spec, aliasUsed)
			return nil
		}
	}

	opts, err := parseCredentialFlags(kind, spec.Name, aliasUsed, rest)
	if err != nil {
		return err
	}

	if sock := resolveBrokerSocketForCmd(svc, opts); sock != "" {
		return runBrokerCredentialCommand(svc, sock, kind, spec.Name, opts)
	}

	switch spec.Name {
	case "init":
		return svc.initVault(kind, opts)
	case "add":
		return svc.addRecord(kind, opts)
	case "list":
		return svc.listRecords(kind, opts)
	case "get":
		return svc.getRecord(kind, opts)
	case "show":
		return svc.showPassword(opts)
	case "edit":
		return svc.editPassword(opts)
	case "generate":
		return svc.generatePassword(opts)
	case "cp":
		return svc.copyPassword(opts)
	case "mv":
		return svc.moveRecords(kind, opts)
	case "find":
		return svc.findRecords(kind, opts)
	case "level":
		return svc.setRecordLevel(kind, opts)
	case "recipients":
		return svc.manageRecipients(kind, opts)
	case "enroll":
		return svc.enrollMachine(kind, opts)
	case "merge":
		return svc.mergeVault(kind, opts)
	case "delete":
		return svc.deleteRecords(kind, opts)
	case "rekey":
		return svc.rekeyVault(kind, opts)
	case "backup":
		return svc.backupVault(kind, opts)
	case "restore":
		return svc.restoreVault(kind, opts)
	default:
		return fmt.Errorf("unhandled action %q", spec.Name)
	}
}

func isHelpArg(s string) bool {
	return s == "-h" || s == "--help" || s == "help"
}

func parseCredentialFlags(kind vault.Kind, action, aliasUsed string, args []string) (credentialCmdOpts, error) {
	opts := credentialCmdOpts{
		vaultPath:   vault.DefaultPathFor(kind),
		unlock:      "tpm",
		level:       vault.LevelTPMOnly,
		passFD:      -1,
		newPassFD:   -1,
		entryPassFD: -1,
		passwordFD:  -1,
		genLength:   24,
		mlock:       true,
	}
	if aliasUsed == "export" {
		opts.jsonOut = true
	}

	var (
		unlockSet     bool
		newPassSet    bool
		entryPassSet  bool
		passwordFDSet bool
		usernameSet   bool
		urlSet        bool
		inputSet      bool
		fileSet       bool
		outputSet     bool
		backupSet     bool
		jsonSet       bool
		tableSet      bool
		fullSet       bool
		onlySet       bool
		fieldSet      bool
		clipSet       bool
		multilineSet  bool
		lengthSet     bool
		noSymbolsSet  bool
		replaceSet    bool
		yesSet        bool
		allSet        bool
		recipientSet  bool
		identitySet   bool
		pcrSet        bool
		roleSet       bool
		labelSet      bool
		noTPMSet      bool
		recoverSet    bool
		noRecoverySet bool
		positionals   []string
		endOfFlags    bool
	)

	nextVal := func(flagName string, i *int, inline string, hasInline bool) (string, error) {
		if hasInline {
			return inline, nil
		}
		if *i+1 >= len(args) {
			return "", fmt.Errorf("flag %s requires a value", flagName)
		}
		*i++
		return args[*i], nil
	}

	parseBoolVal := func(flagName string, inline string, hasInline bool) (bool, error) {
		if !hasInline {
			return true, nil
		}
		b, err := strconv.ParseBool(inline)
		if err != nil {
			return false, fmt.Errorf("invalid boolean value %q for %s", inline, flagName)
		}
		return b, nil
	}

	parseFD := func(flagName, raw string) (int, error) {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return -1, fmt.Errorf("invalid file descriptor %q for %s", raw, flagName)
		}
		return n, nil
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !endOfFlags && arg == "--" {
			endOfFlags = true
			continue
		}
		if endOfFlags || !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}
		if len(positionals) > 0 {
			return opts, fmt.Errorf("options must precede positional arguments (unexpected %q after %q)", arg, positionals[0])
		}

		rawFlag := strings.TrimPrefix(arg, "--")
		if rawFlag == arg {
			rawFlag = strings.TrimPrefix(arg, "-")
		}
		name, inline, hasInline := strings.Cut(rawFlag, "=")

		switch name {
		case "vault":
			v, err := nextVal("--vault", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.vaultPath = v
			opts.vaultSet = true
		case "socket":
			v, err := nextVal("--socket", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.socketPath = v
		case "local":
			b, err := parseBoolVal("--local", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.local = b
		case "unlock":
			v, err := nextVal("--unlock", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.unlock = v
			unlockSet = true
		case "level":
			v, err := nextVal("--level", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			lvl, err := vault.ParseSecurityLevel(v)
			if err != nil {
				return opts, err
			}
			opts.level = lvl
			opts.levelSet = true
		case "passphrase-fd":
			v, err := nextVal("--passphrase-fd", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			fd, err := parseFD("--passphrase-fd", v)
			if err != nil {
				return opts, err
			}
			opts.passFD = fd
		case "new-passphrase-fd":
			v, err := nextVal("--new-passphrase-fd", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			fd, err := parseFD("--new-passphrase-fd", v)
			if err != nil {
				return opts, err
			}
			opts.newPassFD = fd
			newPassSet = true
		case "entry-passphrase-fd":
			v, err := nextVal("--entry-passphrase-fd", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			fd, err := parseFD("--entry-passphrase-fd", v)
			if err != nil {
				return opts, err
			}
			opts.entryPassFD = fd
			entryPassSet = true
		case "password-fd":
			v, err := nextVal("--password-fd", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			fd, err := parseFD("--password-fd", v)
			if err != nil {
				return opts, err
			}
			opts.passwordFD = fd
			passwordFDSet = true
		case "input":
			v, err := nextVal("--input", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.inputPath = v
			inputSet = true
		case "file":
			v, err := nextVal("--file", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.filePath = v
			fileSet = true
		case "output":
			v, err := nextVal("--output", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.outputPath = v
			outputSet = true
		case "backup":
			v, err := nextVal("--backup", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.backupPath = v
			backupSet = true
		case "username":
			v, err := nextVal("--username", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.username = v
			usernameSet = true
		case "url":
			v, err := nextVal("--url", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.url = v
			urlSet = true
		case "field", "f":
			v, err := nextVal("--field", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.field = v
			fieldSet = true
		case "length", "l":
			v, err := nextVal("--length", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 8 || n > 256 {
				return opts, fmt.Errorf("invalid --length %q (want 8..256)", v)
			}
			opts.genLength = n
			lengthSet = true
		case "no-symbols":
			b, err := parseBoolVal("--no-symbols", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.noSymbols = b
			noSymbolsSet = true
		case "json":
			b, err := parseBoolVal("--json", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.jsonOut = b
			jsonSet = true
		case "table", "flat":
			b, err := parseBoolVal("--table", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.table = b
			tableSet = true
		case "full":
			b, err := parseBoolVal("--full", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.full = b
			fullSet = true
		case "only", "o":
			b, err := parseBoolVal("--only", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.only = b
			onlySet = true
		case "clip", "c":
			b, err := parseBoolVal("--clip", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.clip = b
			clipSet = true
		case "multiline", "m":
			b, err := parseBoolVal("--multiline", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.multiline = b
			multilineSet = true
		case "replace":
			b, err := parseBoolVal("--replace", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.replace = b
			replaceSet = true
		case "yes":
			b, err := parseBoolVal("--yes", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.yes = b
			yesSet = true
		case "all":
			b, err := parseBoolVal("--all", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.all = b
			allSet = true
		case "mlock":
			b, err := parseBoolVal("--mlock", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.mlock = b
		case "recipient", "R":
			v, err := nextVal("--recipient", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.recipients = append(opts.recipients, v)
			recipientSet = true
		case "identity", "i":
			v, err := nextVal("--identity", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.identityPath = v
			identitySet = true
		case "pcr":
			v, err := nextVal("--pcr", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.pcrs = append(opts.pcrs, v)
			pcrSet = true
		case "role":
			v, err := nextVal("--role", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.role = v
			roleSet = true
		case "label":
			v, err := nextVal("--label", &i, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.label = v
			labelSet = true
		case "no-tpm":
			b, err := parseBoolVal("--no-tpm", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.noTPM = b
			noTPMSet = true
		case "recover":
			b, err := parseBoolVal("--recover", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.recover = b
			recoverSet = true
		case "no-recovery":
			b, err := parseBoolVal("--no-recovery", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.noRecovery = b
			noRecoverySet = true
		default:
			return opts, fmt.Errorf("unknown flag %q for `besa %s %s`", arg, kind, action)
		}
	}

	if opts.socketPath != "" && opts.local {
		return opts, errors.New("--socket and --local cannot be combined")
	}
	if opts.socketPath != "" && opts.vaultSet {
		return opts, errors.New("--socket cannot be combined with --vault (the broker manages vault paths)")
	}
	if unlockSet && action != "init" {
		return opts, errors.New("--unlock is only valid with `init` (use `rekey` on existing vaults)")
	}
	if opts.levelSet && action != "add" && action != "generate" && action != "edit" {
		return opts, errors.New("--level is only valid with `add`/`import`, `generate`, and `edit`")
	}
	if newPassSet && action != "rekey" {
		return opts, errors.New("--new-passphrase-fd is only valid with `rekey`")
	}
	if entryPassSet && action != "add" && action != "get" && action != "show" && action != "edit" && action != "generate" && action != "mv" && action != "cp" && action != "level" {
		return opts, errors.New("--entry-passphrase-fd is not valid with this action")
	}
	if passwordFDSet && (kind != vault.KindPassword || action != "add") {
		return opts, errors.New("--password-fd is only valid with `besa password add`")
	}
	if (usernameSet || urlSet) && (kind != vault.KindPassword || (action != "add" && action != "generate")) {
		return opts, errors.New("--username and --url are only valid with `besa password add` and `generate`")
	}
	if (fileSet || multilineSet) && (kind != vault.KindPassword || action != "add") {
		return opts, errors.New("--file and --multiline are only valid with `besa password add`")
	}
	if fileSet && multilineSet {
		return opts, errors.New("--file and --multiline cannot be combined")
	}
	if (fileSet || multilineSet) && (inputSet || passwordFDSet) {
		return opts, errors.New("--file/--multiline cannot be combined with --input or --password-fd")
	}
	if inputSet && action != "add" && action != "restore" {
		return opts, fmt.Errorf("--input is not valid with `%s`", action)
	}
	if outputSet && action != "get" && action != "show" && action != "backup" {
		return opts, fmt.Errorf("--output is not valid with `%s`", action)
	}
	if backupSet && action != "rekey" && action != "restore" {
		return opts, errors.New("--backup is only valid with `rekey` and `restore`")
	}
	if jsonSet && action != "list" && action != "get" && action != "find" && action != "recipients" {
		return opts, errors.New("--json is only valid with `list`, `get`, `find`, and `recipients`")
	}
	if recipientSet && action != "init" && action != "rekey" {
		return opts, errors.New("--recipient is only valid with `init` and `rekey` (use `recipients add` on existing vaults)")
	}
	if pcrSet && action != "init" && action != "rekey" && action != "enroll" {
		return opts, errors.New("--pcr is only valid with `init`, `rekey`, and `enroll`")
	}
	if roleSet && action != "init" && action != "rekey" && action != "recipients" {
		return opts, errors.New("--role is only valid with `init`, `rekey`, and `recipients`")
	}
	if labelSet && action != "init" && action != "rekey" && action != "enroll" && action != "recipients" {
		return opts, errors.New("--label is only valid with `init`, `rekey`, `enroll`, and `recipients`")
	}
	if noTPMSet && action != "init" && action != "rekey" {
		return opts, errors.New("--no-tpm is only valid with `init` and `rekey`")
	}
	if recoverSet && action != "get" && action != "show" && action != "edit" && action != "mv" && action != "cp" && action != "level" {
		return opts, errors.New("--recover is only valid with `get`, `show`, `edit`, `mv`, `cp`, and `level`")
	}
	if noRecoverySet && action != "add" && action != "generate" && action != "edit" && action != "level" && action != "mv" && action != "cp" {
		return opts, errors.New("--no-recovery is only valid with `add`, `generate`, `edit`, `level`, `mv`, and `cp`")
	}
	_ = identitySet
	if tableSet && action != "list" {
		return opts, errors.New("--table/--flat is only valid with `list`")
	}
	if tableSet && opts.jsonOut {
		return opts, errors.New("--table and --json cannot be combined")
	}
	if fullSet && (kind != vault.KindPassword || action != "get") {
		return opts, errors.New("--full is only valid with `besa password get`")
	}
	if fullSet && (opts.jsonOut || fieldSet) {
		return opts, errors.New("--full cannot be combined with --json or --field")
	}
	if onlySet && action != "show" {
		return opts, errors.New("--only is only valid with `besa password show`")
	}
	if onlySet && fieldSet {
		return opts, errors.New("--only cannot be combined with --field")
	}
	if fieldSet && (kind != vault.KindPassword || (action != "get" && action != "show")) {
		return opts, errors.New("--field is only valid with `besa password get` and `show`")
	}
	if fieldSet && opts.jsonOut {
		return opts, errors.New("--field cannot be combined with --json")
	}
	if clipSet && (kind != vault.KindPassword || (action != "get" && action != "show" && action != "generate")) {
		return opts, errors.New("--clip is only valid with `besa password get`, `show`, and `generate`")
	}
	if clipSet && outputSet {
		return opts, errors.New("--clip cannot be combined with --output")
	}
	if (lengthSet || noSymbolsSet) && action != "generate" {
		return opts, errors.New("--length and --no-symbols are only valid with `besa password generate`")
	}
	if replaceSet && action != "add" && action != "restore" && action != "generate" && action != "mv" && action != "cp" {
		return opts, fmt.Errorf("--replace is not valid with `%s`", action)
	}
	if yesSet && action != "delete" {
		return opts, errors.New("--yes is only valid with `delete`")
	}
	if allSet && action != "delete" && action != "level" {
		return opts, errors.New("--all is only valid with `delete` and `level`")
	}

	if opts.passFD >= 0 && opts.newPassFD >= 0 && opts.passFD == opts.newPassFD {
		return opts, errors.New("--passphrase-fd and --new-passphrase-fd must not use the same file descriptor")
	}
	if opts.passFD >= 0 && opts.passwordFD >= 0 && opts.passFD == opts.passwordFD {
		return opts, errors.New("--passphrase-fd and --password-fd must not use the same file descriptor")
	}
	if opts.entryPassFD >= 0 && opts.passFD >= 0 && opts.entryPassFD == opts.passFD {
		return opts, errors.New("--entry-passphrase-fd and --passphrase-fd must not use the same file descriptor")
	}
	if opts.entryPassFD >= 0 && opts.passwordFD >= 0 && opts.entryPassFD == opts.passwordFD {
		return opts, errors.New("--entry-passphrase-fd and --password-fd must not use the same file descriptor")
	}
	if (opts.inputPath == "-" || opts.filePath == "-" || opts.multiline) && (opts.passFD == 0 || opts.passwordFD == 0 || opts.entryPassFD == 0) {
		return opts, errors.New("stdin input cannot share fd 0 with a secret file descriptor")
	}

	switch action {
	case "init":
		if len(positionals) > 0 {
			return opts, fmt.Errorf("unexpected positional argument %q for `init`", positionals[0])
		}
	case "list":
		if len(positionals) > 1 {
			return opts, fmt.Errorf("unexpected positional argument %q for `list`", positionals[1])
		}
		if len(positionals) == 1 {
			opts.selector = positionals[0]
		}
	case "add":
		if aliasUsed == "import" && !inputSet {
			return opts, fmt.Errorf("`besa %s import` requires --input FILE", kind)
		}
		if kind == vault.KindPasskey {
			if !inputSet {
				return opts, errors.New("`besa passkey add` requires --input FILE")
			}
			if len(positionals) > 0 {
				return opts, fmt.Errorf("unexpected positional argument %q with --input", positionals[0])
			}
		} else {
			if inputSet {
				if usernameSet || urlSet || passwordFDSet {
					return opts, errors.New("--input cannot be combined with --username, --url, or --password-fd")
				}
				if len(positionals) > 0 {
					return opts, fmt.Errorf("unexpected positional argument %q with --input (name comes from the JSON record)", positionals[0])
				}
			} else {
				if len(positionals) != 1 {
					return opts, errors.New("`besa password add` requires a password PATH (or --input FILE)")
				}
				opts.selector = positionals[0]
			}
		}
	case "get", "show", "edit", "delete", "find":
		if len(positionals) != 1 {
			return opts, fmt.Errorf("`besa %s %s` requires exactly one argument", kind, action)
		}
		opts.selector = positionals[0]
	case "generate":
		if len(positionals) < 1 || len(positionals) > 2 {
			return opts, errors.New("`besa password generate` requires PATH [LENGTH]")
		}
		opts.selector = positionals[0]
		if len(positionals) == 2 {
			if lengthSet {
				return opts, errors.New("specify password length with either --length or a positional LENGTH, not both")
			}
			n, err := strconv.Atoi(positionals[1])
			if err != nil || n < 8 || n > 256 {
				return opts, fmt.Errorf("invalid length %q (want 8..256)", positionals[1])
			}
			opts.genLength = n
		}
	case "mv", "cp":
		if len(positionals) != 2 {
			return opts, fmt.Errorf("`besa %s %s` requires SRC and DST", kind, action)
		}
		opts.selector = positionals[0]
		opts.target = positionals[1]
	case "level":
		if len(positionals) < 2 {
			return opts, fmt.Errorf("`besa %s level` requires SELECTOR... and LEVEL (0, 1, 2, or 3)", kind)
		}
		opts.selectors = append([]string(nil), positionals[:len(positionals)-1]...)
		opts.selector = positionals[0]
		opts.target = positionals[len(positionals)-1]
	case "recipients":
		switch len(positionals) {
		case 0:
			opts.selector = "list"
		case 1:
			if positionals[0] != "list" && positionals[0] != "ls" {
				return opts, fmt.Errorf("`besa %s recipients %s` requires a recipient or selector argument", kind, positionals[0])
			}
			opts.selector = positionals[0]
		case 2:
			opts.selector = positionals[0]
			opts.target = positionals[1]
		default:
			return opts, fmt.Errorf("unexpected positional argument %q for `recipients`", positionals[2])
		}
	case "enroll":
		if len(positionals) > 0 {
			return opts, fmt.Errorf("unexpected positional argument %q for `enroll`", positionals[0])
		}
	case "merge":
		if len(positionals) != 1 {
			return opts, fmt.Errorf("`besa %s merge` requires OTHER_VAULT path", kind)
		}
		opts.selector = positionals[0]
	case "rekey":
		if len(positionals) != 1 {
			return opts, fmt.Errorf("`besa %s rekey` requires target unlock mode (passphrase, tpm, tpm+passphrase, or age)", kind)
		}
		opts.selector = positionals[0]
	case "backup":
		if !outputSet {
			return opts, fmt.Errorf("`besa %s backup` requires --output FILE", kind)
		}
		if len(positionals) > 0 {
			return opts, fmt.Errorf("unexpected positional argument %q for `backup`", positionals[0])
		}
	case "restore":
		if !inputSet {
			return opts, fmt.Errorf("`besa %s restore` requires --input FILE", kind)
		}
		if opts.inputPath == "-" {
			return opts, errors.New("`restore` requires a backup file path, not `-`")
		}
		if len(positionals) > 0 {
			return opts, fmt.Errorf("unexpected positional argument %q for `restore`", positionals[0])
		}
	}

	return opts, nil
}

func printRootHelp(w io.Writer) {
	fmt.Fprintln(w, "besa - software FIDO2 authenticator and encrypted credential manager for Linux")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "USAGE")
	fmt.Fprintln(w, "  besa password|pw <action> [OPTIONS] [ARGS]")
	fmt.Fprintln(w, "  besa passkey|pk  <action> [OPTIONS] [ARGS]")
	fmt.Fprintln(w, "  besa serve       [DAEMON FLAGS]")
	fmt.Fprintln(w, "  besa sync        [SYNC FLAGS]")
	fmt.Fprintln(w, "  besa tpm-selftest")
	fmt.Fprintln(w, "  besa version")
	fmt.Fprintln(w, "  besa help")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "SHARED CREDENTIAL ACTIONS (identical for `password`/`pw` and `passkey`/`pk`)")
	for _, a := range credentialActions {
		fmt.Fprintf(w, "  %-10s %s\n", a.Name, a.Summary)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "PASSWORD ACTIONS (gopass-style)")
	for _, a := range passwordOnlyActions {
		fmt.Fprintf(w, "  %-10s %s\n", a.Name, a.Summary)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "DEFAULT VAULTS")
	fmt.Fprintf(w, "  passkey:   %s\n", vault.DefaultPathFor(vault.KindPasskey))
	fmt.Fprintf(w, "  password:  %s\n", vault.DefaultPathFor(vault.KindPassword))
	fmt.Fprintln(w)
	fmt.Fprintln(w, "AUTHENTICATION LEVELS (per-entry, set via --level or `level`)")
	fmt.Fprintln(w, "  0  TPM only (default; instant unlock)")
	fmt.Fprintln(w, "  1  PolicySigned TPM + PAM/Polkit (gaze, fingerprint, or login password)")
	fmt.Fprintln(w, "  2  TPM + PAM/Polkit + per-entry passphrase")
	fmt.Fprintln(w, "  3  YubiKey-only PQ age (no TPM; physical YubiKey required)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Options must precede positional arguments. Stdout carries payload only.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run `besa password --help`, `besa passkey --help`, or `besa serve --help` for details.")
}

func printGroupHelp(w io.Writer, kind vault.Kind) {
	fmt.Fprintf(w, "besa %s - manage encrypted %s records\n\n", kind, kind)
	fmt.Fprintf(w, "USAGE\n  besa %s <action> [OPTIONS] [ARGS]\n\n", kind)
	fmt.Fprintln(w, "ACTIONS")
	for _, a := range credentialActions {
		fmt.Fprintf(w, "  %-10s %s\n", a.Name, a.Summary)
	}
	if kind == vault.KindPassword {
		for _, a := range passwordOnlyActions {
			fmt.Fprintf(w, "  %-10s %s\n", a.Name, a.Summary)
		}
	}
	fmt.Fprintln(w, "  export     alias for `get --json`")
	fmt.Fprintln(w, "  import     alias for `add --input FILE`")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "DEFAULT VAULT\n  %s\n\n", vault.DefaultPathFor(kind))
	fmt.Fprintln(w, "COMMON OPTIONS (must precede positional arguments)")
	fmt.Fprintln(w, "  --vault PATH              select a local vault file (bypasses broker)")
	fmt.Fprintln(w, "  --socket PATH             talk to besa serve broker socket (default auto-detect /run/besa/besa.sock)")
	fmt.Fprintln(w, "  --local                   force direct local vault access instead of broker")
	fmt.Fprintln(w, "  --unlock MODE             creation mode for `init`: tpm (default), age, passphrase, tpm+passphrase")
	fmt.Fprintln(w, "  --level 0|1|2|3           entry security level on `add`/`generate`/`edit` (0=TPM, 1=TPM+PAM, 2=phrase, 3=YubiKey)")
	fmt.Fprintln(w, "  --recipient [LBL=]REC     extra age recipient for `init`/`rekey` (repeatable, e.g. YubiKey age1tagpq1...)")
	fmt.Fprintln(w, "  --identity FILE           age/YubiKey identity file (default: $BESA_AGE_IDENTITY or ~/.local/share/besa/identity.txt)")
	fmt.Fprintln(w, "  --recover                 unlock a level-2 entry via YubiKey/recovery identity without its passphrase")
	fmt.Fprintln(w, "  --no-recovery             omit YubiKey recovery ciphertext when sealing a level-2 entry")
	fmt.Fprintln(w, "  --pcr LIST                optional TPM PCR indices for `init`/`rekey`/`enroll` (e.g. --pcr 7; off by default)")
	fmt.Fprintln(w, "  --role ROLE               recipient role (yubikey, recovery, tpm-l0, tpm-l1)")
	fmt.Fprintln(w, "  --label NAME              label for machine/recipient enrollment")
	fmt.Fprintln(w, "  --no-tpm                  create/rekey age vault without sealing local TPM keys")
	fmt.Fprintln(w, "  --passphrase-fd N         read current vault or backup passphrase from fd N")
	fmt.Fprintln(w, "  --new-passphrase-fd N     read new passphrase for `rekey` from fd N")
	fmt.Fprintln(w, "  --entry-passphrase-fd N   read level-2 per-entry passphrase from fd N")
	fmt.Fprintln(w, "  --input FILE              input JSON record (`-` for stdin) or backup file")
	fmt.Fprintln(w, "  --output FILE             destination file (created mode 0600, no overwrite)")
	fmt.Fprintln(w, "  --backup PATH             explicit destination for automatic pre-rekey/replace backup")
	fmt.Fprintln(w, "  --table, --flat           aligned column table output for `list` instead of tree")
	fmt.Fprintln(w, "  --json                    JSON output (`list`/`find` exclude secrets; `get` exports full record)")
	fmt.Fprintln(w, "  --replace                 overwrite an existing record (`add`/`generate`/`mv`/`cp`) or destination (`restore`)")
	fmt.Fprintln(w, "  --yes                     skip typed destructive confirmation (never skips PAM auth)")
	fmt.Fprintln(w, "  --all                     allow `delete` selector or folder prefix to affect multiple records")
	fmt.Fprintln(w, "  --mlock=false             disable mlockall process hardening")
	if kind == vault.KindPassword {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "PASSWORD-SPECIFIC OPTIONS")
		fmt.Fprintln(w, "  --username STR            optional account username (`add`/`generate`)")
		fmt.Fprintln(w, "  --url STR                 optional site URL (`add`/`generate`)")
		fmt.Fprintln(w, "  --password-fd N           read password bytes from fd N (`add`)")
		fmt.Fprintln(w, "  -m, --multiline           read multi-line document from stdin (`add`)")
		fmt.Fprintln(w, "  --file FILE               store raw file bytes verbatim (`add`, `-` for stdin)")
		fmt.Fprintln(w, "  --full                    print full multi-line document (`get`)")
		fmt.Fprintln(w, "  -o, --only                print line 1 only (`show`)")
		fmt.Fprintln(w, "  -f, --field KEY           print one `key: value` field from lines 2+ (`get`/`show`)")
		fmt.Fprintln(w, "  -c, --clip                copy password to clipboard with 45s auto-clear (`get`/`show`/`generate`)")
		fmt.Fprintln(w, "  -l, --length N            generated password length 8..256, default 24 (`generate`)")
		fmt.Fprintln(w, "  --no-symbols              omit punctuation in generated passwords (`generate`)")
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Run `besa %s <action> --help` for action-specific details.\n", kind)
}

func printActionHelp(w io.Writer, kind vault.Kind, spec *credentialActionSpec, aliasUsed string) {
	title := spec.Name
	if aliasUsed != "" {
		title = fmt.Sprintf("%s (alias for %s)", aliasUsed, spec.Name)
	}
	fmt.Fprintf(w, "besa %s %s - %s\n\n", kind, title, spec.Summary)
	fmt.Fprintf(w, "USAGE\n  %s\n\n", fmt.Sprintf(spec.Usage, kind))
	fmt.Fprintf(w, "NOTES\n  %s\n", spec.Notes)
}
