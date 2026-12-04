package main

// Shared symmetric CLI registry, strict option parser, and help renderer for password and passkey groups.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

type credentialActionSpec struct {
	Name    string
	Summary string
	Usage   string
	Notes   string
}

var credentialActions = []credentialActionSpec{
	{
		Name:    "init",
		Summary: "create an empty encrypted vault",
		Usage:   "secy %s init [--vault PATH] [--unlock passphrase|tpm|tpm+passphrase] [--passphrase-fd N] [--mlock=false]",
		Notes:   "Creation only. Changing unlock mode or passphrase on an existing vault requires `rekey`.",
	},
	{
		Name:    "add",
		Summary: "store or import a credential record",
		Usage:   "secy %s add [OPTIONS] [NAME]",
		Notes:   "Passwords accept interactive hidden entry (`add NAME`) or `--input FILE` (`-` for stdin). Passkeys require `--input FILE` and import the complete record including private key. Import is not website registration. Use `--replace` to overwrite an existing record (replaces full metadata).",
	},
	{
		Name:    "list",
		Summary: "list non-secret metadata",
		Usage:   "secy %s list [--vault PATH] [--json] [--passphrase-fd N] [--mlock=false]",
		Notes:   "Never outputs passwords or private keys. `--json` prints `[]` for an empty vault.",
	},
	{
		Name:    "get",
		Summary: "retrieve or export a secret record",
		Usage:   "secy %s get [--vault PATH] [--json] [--output FILE] [--passphrase-fd N] [--mlock=false] SELECTOR",
		Notes:   "Exports secret material (raw password bytes or full JSON record including passkey private key). Requires an unambiguous single match. `--output` creates a mode-0600 file and refuses overwrites.",
	},
	{
		Name:    "delete",
		Summary: "delete selected records",
		Usage:   "secy %s delete [--vault PATH] [--all] [--yes] [--passphrase-fd N] [--mlock=false] SELECTOR",
		Notes:   "Shows affected records before deleting. Multiple matches require `--all`. Requires typed confirmation unless `--yes` is set (never skips biometric authentication).",
	},
	{
		Name:    "rekey",
		Summary: "change unlock mode and/or master passphrase",
		Usage:   "secy %s rekey [--vault PATH] [--passphrase-fd N] [--new-passphrase-fd N] [--backup PATH] [--mlock=false] MODE",
		Notes:   "Supports all transitions including same-mode passphrase rotation. Stages and verifies full records and writes an encrypted recovery backup before committing.",
	},
	{
		Name:    "backup",
		Summary: "write one encrypted backup bundle containing all required vault components",
		Usage:   "secy %s backup [--vault PATH] [--passphrase-fd N] [--mlock=false] --output FILE",
		Notes:   "Writes a mode-0600 versioned backup containing encrypted vault bytes and required TPM blob. TPM-bound backups remain tied to this machine's TPM; use `export`/`get` for portable plaintext transfer.",
	},
	{
		Name:    "restore",
		Summary: "validate and restore an encrypted backup bundle",
		Usage:   "secy %s restore [--vault PATH] [--passphrase-fd N] [--replace] [--backup PATH] [--mlock=false] --input FILE",
		Notes:   "Authenticates and verifies backup kind and decryption before touching destination. Refuses existing destinations unless `--replace` is given (which backs up the existing destination first).",
	},
}

var credentialAliases = map[string]string{
	"export": "get",
	"import": "add",
}

func credentialActionNames() []string {
	out := make([]string, len(credentialActions))
	for i, a := range credentialActions {
		out[i] = a.Name
	}
	return out
}

func credentialAliasNames() []string {
	return []string{"export", "import"}
}

func findCredentialAction(name string) (*credentialActionSpec, string, bool) {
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
	return nil, "", false
}

type credentialCmdOpts struct {
	vaultPath   string
	vaultSet    bool
	socketPath  string
	local       bool
	unlock      string
	level       uint8
	levelSet    bool
	passFD      int
	newPassFD   int
	entryPassFD int
	passwordFD  int
	inputPath   string
	outputPath  string
	backupPath  string
	username    string
	url         string
	jsonOut     bool
	replace     bool
	yes         bool
	all         bool
	mlock       bool
	selector    string
}

func resolveBrokerSocketForCmd(svc *credentialService, opts credentialCmdOpts) string {
	if opts.socketPath != "" {
		return opts.socketPath
	}
	if opts.local || opts.vaultSet {
		return ""
	}
	if envSock := os.Getenv("SECY_BROKER_SOCKET"); envSock != "" {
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

func runCredentialCommand(svc *credentialService, kind vaultKind, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		printGroupHelp(svc.stderr, kind)
		return nil
	}

	actionArg := args[0]
	spec, aliasUsed, ok := findCredentialAction(actionArg)
	if !ok {
		return fmt.Errorf("unknown %s action %q (run `secy %s --help`)", kind, actionArg, kind)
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

// parseCredentialFlags parses common and action-specific options strictly before positional arguments.
func parseCredentialFlags(kind vaultKind, action, aliasUsed string, args []string) (credentialCmdOpts, error) {
	opts := credentialCmdOpts{
		vaultPath:   defaultVaultPathFor(kind),
		unlock:      "tpm",
		level:       levelTPMOnly,
		passFD:      -1,
		newPassFD:   -1,
		entryPassFD: -1,
		passwordFD:  -1,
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
		outputSet     bool
		backupSet     bool
		jsonSet       bool
		replaceSet    bool
		yesSet        bool
		allSet        bool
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
			lvl, err := parseSecurityLevel(v)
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
		case "json":
			b, err := parseBoolVal("--json", inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.jsonOut = b
			jsonSet = true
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
		default:
			return opts, fmt.Errorf("unknown flag %q for `secy %s %s`", arg, kind, action)
		}
	}

	// Enforce per-action flag applicability and stream conflict checks.
	if opts.socketPath != "" && opts.local {
		return opts, errors.New("--socket and --local cannot be combined")
	}
	if opts.socketPath != "" && opts.vaultSet {
		return opts, errors.New("--socket cannot be combined with --vault (the broker manages vault paths)")
	}
	if unlockSet && action != "init" {
		return opts, errors.New("--unlock is only valid with `init` (use `rekey` on existing vaults)")
	}
	if opts.levelSet && action != "add" {
		return opts, errors.New("--level is only valid with `add` / `import`")
	}
	if newPassSet && action != "rekey" {
		return opts, errors.New("--new-passphrase-fd is only valid with `rekey`")
	}
	if entryPassSet && action != "add" && action != "get" {
		return opts, errors.New("--entry-passphrase-fd is only valid with `add`/`import` and `get`/`export`")
	}
	if (usernameSet || urlSet || passwordFDSet) && (kind != kindPassword || action != "add") {
		return opts, errors.New("--username, --url, and --password-fd are only valid with `secy password add`")
	}
	if inputSet && action != "add" && action != "restore" {
		return opts, fmt.Errorf("--input is not valid with `%s`", action)
	}
	if outputSet && action != "get" && action != "backup" {
		return opts, fmt.Errorf("--output is not valid with `%s`", action)
	}
	if backupSet && action != "rekey" && action != "restore" {
		return opts, fmt.Errorf("--backup is only valid with `rekey` and `restore`")
	}
	if jsonSet && action != "list" && action != "get" {
		return opts, fmt.Errorf("--json is only valid with `list` and `get`")
	}
	if replaceSet && action != "add" && action != "restore" {
		return opts, fmt.Errorf("--replace is only valid with `add` and `restore`")
	}
	if (yesSet || allSet) && action != "delete" {
		return opts, errors.New("--yes and --all are only valid with `delete`")
	}

	// Reject sharing one descriptor across multiple secret streams.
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
	if opts.inputPath == "-" && (opts.passFD == 0 || opts.passwordFD == 0 || opts.entryPassFD == 0) {
		return opts, errors.New("--input - cannot share stdin (fd 0) with a secret file descriptor")
	}

	// Validate required flags and positional arguments per action.
	switch action {
	case "init", "list":
		if len(positionals) > 0 {
			return opts, fmt.Errorf("unexpected positional argument %q for `%s`", positionals[0], action)
		}
	case "add":
		if aliasUsed == "import" && !inputSet {
			return opts, fmt.Errorf("`secy %s import` requires --input FILE", kind)
		}
		if kind == kindPasskey {
			if !inputSet {
				return opts, errors.New("`secy passkey add` requires --input FILE")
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
					return opts, errors.New("`secy password add` requires a password NAME (or --input FILE)")
				}
				opts.selector = positionals[0]
			}
		}
	case "get":
		if len(positionals) != 1 {
			return opts, fmt.Errorf("`secy %s %s` requires exactly one selector", kind, action)
		}
		opts.selector = positionals[0]
	case "delete":
		if len(positionals) != 1 {
			return opts, fmt.Errorf("`secy %s delete` requires exactly one selector", kind)
		}
		opts.selector = positionals[0]
	case "rekey":
		if len(positionals) != 1 {
			return opts, fmt.Errorf("`secy %s rekey` requires target unlock mode (passphrase, tpm, or tpm+passphrase)", kind)
		}
		opts.selector = positionals[0]
	case "backup":
		if !outputSet {
			return opts, fmt.Errorf("`secy %s backup` requires --output FILE", kind)
		}
		if len(positionals) > 0 {
			return opts, fmt.Errorf("unexpected positional argument %q for `backup`", positionals[0])
		}
	case "restore":
		if !inputSet {
			return opts, fmt.Errorf("`secy %s restore` requires --input FILE", kind)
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
	fmt.Fprintln(w, "secy - software FIDO2 authenticator and encrypted credential manager for Linux")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "USAGE")
	fmt.Fprintln(w, "  secy password <action> [OPTIONS] [ARGS]")
	fmt.Fprintln(w, "  secy passkey  <action> [OPTIONS] [ARGS]")
	fmt.Fprintln(w, "  secy serve    [DAEMON FLAGS]")
	fmt.Fprintln(w, "  secy tpm-selftest")
	fmt.Fprintln(w, "  secy version")
	fmt.Fprintln(w, "  secy help")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "SHARED CREDENTIAL ACTIONS (identical for `password` and `passkey`)")
	for _, a := range credentialActions {
		fmt.Fprintf(w, "  %-10s %s\n", a.Name, a.Summary)
	}
	fmt.Fprintln(w, "  export     alias for `get --json`")
	fmt.Fprintln(w, "  import     alias for `add --input FILE`")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "DEFAULT VAULTS")
	fmt.Fprintf(w, "  passkey:   %s\n", defaultVaultPathFor(kindPasskey))
	fmt.Fprintf(w, "  password:  %s\n", defaultVaultPathFor(kindPassword))
	fmt.Fprintln(w)
	fmt.Fprintln(w, "AUTHENTICATION LEVELS (per-entry, set via --level on add/import)")
	fmt.Fprintln(w, "  --level=0  TPM only (default; no interactive prompt, ideal for API keys)")
	fmt.Fprintln(w, "  --level=1  TPM + PAM/Polkit (gaze, fingerprint, or login password)")
	fmt.Fprintln(w, "  --level=2  TPM + PAM/Polkit + per-entry passphrase")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Options must precede positional arguments. Stdout carries payload only.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run `secy password --help`, `secy passkey --help`, or `secy serve --help` for details.")
}

func printGroupHelp(w io.Writer, kind vaultKind) {
	fmt.Fprintf(w, "secy %s - manage encrypted %s records\n\n", kind, kind)
	fmt.Fprintf(w, "USAGE\n  secy %s <action> [OPTIONS] [ARGS]\n\n", kind)
	fmt.Fprintln(w, "ACTIONS")
	for _, a := range credentialActions {
		fmt.Fprintf(w, "  %-10s %s\n", a.Name, a.Summary)
	}
	fmt.Fprintln(w, "  export     alias for `get --json`")
	fmt.Fprintln(w, "  import     alias for `add --input FILE`")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "DEFAULT VAULT\n  %s\n\n", defaultVaultPathFor(kind))
	fmt.Fprintln(w, "COMMON OPTIONS (must precede positional arguments)")
	fmt.Fprintln(w, "  --vault PATH              select a local vault file (bypasses broker)")
	fmt.Fprintln(w, "  --socket PATH             talk to secy serve broker socket (default auto-detect /run/secy/secy.sock)")
	fmt.Fprintln(w, "  --local                   force direct local vault access instead of broker")
	fmt.Fprintln(w, "  --unlock MODE             creation mode for `init`: tpm (default), passphrase, tpm+passphrase")
	fmt.Fprintln(w, "  --level 0|1|2             entry security level on `add`/`import` (0=TPM, 1=TPM+PAM, 2=TPM+PAM+phrase)")
	fmt.Fprintln(w, "  --passphrase-fd N         read current vault or backup passphrase from fd N")
	fmt.Fprintln(w, "  --new-passphrase-fd N     read new passphrase for `rekey` from fd N")
	fmt.Fprintln(w, "  --entry-passphrase-fd N   read level-2 per-entry passphrase from fd N")
	fmt.Fprintln(w, "  --input FILE              input JSON record (`-` for stdin) or backup file")
	fmt.Fprintln(w, "  --output FILE             destination file (created mode 0600, no overwrite)")
	fmt.Fprintln(w, "  --backup PATH             explicit destination for automatic pre-rekey/replace backup")
	fmt.Fprintln(w, "  --json                    JSON output (`list` excludes secrets; `get` exports full record)")
	fmt.Fprintln(w, "  --replace                 overwrite an existing record (`add`) or destination (`restore`)")
	fmt.Fprintln(w, "  --yes                     skip typed destructive confirmation (never skips biometric auth)")
	fmt.Fprintln(w, "  --all                     allow `delete` selector to affect multiple records")
	fmt.Fprintln(w, "  --mlock=false             disable mlockall process hardening")
	if kind == kindPassword {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "PASSWORD-SPECIFIC OPTIONS (`add` without `--input`)")
		fmt.Fprintln(w, "  --username STR            optional account username")
		fmt.Fprintln(w, "  --url STR                 optional site URL")
		fmt.Fprintln(w, "  --password-fd N           read password bytes from fd N instead of hidden prompt")
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Run `secy %s <action> --help` for action-specific details.\n", kind)
}

func printActionHelp(w io.Writer, kind vaultKind, spec *credentialActionSpec, aliasUsed string) {
	title := spec.Name
	if aliasUsed != "" {
		title = fmt.Sprintf("%s (alias for %s)", aliasUsed, spec.Name)
	}
	fmt.Fprintf(w, "secy %s %s - %s\n\n", kind, title, spec.Summary)
	fmt.Fprintf(w, "USAGE\n  %s\n\n", fmt.Sprintf(spec.Usage, kind))
	fmt.Fprintf(w, "NOTES\n  %s\n", spec.Notes)
}
