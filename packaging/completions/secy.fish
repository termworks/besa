# fish completion for secy
# Install as /usr/share/fish/vendor_completions.d/secy.fish

complete -c secy -f

set -l top_cmds password passkey serve tpm-selftest version help
set -l cred_actions init add list get delete rekey backup restore export import

# Top-level subcommands
complete -c secy -n "not __fish_seen_subcommand_from $top_cmds" -a password -d "Manage encrypted passwords"
complete -c secy -n "not __fish_seen_subcommand_from $top_cmds" -a passkey -d "Manage encrypted passkeys"
complete -c secy -n "not __fish_seen_subcommand_from $top_cmds" -a serve -d "Run the virtual FIDO2 authenticator daemon"
complete -c secy -n "not __fish_seen_subcommand_from $top_cmds" -a tpm-selftest -d "Seal and unseal a test secret, then exit"
complete -c secy -n "not __fish_seen_subcommand_from $top_cmds" -a version -d "Print version, commit hash and commit date"
complete -c secy -n "not __fish_seen_subcommand_from $top_cmds" -a help -d "Show usage help"

# Shared credential actions for both password and passkey groups
complete -c secy -n "__fish_seen_subcommand_from password passkey; and not __fish_seen_subcommand_from $cred_actions" -a init -d "Create an empty encrypted vault"
complete -c secy -n "__fish_seen_subcommand_from password passkey; and not __fish_seen_subcommand_from $cred_actions" -a add -d "Store or import a credential record"
complete -c secy -n "__fish_seen_subcommand_from password passkey; and not __fish_seen_subcommand_from $cred_actions" -a list -d "List non-secret metadata"
complete -c secy -n "__fish_seen_subcommand_from password passkey; and not __fish_seen_subcommand_from $cred_actions" -a get -d "Retrieve or export a secret record"
complete -c secy -n "__fish_seen_subcommand_from password passkey; and not __fish_seen_subcommand_from $cred_actions" -a delete -d "Delete selected records"
complete -c secy -n "__fish_seen_subcommand_from password passkey; and not __fish_seen_subcommand_from $cred_actions" -a rekey -d "Change unlock mode or master passphrase"
complete -c secy -n "__fish_seen_subcommand_from password passkey; and not __fish_seen_subcommand_from $cred_actions" -a backup -d "Write an encrypted backup bundle"
complete -c secy -n "__fish_seen_subcommand_from password passkey; and not __fish_seen_subcommand_from $cred_actions" -a restore -d "Validate and restore an encrypted backup bundle"
complete -c secy -n "__fish_seen_subcommand_from password passkey; and not __fish_seen_subcommand_from $cred_actions" -a export -d "Alias for get --json"
complete -c secy -n "__fish_seen_subcommand_from password passkey; and not __fish_seen_subcommand_from $cred_actions" -a import -d "Alias for add --input"

# Shared credential action flags
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l vault -r -d "Path to the encrypted vault file"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l socket -r -d "Secy broker Unix socket path"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l local -d "Force direct local vault access"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l unlock -x -a "tpm passphrase tpm+passphrase" -d "Unlock mode for init"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l level -x -a "0 1 2" -d "Entry security level (0=TPM, 1=TPM+PAM, 2=TPM+PAM+phrase)"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l passphrase-fd -x -a "0" -d "Read vault or backup passphrase from fd"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l new-passphrase-fd -x -a "0" -d "Read new passphrase for rekey from fd"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l entry-passphrase-fd -x -a "0" -d "Read level-2 entry passphrase from fd"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l input -r -d "Input JSON record or backup file"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l output -r -d "Output destination file (mode 0600)"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l backup -r -d "Explicit destination for automatic recovery backup"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l json -d "Structured JSON output"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l replace -d "Overwrite existing record or destination vault"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l yes -d "Skip typed destructive confirmation"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l all -d "Allow delete selector to match multiple records"
complete -c secy -n "__fish_seen_subcommand_from password passkey" -l mlock -d "Lock memory against swap (default true)"
complete -c secy -n "__fish_seen_subcommand_from password; and __fish_seen_subcommand_from add" -l username -x -d "Account username"
complete -c secy -n "__fish_seen_subcommand_from password; and __fish_seen_subcommand_from add" -l url -x -d "Site URL"
complete -c secy -n "__fish_seen_subcommand_from password; and __fish_seen_subcommand_from add" -l password-fd -x -a "0" -d "Read password bytes from fd"

# Serve and legacy single-dash flags
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o vault -r -d "Path to the encrypted vault file"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o password-vault -r -d "Path to the encrypted password vault file (broker mode)"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o unlock -x -a "passphrase tpm tpm+passphrase" -d "Unlock mode for a new vault"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o rekey -x -a "passphrase tpm tpm+passphrase" -d "Re-encrypt an existing passkey vault, then exit"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o uv -x -a "polkit fingerprint prompt" -d "User verification method"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o uv-strict -d "Deny when the verifier is unusable"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o consent -x -a "pam fingerprint prompt" -d "How to take consent"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o uv-grace -x -a "0 5s 10s" -d "Reuse a recent scan for the same site"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o default-level -x -a "0 1 2" -d "Default security level for browser-registered passkeys"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o mlock -d "Lock memory against swap (default true)"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o list -d "List stored passkeys, then exit"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o forget -x -d "Delete passkeys by site or credential id prefix"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o auto-approve -d "Approve every request without prompting (testing only)"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o passphrase-fd -x -a "0" -d "Read the vault passphrase from this file descriptor"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o new-passphrase-fd -x -a "0" -d "Read the new passphrase for -rekey from this fd"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o tpm-selftest -d "Seal and unseal a test secret, then exit"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o v -d "Log every CTAPHID frame"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o secrets -d "Expose password vault over org.freedesktop.secrets (default true)"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o broker -d "Enable Unix socket broker on /run/secy/secy.sock"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o broker-socket -r -d "Unix socket path for broker mode"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o broker-user -x -d "Login user authorized for broker SO_PEERCRED and fprintd"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o no-uhid -d "Run broker without opening /dev/uhid"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o version -d "Print version, commit hash and commit date, then exit"
complete -c secy -n "not __fish_seen_subcommand_from password passkey" -o h -d "Print flag defaults and exit"
