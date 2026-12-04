# secy

TPM-backed FIDO2 passkey authenticator, Freedesktop Secret Service (`org.freedesktop.secrets`), and encrypted password manager for Linux.
`secy serve` registers a virtual USB FIDO2 HID device (`/dev/uhid`) and serves `org.freedesktop.secrets` on the session D-Bus from the same encrypted password vault used by the `secy password` CLI.

Passkeys and passwords live in separate AES-256-GCM vaults sealed to the machine's TPM by default, managed through symmetric CLI groups (`secy password` and `secy passkey`), `org.freedesktop.secrets` clients (`secret-tool`, browsers, desktop apps), or the `secy serve --broker` Unix socket daemon.

## Security levels

Set per entry with `--level` on `add` / `import` (or `-default-level` on `secy serve`):

| Level | Protection | Use case |
|---|---|---|
| `0` (default) | **TPM only** | Zero prompt — API keys, scripts |
| `1` | **TPM + PAM** | Polkit/PAM (`/etc/pam.d/polkit-1`: gaze, fingerprint, password) |
| `2` | **TPM + PAM + passphrase** | Extra per-entry passphrase encrypting the secret inside the vault |

## Usage

```sh
# Initialize vaults (defaults to --unlock tpm)
secy pw init
secy pk init

# Passwords (gopass-style paths & multi-line docs: line 1 = password, lines 2+ = key: value / notes)
secy pw add api/openai                               # level 0 (TPM only)
secy pw edit /work/aws/prod                          # $EDITOR in /dev/shm (RAM-only)
secy pw gen --level=1 bank/login 24                  # level 1 (TPM + PAM)
secy pw ls [work/]                                   # tree view (--table / --json)
secy pw get work/aws/prod                            # line 1 only (script-safe; -c to clip, -f username)
secy pw show work/aws/prod                           # full multi-line document
secy pw mv work/aws archive/aws                      # move entry or folder
secy pw level api/openai 2                           # change entry level (0, 1, or 2)

# Passkeys (natural <site>/<account> tree, optional folder groups via `mv`)
secy pk ls
secy pk mv github.com/alice work
secy pk export --output key.json <ID>
secy pk import --level=1 --input key.json

# Run FIDO2 authenticator + org.freedesktop.secrets daemon
secy serve
```

Options precede positional arguments. Run `secy help`, `secy password --help`, `secy passkey --help`, or `secy serve --help` for full flags.

## Install

### NixOS (recommended)

Enables the system broker (`/run/secy/secy.sock`), `/var/lib/secy`, Polkit policy (`com.termworks.secy.authenticate`), and `/dev/uhid` udev rule:

```nix
# flake.nix
inputs.secy.url = "github:termworks/secy";

# configuration.nix
imports = [ inputs.secy.nixosModules.secy ];
services.secy = {
  enable = true;
  user = "youruser";
};
```

### Build from source

```sh
oslo make build            # static binary at ./secy
# or
go build -o secy ./src
```

Systemd units, udev rules, Polkit policy, shell completions, and the `secy(1)` man page live in [`packaging/`](packaging/README.md).

## Verification

```sh
secy tpm-selftest          # verify /dev/tpmrm0 seal/unseal
oslo make verify           # fmt, vet, unit tests, static build
```

## License

MIT. See [LICENSE](LICENSE).
