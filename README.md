# besa

*From Albanian **besa** — a pledge of honour; trust.*

Post-quantum `age`, TPM 2.0, and FIDO2 credential manager for Linux.
`besa serve` registers a virtual USB FIDO2 HID device (`/dev/uhid`) and exposes `org.freedesktop.secrets` on the session D-Bus from the same encrypted password vault used by the `besa pw` / `besa pk` CLI.

Vaults (`vault.pkv.password` and `vault.pkv.passkey`) support multi-recipient **Post-Quantum `age`** (`ML-KEM-768 + X25519`, `age1pq1...`): sealed to each machine's TPM for tap-free daily use and encrypted to your YubiKey (`age1tagpq1...` / `age1yubikey1...`) for multi-PC portability and zero lock-in recovery (`age -d`).

## Security levels

Set per entry with `--level` on `add`/`generate`/`edit` or change anytime with `level`:

| Level | Encryption & gate | Use case |
|---|---|---|
| `0` (default) | **TPM L0 (`age1pq1...`) + YubiKey** | Instant unlock — API keys, scripts |
| `1` | **TPM L1 (`PolicySigned`, PAM gaze/fprintd) + YubiKey** | Separate ciphertext; TPM enforces root Polkit signature after PAM |
| `2` | **Per-entry passphrase + PAM** | Inner AES-256-GCM (+ YubiKey PQ `age` recovery via `--recover`); stops even root + TPM |
| `3` | **YubiKey-only PQ `age`** | No TPM recipient — physical YubiKey required |

## Usage

```sh
# Initialize PQ age vaults (TPM + YubiKey; optional --pcr 7 for Secure Boot)
besa pw init --unlock age --recipient age1tagpq1...
besa pk init --unlock age --recipient age1tagpq1...

# Enroll a second PC (one YubiKey tap adds its L0+L1 PQ TPM keys) and sync over git
besa pw enroll --identity ~/.local/share/besa/identity.txt
besa pw recipients                                    # inspect recipients & PQ audit
besa sync                                             # fetch, merge diverged vaults in RAM, commit, push
besa pw merge /path/to/other/vault.pkv.password       # manual per-entry merge by UpdatedAt + tombstones

# Passwords (gopass-style paths & multi-line docs: line 1 = password, lines 2+ = key: value / notes)
besa pw add api/openai                                # level 0 (TPM only)
besa pw edit /work/aws/prod                           # $EDITOR in /dev/shm (RAM-only)
besa pw gen --level=1 bank/login 24                   # level 1 (PolicySigned TPM + PAM)
besa pw add --level=3 crypto/seed                     # level 3 (YubiKey-only PQ age)
besa pw ls [work/]                                    # tree view (--table / --json)
besa pw get work/aws/prod                             # line 1 only (-c to clip, -f username)
besa pw show work/aws/prod                            # full multi-line document
besa pw mv work/aws archive/aws                       # move entry or folder
besa pw level api/openai 2                            # change entry level (supports globs & folders, e.g. 'devices/*/bresilla' 0)

# Passkeys (natural <site>/<account> tree, optional groups via `mv`)
besa pk ls
besa pk mv github.com/alice work
besa pk export --output key.json <ID>
besa pk import --level=1 --input key.json

# Run FIDO2 authenticator + org.freedesktop.secrets daemon
besa serve
```

Options precede positional arguments. Run `besa help`, `besa pw --help`, `besa pk --help`, or `besa serve --help` for full flags.

## Install

### NixOS (recommended)

Enables the privileged system broker (`/run/besa/besa.sock`), `/var/lib/besa` (`0700`, including root-only `PolicySigned` L1 signing key), Polkit policy (`com.termworks.besa.authenticate`), and `/dev/uhid` udev rule:

```nix
# flake.nix
inputs.besa.url = "github:termworks/besa";

# configuration.nix
imports = [ inputs.besa.nixosModules.besa ];
services.besa = {
  enable = true;
  user = "youruser";
};
```

### Build from source

```sh
oslo make build            # static binary at ./besa
# or
go build -o besa ./src
```

Systemd units, udev rules, Polkit policy, shell completions, and the `besa(1)` man page live in [`packaging/`](packaging/README.md).

## Verification

```sh
besa tpm-selftest          # verify /dev/tpmrm0 seal/unseal
oslo make verify           # fmt, vet, unit tests, static build
```

## License

MIT. See [LICENSE](LICENSE).
