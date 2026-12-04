# Packaging files

Reference copies of everything that has to be installed outside the binary.
Distro packages should use these rather than asking users to paste from the
top-level README.

| File | Install to |
|---|---|
| `70-uhid-uaccess.rules` | `/usr/lib/udev/rules.d/` (user-service mode) |
| `70-tpmrm-uaccess.rules` | `/usr/lib/udev/rules.d/` (user-service mode with TPM unlock) |
| `70-uhid-besa.rules` | `/usr/lib/udev/rules.d/` (privileged system-broker mode) |
| `com.termworks.besa.policy` | `/usr/share/polkit-1/actions/` (Polkit/PAM verification for level 1/2) |
| `50-besa-fprintd.rules` | `/etc/polkit-1/rules.d/` (optional direct `-uv fingerprint` mode) |
| `besa.service` | `/usr/lib/systemd/user/` (user-service mode) |
| `besa-system.service` | `/etc/systemd/system/besa.service` (privileged system-broker mode) |
| `user@.service.d-20-memlock.conf` | `/etc/systemd/system/user@.service.d/20-memlock.conf` |
| `besa.1` | `/usr/share/man/man1/besa.1` |
| `completions/besa.bash` | `/usr/share/bash-completion/completions/besa` |
| `completions/_besa` | `/usr/share/zsh/site-functions/_besa` |
| `completions/besa.fish` | `/usr/share/fish/vendor_completions.d/besa.fish` |

For NixOS, `flake.nix` exports `nixosModules.besa` (`services.besa.enable = true; services.besa.user = "<username>";`), which provisions the locked-down broker service, `/var/lib/besa` (`0700`), `/run/besa/besa.sock`, the `com.termworks.besa.authenticate` Polkit policy, and `/dev/uhid` udev rule automatically.

Both udev rules are mandatory for the features they enable, not optional
extras. A package that installs only the binary will look broken: `/dev/uhid`
is root-only and `/dev/tpmrm0` is `root:tss`.

The `user@.service.d` drop-in raises the locked-memory ceiling. It is separate
because a user unit cannot raise a hard rlimit above the one the
`systemd --user` manager holds, so `LimitMEMLOCK` in `besa.service` is
silently ignored without it. It also needs a reboot, since that manager
commonly survives a logout.

### Man page and completions

`besa.1` is hand-written, not generated from `-h`. Gzip it at package
build time if the distro expects `.1.gz`.

From a checkout, without installing:

```sh
man ./packaging/besa.1
```

Completions can be loaded the same way:

```sh
# bash
source packaging/completions/besa.bash

# zsh — before compinit, or in a new shell after:
fpath=("$PWD/packaging/completions" $fpath)

# fish
mkdir -p ~/.config/fish/completions
cp packaging/completions/besa.fish ~/.config/fish/completions/
```
