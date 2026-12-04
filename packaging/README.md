# Packaging files

Reference copies of everything that has to be installed outside the binary.
Distro packages should use these rather than asking users to paste from the
top-level README.

| File | Install to |
|---|---|
| `70-uhid-uaccess.rules` | `/usr/lib/udev/rules.d/` (user-service mode) |
| `70-tpmrm-uaccess.rules` | `/usr/lib/udev/rules.d/` (user-service mode with TPM unlock) |
| `70-uhid-secy.rules` | `/usr/lib/udev/rules.d/` (privileged system-broker mode) |
| `com.termworks.secy.policy` | `/usr/share/polkit-1/actions/` (Polkit/PAM verification for level 1/2) |
| `50-secy-fprintd.rules` | `/etc/polkit-1/rules.d/` (optional direct `-uv fingerprint` mode) |
| `secy.service` | `/usr/lib/systemd/user/` (user-service mode) |
| `secy-system.service` | `/etc/systemd/system/secy.service` (privileged system-broker mode) |
| `user@.service.d-20-memlock.conf` | `/etc/systemd/system/user@.service.d/20-memlock.conf` |
| `secy.1` | `/usr/share/man/man1/secy.1` |
| `completions/secy.bash` | `/usr/share/bash-completion/completions/secy` |
| `completions/_secy` | `/usr/share/zsh/site-functions/_secy` |
| `completions/secy.fish` | `/usr/share/fish/vendor_completions.d/secy.fish` |

For NixOS, `flake.nix` exports `nixosModules.secy` (`services.secy.enable = true; services.secy.user = "<username>";`), which provisions the locked-down broker service, `/var/lib/secy` (`0700`), `/run/secy/secy.sock`, the `com.termworks.secy.authenticate` Polkit policy, and `/dev/uhid` udev rule automatically.

Both udev rules are mandatory for the features they enable, not optional
extras. A package that installs only the binary will look broken: `/dev/uhid`
is root-only and `/dev/tpmrm0` is `root:tss`.

The `user@.service.d` drop-in raises the locked-memory ceiling. It is separate
because a user unit cannot raise a hard rlimit above the one the
`systemd --user` manager holds, so `LimitMEMLOCK` in `secy.service` is
silently ignored without it. It also needs a reboot, since that manager
commonly survives a logout.

### Man page and completions

`secy.1` is hand-written, not generated from `-h`. Gzip it at package
build time if the distro expects `.1.gz`.

From a checkout, without installing:

```sh
man ./packaging/secy.1
```

Completions can be loaded the same way:

```sh
# bash
source packaging/completions/secy.bash

# zsh — before compinit, or in a new shell after:
fpath=("$PWD/packaging/completions" $fpath)

# fish
mkdir -p ~/.config/fish/completions
cp packaging/completions/secy.fish ~/.config/fish/completions/
```
