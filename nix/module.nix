{ config, lib, pkgs, ... }:

let
  cfg = config.services.secy;
in
{
  options.services.secy = {
    enable = lib.mkEnableOption "secy privileged FIDO2 authenticator and Polkit/PAM credential broker";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The secy package to install and run.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      description = "Login user authorized via SO_PEERCRED and authenticated via Polkit/PAM.";
    };

    socketPath = lib.mkOption {
      type = lib.types.str;
      default = "/run/secy/secy.sock";
      description = "Unix socket path exposed by the broker.";
    };

    passkeyVault = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/secy/vault.pkv.passkey";
      description = "Passkey vault path under /var/lib/secy.";
    };

    passwordVault = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/secy/vault.pkv.password";
      description = "Password vault path under /var/lib/secy.";
    };

    unlockMode = lib.mkOption {
      type = lib.types.enum [ "tpm" "passphrase" "tpm+passphrase" ];
      default = "tpm";
      description = "Unlock mode when initializing the passkey vault.";
    };

    defaultLevel = lib.mkOption {
      type = lib.types.enum [ 0 1 2 ];
      default = 0;
      description = "Default security level for newly browser-registered passkeys (0=TPM, 1=TPM+PAM, 2=TPM+PAM+phrase).";
    };

    noUHID = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Run broker-only without opening /dev/uhid.";
    };
  };

  config = lib.mkIf cfg.enable {
    # Installs the secy binary plus share/polkit-1/actions/com.termworks.secy.policy.
    environment.systemPackages = [ cfg.package ];

    security.polkit.enable = true;

    users.groups.secy = { };
    # Group membership grants connect access to /run/secy/secy.sock only; /var/lib/secy is 0700.
    users.users.${cfg.user}.extraGroups = [ "secy" ];

    systemd.services.secy = {
      description = "Secy privileged FIDO2 authenticator and Polkit/PAM credential broker";
      after = [ "dbus.service" "polkit.service" "systemd-udevd.service" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        Type = "simple";
        User = "root";
        Group = "secy";
        StateDirectory = "secy";
        StateDirectoryMode = "0700";
        RuntimeDirectory = "secy";
        RuntimeDirectoryMode = "0750";
        ExecStart = lib.concatStringsSep " " (
          [
            "${cfg.package}/bin/secy"
            "serve"
            "--broker"
            "--broker-socket"
            cfg.socketPath
            "--broker-user"
            cfg.user
            "--vault"
            cfg.passkeyVault
            "--password-vault"
            cfg.passwordVault
            "-unlock"
            cfg.unlockMode
            "-default-level"
            (toString cfg.defaultLevel)
            "-uv"
            "polkit"
            "-uv-strict"
            "-consent"
            "pam"
          ]
          ++ lib.optionals cfg.noUHID [ "-no-uhid" ]
        );
        Restart = "on-failure";
        RestartSec = 5;
        LimitCORE = 0;
        LimitMEMLOCK = "64M";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        RestrictRealtime = true;
        LockPersonality = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        DevicePolicy = "closed";
        DeviceAllow = [ "/dev/tpmrm0 rw" ] ++ lib.optionals (!cfg.noUHID) [ "/dev/uhid rw" ];
      };
    };
  };
}
