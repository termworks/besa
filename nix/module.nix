{ config, lib, pkgs, ... }:

let
  cfg = config.services.besa;
in
{
  options.services.besa = {
    enable = lib.mkEnableOption "besa privileged FIDO2 authenticator and Polkit/PAM credential broker";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The besa package to install and run.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      description = "Login user authorized via SO_PEERCRED and authenticated via Polkit/PAM.";
    };

    socketPath = lib.mkOption {
      type = lib.types.str;
      default = "/run/besa/besa.sock";
      description = "Unix socket path exposed by the broker.";
    };

    passkeyVault = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/besa/vault.pkv.passkey";
      description = "Passkey vault path under /var/lib/besa.";
    };

    passwordVault = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/besa/vault.pkv.password";
      description = "Password vault path under /var/lib/besa.";
    };

    unlockMode = lib.mkOption {
      type = lib.types.enum [ "tpm" "age" "passphrase" "tpm+passphrase" ];
      default = "tpm";
      description = "Unlock mode when initializing the passkey vault.";
    };

    defaultLevel = lib.mkOption {
      type = lib.types.enum [ 0 1 2 3 ];
      default = 0;
      description = "Default security level for newly registered credentials (0=TPM, 1=TPM+PAM, 2=TPM+PAM+phrase, 3=YubiKey).";
    };

    noUHID = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Run broker-only without opening /dev/uhid.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    security.polkit.enable = true;

    users.groups.besa = { };
    users.users.${cfg.user}.extraGroups = [ "besa" ];

    systemd.services.besa = {
      description = "Besa privileged FIDO2 authenticator and Polkit/PAM credential broker";
      after = [ "dbus.service" "polkit.service" "systemd-udevd.service" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        Type = "simple";
        User = "root";
        Group = "besa";
        StateDirectory = "besa";
        StateDirectoryMode = "0700";
        RuntimeDirectory = "besa";
        RuntimeDirectoryMode = "0750";
        ExecStart = lib.concatStringsSep " " (
          [
            "${cfg.package}/bin/besa"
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
