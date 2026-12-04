{ config, lib, pkgs, ... }:

let
  cfg = config.services.secy;
in
{
  options.services.secy = {
    enable = lib.mkEnableOption "secy privileged FIDO2 authenticator and credential broker";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The secy package to install and run.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      description = "Login user authorized via SO_PEERCRED and verified via fprintd.";
    };

    socketPath = lib.mkOption {
      type = lib.types.str;
      default = "/run/secy/secy.sock";
      description = "Unix socket path exposed by the broker.";
    };

    passkeyVault = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/secy/vault.pkv";
      description = "Passkey vault path owned exclusively by the secy system user.";
    };

    passwordVault = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/secy/vault.pkv.passwords";
      description = "Password vault path owned exclusively by the secy system user.";
    };

    unlockMode = lib.mkOption {
      type = lib.types.enum [ "tpm" "passphrase" "tpm+passphrase" ];
      default = "tpm";
      description = "Unlock mode when initializing the passkey vault.";
    };

    noUHID = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Run broker-only without opening /dev/uhid.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    users.groups.secy = { };
    users.users.secy = {
      isSystemUser = true;
      group = "secy";
      extraGroups = [ "tss" ];
    };
    # Group membership grants connect access to /run/secy/secy.sock only; /var/lib/secy is 0700.
    users.users.${cfg.user}.extraGroups = [ "secy" ];

    services.fprintd.enable = lib.mkDefault true;

    services.udev.extraRules = lib.mkIf (!cfg.noUHID) ''
      KERNEL=="uhid", SUBSYSTEM=="misc", GROUP="secy", MODE="0660"
    '';

    security.polkit.extraRules = ''
      polkit.addRule(function(action, subject) {
        if (action.id == "net.reactivated.fprint.device.verify" &&
            subject.user == "secy") {
          return polkit.Result.YES;
        }
      });
    '';

    systemd.services.secy = {
      description = "Secy privileged FIDO2 authenticator and credential broker";
      after = [ "dbus.service" "systemd-udevd.service" ];
      wants = [ "fprintd.service" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        Type = "simple";
        User = "secy";
        Group = "secy";
        SupplementaryGroups = [ "tss" ];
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
            "-uv"
            "fingerprint"
            "-uv-strict"
            "-consent"
            "fingerprint"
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
