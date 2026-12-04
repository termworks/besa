{
  description = "secy software FIDO2 authenticator for Linux";

  nixConfig = {
    extra-substituters = [ "https://cache.bresilla.com/bresilla" ];
    extra-trusted-public-keys = [
      "bresilla:zsecaZYIrjCJQS4AuGPmEVU5PRkiMmB/Mds3KaCzTvE="
    ];
  };

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    { self, nixpkgs, flake-utils, ... }:
    let
      nixosModule =
        { pkgs, ... }:
        {
          imports = [ ./nix/module.nix ];
          services.secy.package = pkgs.lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.secy;
        };
    in
    {
      nixosModules.secy = nixosModule;
      nixosModules.default = nixosModule;
    }
    // flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" ] (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        lib = pkgs.lib;
        goToolchain = pkgs.go_1_27;
        buildGoModule = pkgs.buildGoModule.override { go = goToolchain; };
        version = builtins.head (builtins.match
          ''.*version[[:space:]]*=[[:space:]]*"([^"]+)".*''
          (builtins.readFile ./src/main.go));
        commitDate =
          if self ? lastModifiedDate then
            "${builtins.substring 0 4 self.lastModifiedDate}-${builtins.substring 4 2 self.lastModifiedDate}-${builtins.substring 6 2 self.lastModifiedDate}"
          else
            null;
        secy = buildGoModule {
          pname = "secy";
          inherit version;
          src = lib.cleanSource ./.;
          vendorHash = "sha256-xWGXWmJAtlx+bx90iV9KlvesLQ9GAbtVpFrBGf745Es=";
          subPackages = [ "src" ];
          env.CGO_ENABLED = "0";
          ldflags =
            [
              "-s"
              "-w"
              "-X"
              "main.version=v${version}"
            ]
            ++ lib.optionals (self ? shortRev) [
              "-X"
              "main.commit=${self.shortRev}"
            ]
            ++ lib.optionals (commitDate != null) [
              "-X"
              "main.commitDate=${commitDate}"
            ];
          doCheck = false;
          postInstall = ''
            mv "$out/bin/src" "$out/bin/secy"
            install -Dm644 packaging/secy.1 "$out/share/man/man1/secy.1"
            install -Dm644 packaging/completions/secy.bash "$out/share/bash-completion/completions/secy"
            install -Dm644 packaging/completions/_secy "$out/share/zsh/site-functions/_secy"
            install -Dm644 packaging/completions/secy.fish "$out/share/fish/vendor_completions.d/secy.fish"
            install -Dm644 packaging/secy.service "$out/lib/systemd/user/secy.service"
            substituteInPlace "$out/lib/systemd/user/secy.service" \
              --replace-fail "%h/.local/bin/secy" "$out/bin/secy"
            install -Dm644 packaging/70-uhid-uaccess.rules "$out/lib/udev/rules.d/70-uhid-uaccess.rules"
            install -Dm644 packaging/70-tpmrm-uaccess.rules "$out/lib/udev/rules.d/70-tpmrm-uaccess.rules"
            install -Dm644 packaging/com.termworks.secy.policy "$out/share/polkit-1/actions/com.termworks.secy.policy"
          '';
          doInstallCheck = true;
          nativeInstallCheckInputs = [ pkgs.binutils ];
          installCheckPhase = ''
            runHook preInstallCheck
            "$out/bin/secy" version | grep -q "^secy v${version} "
            "$out/bin/secy" -version | grep -q "^secy v${version} "
            "$out/bin/secy" help 2>&1 | grep -q "password"
            "$out/bin/secy" help 2>&1 | grep -q "passkey"
            "$out/bin/secy" serve -h 2>&1 | grep -q -- "-vault"
            if readelf -l "$out/bin/secy" | grep -q 'program interpreter'; then
              echo "error: secy requests a dynamic loader" >&2
              exit 1
            fi
            if readelf -d "$out/bin/secy" 2>/dev/null | grep -q NEEDED; then
              echo "error: secy has dynamic dependencies" >&2
              exit 1
            fi
            runHook postInstallCheck
          '';
          meta = {
            description = "Software FIDO2 authenticator for Linux";
            homepage = "https://github.com/termworks/secy";
            license = lib.licenses.mit;
            mainProgram = "secy";
            platforms = lib.platforms.linux;
          };
        };
        secyApp = {
          type = "app";
          program = "${secy}/bin/secy";
          meta.description = "Run secy";
        };
        buildTools = [
          goToolchain
          pkgs.govulncheck
          pkgs.actionlint
          pkgs.gopls
          pkgs.gotools
          pkgs.go-tools
          pkgs.golangci-lint
          pkgs.delve
        ];
      in
      {
        packages = {
          inherit secy;
          default = secy;
        };
        apps = {
          secy = secyApp;
          default = secyApp;
        };
        checks = { inherit secy; };

        devShells.ci = pkgs.mkShell {
          packages = buildTools;
          GOTOOLCHAIN = "local";
        };

        devShells.default = pkgs.mkShell {
          packages =
            buildTools
            ++ [
              pkgs.binutils
              pkgs.git-cliff
              pkgs.gh
            ];
          CGO_ENABLED = "0";
          GOTOOLCHAIN = "local";
        };
      }
    );
}
