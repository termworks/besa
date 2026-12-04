{
  description = "besa software FIDO2 authenticator, PQ age vault, and secret manager for Linux";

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
          services.besa.package = pkgs.lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.besa;
        };
    in
    {
      nixosModules.besa = nixosModule;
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
        besa = buildGoModule {
          pname = "besa";
          inherit version;
          src = lib.cleanSource ./.;
          vendorHash = "sha256-eWTKCIQOoMQqzETCB/SLkoWfrWkyLIdAkWW+p0JWgwo=";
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
            mv "$out/bin/src" "$out/bin/besa"
            install -Dm644 packaging/besa.1 "$out/share/man/man1/besa.1"
            install -Dm644 packaging/completions/besa.bash "$out/share/bash-completion/completions/besa"
            install -Dm644 packaging/completions/_besa "$out/share/zsh/site-functions/_besa"
            install -Dm644 packaging/completions/besa.fish "$out/share/fish/vendor_completions.d/besa.fish"
            install -Dm644 packaging/besa.service "$out/lib/systemd/user/besa.service"
            substituteInPlace "$out/lib/systemd/user/besa.service" \
              --replace-fail "%h/.local/bin/besa" "$out/bin/besa"
            install -Dm644 packaging/70-uhid-uaccess.rules "$out/lib/udev/rules.d/70-uhid-uaccess.rules"
            install -Dm644 packaging/70-tpmrm-uaccess.rules "$out/lib/udev/rules.d/70-tpmrm-uaccess.rules"
            install -Dm644 packaging/com.termworks.besa.policy "$out/share/polkit-1/actions/com.termworks.besa.policy"
          '';
          doInstallCheck = true;
          nativeInstallCheckInputs = [ pkgs.binutils ];
          installCheckPhase = ''
            runHook preInstallCheck
            "$out/bin/besa" version | grep -q "^besa v${version} "
            "$out/bin/besa" -version | grep -q "^besa v${version} "
            "$out/bin/besa" help 2>&1 | grep -q "password"
            "$out/bin/besa" help 2>&1 | grep -q "passkey"
            "$out/bin/besa" serve -h 2>&1 | grep -q -- "-vault"
            if readelf -l "$out/bin/besa" | grep -q 'program interpreter'; then
              echo "error: besa requests a dynamic loader" >&2
              exit 1
            fi
            if readelf -d "$out/bin/besa" 2>/dev/null | grep -q NEEDED; then
              echo "error: besa has dynamic dependencies" >&2
              exit 1
            fi
            runHook postInstallCheck
          '';
          meta = {
            description = "Post-quantum age, TPM 2.0, and FIDO2 credential manager for Linux";
            homepage = "https://github.com/termworks/besa";
            license = lib.licenses.mit;
            mainProgram = "besa";
            platforms = lib.platforms.linux;
          };
        };
        besaApp = {
          type = "app";
          program = "${besa}/bin/besa";
          meta.description = "Run besa";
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
          inherit besa;
          default = besa;
        };
        apps = {
          besa = besaApp;
          default = besaApp;
        };
        checks = { inherit besa; };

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
