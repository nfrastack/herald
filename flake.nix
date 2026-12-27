{
  description = "Herald - Dynamic DNS management for Docker, Traefik, Files, Remote sources, Tailscale, and ZeroTier/ZT-Net networks";

  nixConfig = {
    extra-substituters = [ "https://nfrastack.cachix.org" ];
    extra-trusted-public-keys = [ "nfrastack.cachix.org-1:1Hj88sUMULFpRdmJOQ8tk/N/THHL/lvMwluFib4TrXU=" ];
  };

  inputs = { nixpkgs.url = "nixpkgs/nixos-unstable"; };
  outputs = { self, nixpkgs }:
    let
      heraldVersion = "3.1.0b";

      goVersion = "1.27.5";

      goMajorMinor = nixpkgs.lib.versions.majorMinor goVersion;
      goAttr = "go_${nixpkgs.lib.replaceStrings ["."] ["_"] goMajorMinor}";
      goBuilder = "buildGo${nixpkgs.lib.replaceStrings ["."] [""] goMajorMinor}Module";

      goOverrideHash = "sha256-cri6xmlmaxpycG8HA7q/iTbzFhg6/UzcR5rbKlmzR3k=";

      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
      nixpkgsFor = forAllSystems (system: import nixpkgs {
        inherit system;
        overlays = [
          (final: prev:
            let stock = prev.${goAttr}; in
            {
              ${goAttr} =
                if nixpkgs.lib.versionOlder stock.version goVersion then
                  stock.overrideAttrs (old: {
                    version = goVersion;
                    src = final.fetchurl {
                      url = "https://go.dev/dl/go${goVersion}.src.tar.gz";
                      hash = goOverrideHash;
                    };
                  })
                else
                  stock;
              go = final.${goAttr};
              buildGoModule = prev.${goBuilder};
            })
        ];
      });
    in {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgsFor.${system};
          buildDate = pkgs.runCommand "build-date" {} ''
            date -u +%Y-%m-%dT%H:%M:%SZ > $out
          '';
          buildDateStr = builtins.readFile buildDate;
          buildCommit =
            if self ? dirtyShortRev && self.dirtyShortRev != null then self.dirtyShortRev
            else if self ? shortRev && self.shortRev != null then self.shortRev
            else "unknown";
        in assert nixpkgs.lib.assertMsg
          (!(nixpkgs.lib.versionOlder (pkgs.${goAttr}.version or "0") goVersion))
          "Go toolchain too old: ${goAttr} provides ${pkgs.${goAttr}.version or "missing"}, herald needs >= ${goVersion}";
        {
          herald = pkgs.buildGoModule {
            pname = "herald";
            version = "${heraldVersion}-${buildCommit}";
            src = self;
            modRoot = "src";

            meta = {
              description = "Herald - Dynamic DNS record management for modern infrastructure. Supports Docker, Traefik, File, Remote, Tailscale, and ZeroTier/ZT-Net poll providers.";
              homepage = "https://github.com/nfrastack/herald";
              license = "AGPL-3.0-or-later";
              mainProgram = "herald";
              maintainers = [
                {
                  name = "nfrastack";
                  email = "code@nfrastack.com";
                  github = "nfrastack";
                }
              ];
            };

            ldflags = [
              "-s"
              "-w"
              "-X main.Version=${heraldVersion}"
              "-X main.buildCommit=${buildCommit}"
              "-X main.BuildTime=${buildDateStr}"
            ];

            vendorHash = "sha256-BMVRxvfOPT7NCJyC0U+k+H+P795w/0abFeMRZCCWR44=";
          };
          default = self.packages.${system}.herald;
        });

      devShells = forAllSystems (system:
        let pkgs = nixpkgsFor.${system};
        in {
          default = pkgs.mkShell {
            buildInputs = with pkgs; [
              gnumake
              go
              govulncheck
            ];
          };
        });

      devShell = forAllSystems (system: self.devShells.${system}.default);

      nixosModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.services.herald;
        in {
          options.services.herald = {
            enable = lib.mkEnableOption "Enable the Herald DNS management service";

            service.enable = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = "Enable the systemd service for Herald";
            };

            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.herald;
              description = "Herald package to use";
            };

            configFile = lib.mkOption {
              type = lib.types.str;
              default = "herald.yml";
              description = "Path to the YAML configuration file";
            };

            general = lib.mkOption {
              type = lib.types.attrsOf lib.types.anything;
              default = {
                log_level = "verbose";
                log_timestamps = true;
                dry_run = false;
              };
              description = "Global application settings including log level and dry run mode";
            };

            defaults = lib.mkOption {
              type = lib.types.attrsOf lib.types.anything;
              default = {};
              description = "Default record settings applied to all domains";
            };

            inputs = lib.mkOption {
              type = lib.types.attrsOf (lib.types.attrsOf lib.types.anything);
              default = {};
              description = "Input provider configurations for Docker, Traefik, File, Remote, etc.";
            };

            outputs = lib.mkOption {
              type = lib.types.attrsOf (lib.types.attrsOf lib.types.anything);
              default = {};
              description = "Output configurations for hosts files, JSON exports, zone files, etc.";
            };

            domains = lib.mkOption {
              type = lib.types.attrsOf lib.types.anything;
              default = {};
              description = "Domain configurations with input/output profile associations";
            };

            api = lib.mkOption {
              type = lib.types.attrsOf lib.types.anything;
              default = {};
              description = "API server configuration for receiving DNS records from remote instances";
            };

            include = lib.mkOption {
              type = with lib.types; nullOr (either str (listOf str));
              default = null;
              description = "Additional YAML configuration files to include";
            };

            stateDir = lib.mkOption {
              type = with lib.types; nullOr str;
              default = null;
              description = "Directory for operational state (presence tracking). Falls back to /var/lib/herald";
            };

            staleAfter = lib.mkOption {
              type = with lib.types; nullOr str;
              default = null;
              description = "Warn on records unseen longer than this (eg 720h).";
            };
          };

          config = lib.mkIf cfg.enable {
            environment.systemPackages = [ cfg.package ];

            environment.etc."${lib.removePrefix "/etc/" cfg.configFile}".source =
              let
                yaml = pkgs.formats.yaml { };
                configData =
                  (if cfg.general != {} then { general = cfg.general; } else {})
                  // (if cfg.defaults != {} then { defaults = cfg.defaults; } else {})
                  // (if cfg.inputs != {} then { inputs = cfg.inputs; } else {})
                  // (if cfg.outputs != {} then { outputs = cfg.outputs; } else {})
                  // (if cfg.domains != {} then { domains = cfg.domains; } else {})
                  // (if cfg.api != {} then { api = cfg.api; } else {})
                  // (if cfg.include != null then { include = cfg.include; } else {})
                  // (if cfg.stateDir != null then { state_dir = cfg.stateDir; } else {})
                  // (if cfg.staleAfter != null then { stale_after = cfg.staleAfter; } else {});
              in yaml.generate "herald.yml" configData;

            systemd.services.herald = lib.mkIf cfg.service.enable {
              description = "Herald DNS Management Service";
              wantedBy = [ "multi-user.target" ];
              restartTriggers = [
                cfg.package
                config.environment.etc."${lib.removePrefix "/etc/" cfg.configFile}".source
                "${cfg.package.outPath}"
              ];
              serviceConfig = {
                ExecStart = "${cfg.package}/bin/herald -config /etc/${cfg.configFile}";
                User = "root";
                Group = "root";
                Restart = "always";
                RestartSec = "10s";
                StandardOutput = "journal";
                StandardError = "journal";
                SyslogIdentifier = "herald";
                StateDirectory = "herald";
              };
            };
          };
        };
    };
}
