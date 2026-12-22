# libredev flake (spec 19 packaging, flake plan section 4).
#
# Outputs per default system:
#   packages.libredev        the `libredev` CLI/control-plane binary
#   packages.libredev-agent  the workspace agent binary
#   packages.site            the static SvelteKit site (site/out equivalent)
#   packages.container       a streamable OCI image of the control plane
#
# The Rust toolchain everywhere inside Nix (builds and devShells) comes from
# rust-overlay resolved through rust-toolchain.toml, so `nix build`, `nix
# develop`, rustup users, and CI all compile with the same pinned compiler.
#
# flake.lock is not committed. Generate it with `nix flake update`, then run
# `nix flake check` to validate this file. The site npmDepsHash placeholder
# below must be replaced with the hash reported by Nix before site builds can
# succeed.
#
# Known follow-ups (each blocked on code that does not exist yet; do not
# fake them here):
#   - Embedded site: `packages.libredev` builds the slim profile. The fat
#     build (cargo feature `embed-site` plus LIBREDEV_SITE_OUT pointing at
#     packages.site) lands with the server-side site embedding, which is a
#     placeholder feature until then (crates/libredev-server/Cargo.toml).
#   - Starter templates: once the template lane lands templates/docker-local
#     in the tree, add a `templates` derivation installing it to
#     share/libredev/templates/docker-local and extend the container's
#     contents, mirroring the Dockerfile's
#     /usr/local/share/libredev/templates/docker-local.
#   - Workspace membership: the Dockerfile-style `crates/*` glob means new
#     members are covered by rustSrc the moment they exist; a crate created
#     after this file (for example a mesh-proto crate) needs no flake edit
#     unless its build requires new native inputs.
{
  description = "libredev: self-hosted dev environments (control plane, agent, site, container)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    crane.url = "github:ipetkov/crane";
    crane.inputs.nixpkgs.follows = "nixpkgs";
    rust-overlay.url = "github:oxalica/rust-overlay";
    rust-overlay.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    { self
    , nixpkgs
    , flake-utils
    , crane
    , rust-overlay
    }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        inherit (pkgs) lib;

        # The exact toolchain pinned by rust-toolchain.toml (channel,
        # components, profile), via rust-overlay. Same file rustup and CI
        # read, so there is one toolchain truth.
        rustToolchain = rust-overlay.rust-bin.${system}.fromRustupToolchainFile ./rust-toolchain.toml;
        craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;

        # Workspace source: Rust inputs only, so site churn never busts the
        # cargo build cache. ./crates covers every workspace member (the
        # root Cargo.toml uses the crates/* glob), including crates added
        # after this file.
        rustSrc = lib.cleanSourceWith {
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./rust-toolchain.toml
              ./crates
            ];
          };
          # Generated trees never belong in a Nix build input.
          filter = path: type:
            !(lib.strings.hasInfix "/target" path
              || lib.strings.hasInfix "/node_modules" path);
        };

        commonArgs = {
          src = rustSrc;
          strictDeps = true;
          # rustls-only dependency policy (spec 17): deliberately no openssl.
          nativeBuildInputs = [ pkgs.pkg-config ];
          # Tests need a docker daemon (testcontainers) and PostgreSQL, which
          # the Nix sandbox has no network access to. Spec 19 section 4
          # sanctions skipping them here: the CI `test` job runs the full
          # suite, this flake builds and installs only.
          doCheck = false;
        };

        cargoArtifacts = craneLib.buildDepsOnly commonArgs;

        libredev = craneLib.buildPackage (commonArgs // {
          inherit cargoArtifacts;
          cargoBuildCommand = "cargo build --offline --release --locked -p libredev-cli";
          # The workspace root is virtual, so cargo's default install path
          # does not work; install the built release binary directly from
          # crane's CARGO_TARGET_DIR.
          installPhase = ''
            runHook preInstall
            install -Dm 0755 target/release/libredev "$out/bin/libredev"
            runHook postInstall
          '';
          meta.mainProgram = "libredev";
        });

        libredev-agent = craneLib.buildPackage (commonArgs // {
          inherit cargoArtifacts;
          cargoBuildCommand = "cargo build --offline --release --locked -p libredev-agent";
          installPhase = ''
            runHook preInstall
            install -Dm 0755 target/release/libredev_agent "$out/bin/libredev_agent"
            runHook postInstall
          '';
          meta.mainProgram = "libredev_agent";
        });

        # Frontend build (mirrors what the Dockerfile stage 1 produces).
        # npmDepsHash is a placeholder until the first online `nix flake
        # update`/build resolves pnpm-lock.yaml (see header note); replace
        # the placeholder with the hash Nix reports, never an invented one.
        site = pkgs.buildNpmPackage {
          pname = "libredev-site";
          version = "0.1.0";
          src = lib.cleanSourceWith {
            src = ./site;
            filter = path: type:
              !(lib.strings.hasInfix "/node_modules" path
                || lib.strings.hasInfix "/.svelte-kit" path
                || lib.strings.hasInfix "/out" path
                || lib.strings.hasInfix "/dist" path);
          };
          npmDepsHash = lib.fakeSha256;
          installPhase = ''
            runHook preInstall
            mkdir -p "$out"
            cp -r out/. "$out/"
            runHook postInstall
          '';
        };

        migrations = pkgs.runCommand "libredev-migrations" { }
          ''
            mkdir -p "$out/share/libredev/migrations"
            cp ${./crates/libredev-db/migrations}/*.sql "$out/share/libredev/migrations/"
          '';

        # Streamable image: `docker load < nix build .#container`. The
        # Dockerfile remains the canonical image for registries (spec 19);
        # this output exists for hermetic local boots and airgap imports.
        container = pkgs.dockerTools.streamLayeredImage {
          name = "libredev";
          tag = "latest";
          contents = [
            libredev
            libredev-agent
            migrations
            pkgs.cacert
            pkgs.iana-etc
          ];
          extraLayers = [
            # CLI session/config store root (XDG default $HOME/.config/
            # libredev, specs 22/11) owned by uid/gid 1000, matching the
            # Dockerfile's USER and the Helm podSecurityContext. The
            # read-only-image rule applies here too: nothing writable
            # exists outside this layer.
            (pkgs.runCommand "libredev-home-layer"
              {
                nativeBuildInputs = [ pkgs.fakeroot ];
              }
              ''
                mkdir -p "$PWD/home/libredev/.config/libredev"
                chmod -R 0755 "$PWD/home"
                chown -R 1000:1000 "$PWD/home"
              ''
            )
          ];
          config = {
            # Mirrors the Dockerfile runtime ENV. Health and metrics restate
            # the binding F7 defaults (health 9120, Prometheus metrics 9121,
            # metrics off) so both images document the same operational
            # listeners. The slim Nix binaries embed neither site nor
            # templates; see the header follow-ups.
            Env = [
              "HOME=/home/libredev"
              "LIBREDEV_HTTP_ADDRESS=0.0.0.0:3001"
              "LIBREDEV_MIGRATIONS_DIR=${migrations}/share/libredev/migrations"
              "LIBREDEV_URL=http://127.0.0.1:3001"
              "LIBREDEV_HEALTHCHECK_ADDRESS=127.0.0.1:9120"
              "LIBREDEV_METRICS_ADDRESS=127.0.0.1:9121"
              "LIBREDEV_METRICS_ENABLE=false"
            ];
            # The store path is fixed for all consumers of the same nix
            # build, so baking it in is safe here; registry images use the
            # stable /usr/local/bin path instead.
            Entrypoint = [ "${libredev}/bin/libredev" ];
            Cmd = [ "server" ];
            User = "1000:1000";
            # Only 3001 is exposed, matching the Dockerfile: the operational
            # listeners (health 9120, metrics 9121) bind to 127.0.0.1 inside
            # the container, so mapping them could never reach anything.
            ExposedPorts = {
              "3001/tcp" = { };
            };
            Labels = {
              "org.opencontainers.image.title" = "libredev";
              "org.opencontainers.image.licenses" = "AGPL-3.0-only";
              "org.opencontainers.image.source" = "https://github.com/willuhmjs/libredev";
            };
          };
        };
      in
      {
        packages = {
          libredev = libredev;
          libredev-agent = libredev-agent;
          site = site;
          container = container;
          default = libredev;
        };

        devShells.default = pkgs.mkShell {
          inputsFrom = [ cargoArtifacts ];
          packages = [
            # Exactly the rust-toolchain.toml pin (rustc, cargo, rustfmt,
            # clippy), no rustup resolution in-sandbox.
            rustToolchain
            pkgs.rust-analyzer
            pkgs.cargo-deny
            pkgs.just
            pkgs.nodejs_22
            pkgs.pnpm
            pkgs.helm
            pkgs.kind
            pkgs.kubectl
          ];
          # Dev serves the live site build, so LIBREDEV_SITE_OUT stays empty;
          # the packaged derivations point it at ${packages.<system>.site}.
          env.LIBREDEV_SITE_OUT = "";
        };
      });
}
