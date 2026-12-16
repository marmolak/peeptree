{
  description = "Peeptree: read-only flat FUSE view of a directory tree, for forensics";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay }:
    let
      lib = nixpkgs.lib;
      # Hosts the cross build runs on (NixOS machines).
      systems = [ "x86_64-linux" "aarch64-linux" ];

      # Release targets: rust target triple -> package name suffix.
      targets = {
        # macOS 27 runs only on Apple Silicon, so there is no x86_64 macOS build.
        "aarch64-apple-darwin" = "aarch64-darwin";
        "x86_64-unknown-linux-musl" = "x86_64-linux-musl";
        "aarch64-unknown-linux-musl" = "aarch64-linux-musl";
      };
      # Targets packed by `nix build .#release`, like cross/release.sh.
      releaseTargets = [ "aarch64-apple-darwin" "x86_64-unknown-linux-musl" ];

      cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
      # Releases are numbered 1, 2, 3, ...; Cargo.toml holds N.0.0.
      version = builtins.head (lib.splitString "." cargoToml.package.version);

      # fuser 0.20's FSKit backend needs macOS 27.
      macosDeploymentTarget = "27.0";

      # Everything the build needs, per host system.
      toolsFor = system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };
        in
        {
          inherit pkgs;

          # Rust with the standard library for the given targets only: a
          # build gets its own target's, the dev shell every release target's.
          rust = profile: targets: pkgs.rust-bin.stable.latest.${profile}.override {
            inherit targets;
          };

          # zig is the linker for every target, so no macOS SDK and no musl
          # cross gcc are needed. nixpkgs' cargo-zigbuild 0.23.4 ignores
          # MACOSX_DEPLOYMENT_TARGET=27.0 and links for macOS 15.0; 0.25.0 gets
          # it right.
          zig = pkgs.zig;
          cargo-zigbuild = pkgs.rustPlatform.buildRustPackage rec {
            pname = "cargo-zigbuild";
            version = "0.25.0";
            src = pkgs.fetchFromGitHub {
              owner = "rust-cross";
              repo = "cargo-zigbuild";
              rev = "v${version}";
              hash = "sha256-cD7Iik4mgZyFG8Q2pj2ZGEqNlyx2DiohEd4+nwqLJxs=";
            };
            cargoHash = "sha256-Dm02OyrNEfmCMtcHSvhZEWSFi1pMtkgncaB31S27xQA=";
            doCheck = false;
          };
        };
    in
    {
      packages = lib.genAttrs systems (system:
        let
          t = toolsFor system;
          pkgs = t.pkgs;

          build = target:
            let isDarwin = lib.hasSuffix "-apple-darwin" target;
            in pkgs.stdenv.mkDerivation {
              pname = "peeptree-${targets.${target}}";
              inherit version;

              src = lib.fileset.toSource {
                root = ./.;
                fileset = lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./src ./vendor ];
              };

              # Crates are vendored from Cargo.lock (checksums are in the lock
              # file), so the build runs offline in the Nix sandbox.
              cargoDeps = pkgs.rustPlatform.importCargoLock { lockFile = ./Cargo.lock; };

              nativeBuildInputs = [
                (t.rust "minimal" [ target ])
                t.zig
                t.cargo-zigbuild
                pkgs.rustPlatform.cargoSetupHook
              ] ++ lib.optional isDarwin pkgs.llvmPackages.llvm;

              MACOSX_DEPLOYMENT_TARGET = macosDeploymentTarget;

              buildPhase = ''
                runHook preBuild
                # zig and cargo-zigbuild need writable caches.
                export HOME=$TMPDIR
                export ZIG_GLOBAL_CACHE_DIR=$TMPDIR/zig-global-cache
                export ZIG_LOCAL_CACHE_DIR=$TMPDIR/zig-local-cache
                # nixpkgs asks zstd-sys and libsqlite3-sys to link the
                # system's libraries; a cross build compiles their bundled
                # copies.
                unset ZSTD_SYS_USE_PKG_CONFIG LIBSQLITE3_SYS_USE_PKG_CONFIG
                cargo zigbuild --offline --release --target ${target}
                runHook postBuild
              '';

              installPhase = ''
                runHook preInstall
                install -Dm755 target/${target}/release/peeptree $out/bin/peeptree
                install -Dm644 ${./README.md} $out/share/doc/peeptree/README.md
                install -Dm644 ${./LICENSE} $out/share/doc/peeptree/LICENSE
                runHook postInstall
              '';

              # A macOS binary built for an older minimum would start on a
              # macOS without the FSKit backend; refuse to produce one.
              doInstallCheck = isDarwin;
              installCheckPhase = ''
                minos=$(llvm-objdump --macho --private-headers $out/bin/peeptree \
                  | sed -n 's/^ *minos //p')
                if [ "$minos" != "${macosDeploymentTarget}" ]; then
                  echo "peeptree: minimum macOS is '$minos', expected ${macosDeploymentTarget}" >&2
                  exit 1
                fi
              '';

              # The binaries are foreign (Mach-O) or fully static: nothing for
              # strip/patchelf to do, and Linux strip would damage Mach-O.
              dontFixup = true;

              meta = {
                description = cargoToml.package.description;
                license = lib.licenses.mit;
                mainProgram = "peeptree";
              };
            };

          perTarget = lib.mapAttrs' (target: suffix:
            lib.nameValuePair "peeptree-${suffix}" (build target)) targets;
        in
        perTarget // {
          release = pkgs.runCommand "peeptree-${version}-release" { } ''
            mkdir -p $out
            ${lib.concatMapStrings (target: ''
              name=peeptree-${version}-${target}
              mkdir -p $TMPDIR/$name
              cp ${perTarget."peeptree-${targets.${target}}"}/bin/peeptree $TMPDIR/$name/
              cp ${./README.md} $TMPDIR/$name/README.md
              cp ${./LICENSE} $TMPDIR/$name/LICENSE
              chmod -R u+w $TMPDIR/$name
              # Reproducible tarballs: fixed order, owner and mtime.
              tar -C $TMPDIR --sort=name --owner=0 --group=0 --numeric-owner \
                --mtime=@1 -czf $out/$name.tar.gz $name
            '') releaseTargets}
            (cd $out && sha256sum -- *.tar.gz > SHA256SUMS)
          '';
          default = perTarget."peeptree-x86_64-linux-musl";
        });

      devShells = lib.genAttrs systems (system:
        let t = toolsFor system;
        in {
          default = t.pkgs.mkShell {
            # dtc: the device tree tests check peeptree's text against it
            packages = [ (t.rust "default" (builtins.attrNames targets)) t.zig t.cargo-zigbuild t.pkgs.dtc ];
            MACOSX_DEPLOYMENT_TARGET = macosDeploymentTarget;
            PEEPTREE_REQUIRE_DTC = "1";
          };
        });
    };
}
