{
  description = "vibe-supplicant: a pure-Go Wi-Fi supplicant for Linux and gokrazy";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-26.11";
    # For go-vcs-stamping.nix alone. Not as a flake:
    # its inputs would end up in the lock file of everyone who uses ours.
    stapelbergnix = {
      url = "github:stapelberg/nix";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      stapelbergnix,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      version = "0-unstable-${self.shortRev or self.dirtyShortRev or "dirty"}";

      # The revision for Go to stamp into vibesup, which logs it when it starts.
      # null (no stamp) if the flake does not come from git.
      vcsMetadata =
        if self ? rev || self ? dirtyRev then
          {
            rev = self.rev or (nixpkgs.lib.removeSuffix "-dirty" self.dirtyRev);
            inherit (self) lastModified;
            dirty = !(self ? rev);
          }
        else
          null;
      goVcsStamping = (import "${stapelbergnix}/go-vcs-stamping.nix" { inherit (nixpkgs) lib; }).overlay;
      vibesupFor =
        pkgs:
        pkgs.callPackage ./nix/package.nix {
          inherit version vcsMetadata;
          inherit (goVcsStamping pkgs pkgs) buildGoModule;
        };
    in
    {
      packages = forAllSystems (pkgs: rec {
        vibesup = vibesupFor pkgs;
        default = vibesup;
      });

      overlays.default = final: prev: {
        vibesup = vibesupFor final;
      };

      # services.vibesup: see nix/module.nix.
      nixosModules.default =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/module.nix ];
          services.vibesup.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.vibesup;
        };

      # NixOS VM tests on mac80211_hwsim radios: nix flake check.
      checks = forAllSystems (
        pkgs:
        import ./nix/tests.nix {
          inherit pkgs;
          module = self.nixosModules.default;
        }
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt-tree);
    };
}
