{
  description = "vibe-supplicant: a pure-Go Wi-Fi supplicant for Linux and gokrazy";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-26.11";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      version = "0-unstable-${self.shortRev or self.dirtyShortRev or "dirty"}";
    in
    {
      packages = forAllSystems (pkgs: rec {
        vibesup = pkgs.callPackage ./nix/package.nix { inherit version; };
        default = vibesup;
      });

      overlays.default = final: prev: {
        vibesup = final.callPackage ./nix/package.nix { inherit version; };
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
