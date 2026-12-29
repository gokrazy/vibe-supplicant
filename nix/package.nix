{
  lib,
  buildGoModule,
  version,
  vcsMetadata,
}:

buildGoModule {
  pname = "vibesup";
  inherit version;
  # For go-vcs-stamping.nix (see flake.nix): src has no revision of its own.
  inherit vcsMetadata;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../go.mod
      ../go.sum
      (lib.fileset.fileFilter (file: file.hasExt "go") ../.)
      ../internal/supplicant/testdata
    ];
  };

  # Changes with go.mod and go.sum: run make vendorhash
  # (the pre-commit hook in scripts/pre-commit does it for you).
  vendorHash = "sha256-mJMa+6LhBJBSYWVkGCkayLUFn1PvA+2FyTOixhQlw5o=";

  env.CGO_ENABLED = "0";

  subPackages = [ "cmd/vibesup" ];

  meta = {
    description = "Pure-Go Wi-Fi supplicant (WPA2/WPA3, Enterprise) for Linux";
    homepage = "https://github.com/gokrazy/vibe-supplicant";
    license = lib.licenses.bsd0;
    platforms = lib.platforms.linux;
    mainProgram = "vibesup";
  };
}
