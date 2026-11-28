# Builds internal/netmonitor/unix for amd64 on aarch64 hosts. On x86_64
# the native checks already cover it.
{
  pkgs,
  self,
  helpers,
}:
let
  cross = pkgs.pkgsCross.gnu64;
in
if pkgs.stdenv.hostPlatform.system == "aarch64-linux" then
  cross.buildGoModule {
    pname = "agentsh-linux-amd64-compile";
    inherit (helpers) version vendorHash;
    src = self;
    subPackages = [ "internal/netmonitor/unix" ];
    nativeBuildInputs = [
      pkgs.gnumake
      pkgs.llvmPackages.clang-unwrapped
      cross.pkg-config
    ];
    buildInputs = [
      cross.libbpf
      cross.libseccomp
      cross.linuxHeaders
    ];
    env = {
      CGO_ENABLED = "1";
      GOTELEMETRY = "off";
    };
    preBuild = helpers.buildEbpf;
    doCheck = false;
  }
else
  pkgs.runCommand "agentsh-linux-amd64-compile-covered-natively" { } ''
    mkdir -p "$out"
    touch "$out/covered-natively"
  ''
