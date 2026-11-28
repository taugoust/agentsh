{
  pkgs,
  helpers,
}:
let
  inherit (pkgs) lib stdenv;
in
helpers.goTest {
  pname = "agentsh-subagent-reliability-tests";
  script = ./subagent-reliability-tests.sh;

  nativeBuildInputs = lib.optionals stdenv.hostPlatform.isLinux [
    pkgs.gnumake
    pkgs.llvm
    pkgs.llvmPackages.clang-unwrapped
    pkgs.pkg-config
  ];
  buildInputs = lib.optionals stdenv.hostPlatform.isLinux [
    pkgs.fuse3
    pkgs.libbpf
    pkgs.libseccomp
    pkgs.linuxHeaders
  ];
  env = {
    CGO_ENABLED = if stdenv.hostPlatform.isLinux then "1" else "0";
    GOTELEMETRY = "off";
  };

  preCheck = lib.optionalString stdenv.hostPlatform.isLinux helpers.buildEbpf;
}
