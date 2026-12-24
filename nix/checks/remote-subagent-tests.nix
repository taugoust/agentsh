{
  pkgs,
  helpers,
}:
helpers.goTest {
  pname = "agentsh-remote-subagent-tests";
  script = ./remote-subagent-tests.sh;

  nativeBuildInputs = [
    pkgs.gnumake
    pkgs.llvm
    pkgs.llvmPackages.clang-unwrapped
    pkgs.pkg-config
  ];
  buildInputs = [
    pkgs.fuse3
    pkgs.libbpf
    pkgs.libseccomp
    pkgs.linuxHeaders
  ];
  env.CGO_ENABLED = "1";

  preCheck = helpers.buildEbpf;
}
