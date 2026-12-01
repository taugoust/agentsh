# CGO_ENABLED=0 builds must keep compiling. Kernel code that needs cgo has a
# `!linux || !cgo` stub, and this check catches a missing one.
{
  pkgs,
  helpers,
}:
helpers.goTest {
  pname = "agentsh-nocgo-compile";
  script = ./nocgo-compile.sh;
  nativeBuildInputs = [
    pkgs.gnumake
    pkgs.llvm
  ];
  env = {
    CGO_ENABLED = "0";
    GOTELEMETRY = "off";
  };
  # The Linux packages embed the eBPF objects.
  preCheck = helpers.buildEbpf;
}
