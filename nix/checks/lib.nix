# Helpers shared by the checks in this directory.
{
  pkgs,
  self,
}:
let
  inherit (pkgs) lib stdenv;

  # Taken from the package so they are set in one place.
  inherit (self.packages.${stdenv.hostPlatform.system}.default) version vendorHash;

  # A check phase that runs a test script with the given arguments.
  runScript = script: args: ''
    runHook preCheck
    bash ${script} ${lib.escapeShellArgs args}
    runHook postCheck
  '';
in
{
  inherit version vendorHash runScript;

  # Shell command that builds the eBPF objects the Linux Go packages embed.
  buildEbpf = "bash ${../package/build-ebpf.sh} ${pkgs.llvmPackages.clang-unwrapped} ${pkgs.libbpf} ${pkgs.linuxHeaders}";

  # A Go check that builds nothing and runs `script` as its check phase.
  # The output is an empty marker file. Other attributes are passed to
  # buildGoModule as they are.
  goTest =
    {
      script,
      args ? [ ],
      ...
    }@attrs:
    pkgs.buildGoModule (
      {
        inherit version vendorHash;
        src = self;
        buildPhase = ''
          runHook preBuild
          runHook postBuild
        '';
        checkPhase = runScript script args;
        installPhase = ''
          runHook preInstall
          mkdir -p "$out"
          touch "$out/passed"
          runHook postInstall
        '';
      }
      // removeAttrs attrs [
        "script"
        "args"
      ]
    );

  # Stands in for the agentsh package when evaluating the NixOS module.
  modulePackage =
    pkgs.runCommand "agentsh-module-test-package"
      {
        meta.mainProgram = "agentsh";
      }
      ''
        mkdir -p "$out/bin"
        touch "$out/bin/agentsh"
      '';

  # Replaces a Linux-only check with an empty placeholder on other platforms.
  onLinux =
    name: check:
    if stdenv.hostPlatform.isLinux then
      check
    else
      pkgs.runCommand "${name}-skipped" { } ''
        mkdir -p "$out"
        touch "$out/skipped-non-linux"
      '';
}
