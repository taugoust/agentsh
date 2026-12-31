{
  pkgs,
  helpers,
}:
let
  inherit (pkgs) lib stdenv;

  # The full native Go suite.
  go-unit-tests = helpers.goTest {
    pname = "agentsh-go-tests";
    script = ./go-unit-tests.sh;

    nativeBuildInputs = lib.optionals stdenv.hostPlatform.isLinux [
      pkgs.diffutils
      pkgs.gnumake
      pkgs.llvm
      pkgs.llvmPackages.clang-unwrapped
      pkgs.pkg-config
      pkgs.rsync
    ];
    buildInputs = lib.optionals stdenv.hostPlatform.isLinux [
      pkgs.fuse
      pkgs.libbpf
      pkgs.libseccomp
      pkgs.linuxHeaders
    ];
    env = {
      CGO_ENABLED = if stdenv.hostPlatform.isLinux then "1" else "0";
      CGO_CFLAGS = lib.optionalString stdenv.hostPlatform.isLinux "-I${pkgs.fuse.dev}/include";
    };

    preCheck = lib.optionalString stdenv.hostPlatform.isLinux helpers.buildEbpf;
  };

  # Runs only some of the tests in the go-unit-tests environment, so a
  # failure in one area is quicker to find.
  focused =
    name:
    {
      script,
      args ? [ ],
      extraInputs ? [ ],
    }:
    go-unit-tests.overrideAttrs (old: {
      pname = "agentsh-${name}";
      nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ extraInputs;
      checkPhase = helpers.runScript script args;
    });
in
{
  inherit go-unit-tests;

  missing-read-probe-tests = helpers.onLinux "agentsh-missing-read-probe-tests" (
    focused "missing-read-probe-tests" {
      script = ./missing-read-probe-tests.sh;
      args = [ pkgs.glibc.static ];
      extraInputs = [ pkgs.binutils ];
    }
  );
}
// lib.mapAttrs focused {
  permission-gate-tests = {
    script = ./permission-gate-tests.sh;
    args = [ "${pkgs.bun}/bin/bun" ];
    extraInputs = [ pkgs.bun ];
  };
  git-draft-tests = {
    script = ./git-draft-tests.sh;
    args = [ "${pkgs.git}/bin/git" ];
    extraInputs = [ pkgs.git ];
  };
  policy-shellc-tests.script = ./policy-shellc-tests.sh;
  command-boundary-tests.script = ./command-boundary-tests.sh;
  command-jail-share-tmp-tests.script = ./command-jail-share-tmp-tests.sh;
  event-redaction-tests.script = ./event-redaction-tests.sh;
  shadow-review-atomicity-tests.script = ./shadow-review-atomicity-tests.sh;
  detached-control-transport-tests.script = ./detached-control-transport-tests.sh;
  proxy-loopback-tests.script = ./proxy-loopback-tests.sh;
  connect-approval-tests.script = ./connect-approval-tests.sh;
  runtime-provider-tests = {
    script = ./runtime-provider-tests.sh;
    args = [ "${pkgs.git}/bin/git" ];
    extraInputs = [ pkgs.git ];
  };
  guest-control-protocol-tests.script = ./guest-control-protocol-tests.sh;
  shared-guest-subagent-tests.script = ./shared-guest-subagent-tests.sh;
  microvm-host-egress-tests.script = ./microvm-host-egress-tests.sh;
  # Stable focused gates consumed by lifecycle integration branches.
  detached-supervisor-recovery-tests.script = ./detached-supervisor-recovery-tests.sh;
  detached-supervisor-expiry-tests.script = ./detached-supervisor-expiry-tests.sh;
  nethelper-lifecycle-tests.script = ./nethelper-lifecycle-tests.sh;
  nethelper-rebind-tests.script = ./nethelper-rebind-tests.sh;
  nix-daemon-tests.script = ./nix-daemon-tests.sh;
  child-execution-lane-tests.script = ./child-execution-lane-tests.sh;
  background-exec-tests.script = ./background-exec-tests.sh;
  pi-file-tool-tests.script = ./pi-file-tool-tests.sh;
  file-monitor-target-tests.script = ./file-monitor-target-tests.sh;
  execve-redirect-tests.script = ./execve-redirect-tests.sh;
  file-monitor-benchmarks.script = ./file-monitor-benchmarks.sh;
  exclusive-ops-background-tests.script = ./exclusive-ops-background-tests.sh;
  adoption-approval-tests.script = ./adoption-approval-tests.sh;
  read-file-tool-tests.script = ./read-file-tool-tests.sh;
  wrapped-signal-tests.script = ./wrapped-signal-tests.sh;
}
