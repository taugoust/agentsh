# All flake checks. Most files here hold one check, the rest hold a few
# related ones. Shared helpers are in lib.nix.
{
  pkgs,
  nixpkgs,
  self,
  go-vulndb,
  treefmt,
}:
let
  helpers = import ./lib.nix { inherit pkgs self; };
  inherit (helpers) onLinux;
  # The session nix daemon VM checks run Nix 2.35 or later, which accepts only
  # socket-activated fds named nix-daemon.socket. The pinned nixpkgs has no
  # nix_2_35 yet, but its nixVersions.git is a 2.35 prerelease with that code.
  sessionNix =
    let
      nix = pkgs.nixVersions.nix_2_35 or pkgs.nixVersions.git;
    in
    assert pkgs.lib.versionAtLeast nix.version "2.35pre";
    nix;
in
pkgs.lib.mergeAttrsList [
  (import ./go-unit-tests.nix { inherit pkgs helpers; })
  (import ./go-coverage.nix { inherit pkgs self helpers; })
  (import ./go-analysis.nix {
    inherit
      go-vulndb
      pkgs
      self
      helpers
      ;
  })
  (import ./race.nix { inherit pkgs self helpers; })
  (import ./leak.nix { inherit pkgs self helpers; })
  (import ./repository-validation.nix { inherit pkgs self; })
  (import ./nixos-policies-module.nix {
    inherit nixpkgs pkgs self;
    package = helpers.modulePackage;
  })
  {
    formatting = treefmt.config.build.check self;

    linux-amd64-compile = import ./linux-amd64-compile.nix { inherit pkgs self helpers; };
    approval-resolution-race-tests = import ./approval-resolution-race-tests.nix { inherit helpers; };
    command-timeout-tests = import ./command-timeout-tests.nix { inherit pkgs helpers; };
    workspace-runtime-tests = import ./workspace-runtime-tests.nix { inherit pkgs helpers; };
    subagent-reliability-tests = import ./subagent-reliability-tests.nix { inherit pkgs helpers; };

    approval-regression-tests = onLinux "agentsh-approval-regression-tests" (
      import ./approval-regression-tests.nix { inherit pkgs helpers; }
    );
    workspace-volume-tests = onLinux "agentsh-workspace-volume-tests" (
      import ./workspace-volume-tests.nix { inherit pkgs helpers; }
    );
    nixos-output-artifacts-module = onLinux "agentsh-nixos-output-artifacts-module-test" (
      import ./nixos-output-artifacts-module.nix {
        inherit
          pkgs
          nixpkgs
          self
          helpers
          ;
      }
    );
    unfiltered-seccomp-tests = onLinux "agentsh-unfiltered-seccomp-tests" (
      import ./unfiltered-seccomp-tests.nix { inherit pkgs self helpers; }
    );
    nethelper-owner-root-tests = onLinux "agentsh-nethelper-owner-root-tests" (
      import ./nethelper-owner-root-tests.nix { inherit pkgs self helpers; }
    );
    detached-supervisor-systemd-recovery = onLinux "agentsh-detached-supervisor-systemd-recovery" (
      import ./detached-supervisor-systemd-recovery.nix { inherit pkgs self; }
    );
    nix-daemon-vm = onLinux "agentsh-nix-daemon-vm" (
      import ./nix-daemon-vm.nix {
        inherit pkgs self;
        nix = sessionNix;
      }
    );
    nix-daemon-leased-vm = onLinux "agentsh-nix-daemon-leased-vm" (
      import ./nix-daemon-leased-vm.nix {
        inherit pkgs self;
        nix = sessionNix;
      }
    );
    pty-command-jail-vm = onLinux "agentsh-pty-command-jail-vm" (
      import ./pty-command-jail-vm.nix { inherit pkgs self; }
    );
    detached-supervisor-systemd-expiry = onLinux "agentsh-detached-supervisor-systemd-expiry" (
      import ./detached-supervisor-systemd-expiry.nix { inherit pkgs self; }
    );
    proxy-loopback-ownership = onLinux "agentsh-proxy-loopback-ownership" (
      import ./proxy-loopback-ownership.nix { inherit pkgs self; }
    );
    nocgo-compile = onLinux "agentsh-nocgo-compile" (
      import ./nocgo-compile.nix { inherit pkgs helpers; }
    );
    jail-supervisor-socket-isolation = onLinux "agentsh-jail-supervisor-socket-isolation" (
      import ./jail-supervisor-socket-isolation.nix { inherit pkgs self; }
    );
    jail-private-tmp = onLinux "agentsh-jail-private-tmp" (
      import ./jail-private-tmp.nix { inherit pkgs self; }
    );
    jail-private-tmp-landlock = onLinux "agentsh-jail-private-tmp-landlock" (
      import ./jail-private-tmp.nix {
        inherit pkgs self;
        landlock = true;
      }
    );
    # nix-config runs the same gate with its pi-supervised policy. This one
    # runs it with a small stand-in, so composition under the strict jail's
    # private /tmp is checked here too (agentsh#105).
    qshell-composition-release-gate = onLinux "agentsh-qshell-composition-release-gate" (
      import ./qshell-composition-release-gate.nix {
        inherit pkgs;
        agentshPackage = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        agentshSource = self;
        basePolicy = ./fixtures/qshell-gate-base-policy.yaml;
      }
    );
  }
]
