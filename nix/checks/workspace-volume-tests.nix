{
  pkgs,
  helpers,
}:
let
  goChecks = import ./go-unit-tests.nix { inherit pkgs helpers; };
in
# The resource journal tests import the real helper path derivation. Compile
# them with the same generated eBPF objects as the other focused Go checks.
goChecks.go-unit-tests.overrideAttrs (old: {
  pname = "agentsh-workspace-volume-tests";
  nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [
    pkgs.qemu-utils
    pkgs.git
  ];
  checkPhase = helpers.runScript ./workspace-volume-tests.sh [
    pkgs.qemu-utils
    pkgs.coreutils
  ];
})
