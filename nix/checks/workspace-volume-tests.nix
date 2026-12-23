{
  pkgs,
  helpers,
}:
helpers.goTest {
  pname = "agentsh-workspace-volume-tests";
  script = ./workspace-volume-tests.sh;
  args = [
    pkgs.qemu-utils
    pkgs.coreutils
  ];
  nativeBuildInputs = [
    pkgs.qemu-utils
    pkgs.git
  ];
  env = {
    CGO_ENABLED = "0";
    GOTELEMETRY = "off";
  };
}
