{
  pkgs,
  helpers,
}:
helpers.goTest {
  pname = "agentsh-workspace-runtime-tests";
  script = ./workspace-runtime-tests.sh;
  nativeBuildInputs = [
    pkgs.diffutils
    pkgs.rsync
  ];
  env = {
    CGO_ENABLED = "0";
    GOTELEMETRY = "off";
  };
}
