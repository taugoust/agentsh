{ helpers }:
helpers.goTest {
  pname = "agentsh-approval-resolution-race-tests";
  script = ./approval-resolution-race-tests.sh;
  env = {
    CGO_ENABLED = "0";
    GOTELEMETRY = "off";
  };
}
