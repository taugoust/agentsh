{
  pkgs,
  self,
  helpers,
}:
let
  ownerTestArtifacts = pkgs.buildGoModule {
    pname = "agentsh-nethelper-owner-root-test-artifacts";
    inherit (helpers) version vendorHash;
    src = self;

    nativeBuildInputs = [
      pkgs.gnumake
      pkgs.llvmPackages.clang-unwrapped
      pkgs.pkg-config
    ];
    buildInputs = [
      pkgs.fuse
      pkgs.libbpf
      pkgs.libseccomp
      pkgs.linuxHeaders
    ];
    env = {
      CGO_ENABLED = "1";
      CGO_CFLAGS = "-I${pkgs.fuse.dev}/include";
      GOTELEMETRY = "off";
    };

    buildPhase = ''
      runHook preBuild
      ${helpers.buildEbpf}
      go test -c -o agentsh-nethelper-owner.test ./internal/cli
      runHook postBuild
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      install -m755 agentsh-nethelper-owner.test "$out/bin/"
    '';
    doCheck = false;
  };

  ownerTestNames = [
    "TestNethelperOwnerCommandsAreExplicitAndBounded"
    "TestPiAutoOwnerUnitPattern"
    "TestOwnerBootstrapResultMustMatchExactOwnerAndLease"
    "TestOwnerCleanupRejectsLiveUnitState"
    "TestOwnerLeaseCollisionDoesNotReplaceExistingArtifacts"
    "TestOwnerLeaseDirectoryCreationRefusesExistingLease"
    "TestOwnerCleanupRetainsMarkerOnPinParentFailureAndRetries"
    "TestOwnerLeaseMarkerRefusesForeignOwnerWithoutCleanup"
  ];
  runPattern = "^(${pkgs.lib.concatStringsSep "|" ownerTestNames})$";
in
pkgs.testers.runNixOSTest {
  name = "agentsh-nethelper-owner-root-tests";

  nodes.machine = _: {
    system.stateVersion = "25.11";
    virtualisation = {
      memorySize = 2048;
      cores = 2;
    };
    environment.systemPackages = [ ownerTestArtifacts ];
  };

  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("test \"$(id -u)\" = 0")
    root_log = machine.succeed(
      "set -o pipefail; ${ownerTestArtifacts}/bin/agentsh-nethelper-owner.test -test.v -test.timeout=2m -test.run=${pkgs.lib.escapeShellArg runPattern} 2>&1 | tee /tmp/agentsh-nethelper-owner-root.log"
    )
    print("ROOT_OWNER_TEST_LOG_BEGIN")
    print(root_log)
    print("ROOT_OWNER_TEST_LOG_END")
    assert "SKIP" not in root_log, root_log
    for test_name in ${builtins.toJSON ownerTestNames}:
        assert "--- PASS: " + test_name in root_log, (test_name, root_log)
  '';
}
