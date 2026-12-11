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
      go test -c -o agentsh-nethelper-pin-cleanup.test ./internal/nethelper
      go build -o agentsh ./cmd/agentsh
      runHook postBuild
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      install -m755 agentsh-nethelper-owner.test "$out/bin/"
      install -m755 agentsh-nethelper-pin-cleanup.test "$out/bin/"
      install -m755 agentsh "$out/bin/"
    '';
    doCheck = false;
  };

  foregroundLease = "lease-44444444-4444-4444-8444-444444444444";
  foregroundUnit = "pi-auto-run-farmcli.service";
  foregroundRecord = "/var/lib/agentsh-owner-farm/farmcli/cleanup.json";
  foregroundRuntime = "/run/agentsh/nethelper/1234/${foregroundLease}";
  foregroundStopHook = pkgs.writeShellScript "agentsh-owner-farm-stop-hook" ''
    exec ${ownerTestArtifacts}/bin/agentsh nethelper cleanup-owner --uid 1234 --gid 100 --lease ${foregroundLease} --owner-unit ${foregroundUnit}
  '';

  ownerTestNames = [
    "TestNethelperOwnerCommandsAreExplicitAndBounded"
    "TestPiAutoOwnerUnitPattern"
    "TestOwnerBootstrapResultMustMatchExactOwnerAndLease"
    "TestOwnerCleanupRejectsLiveUnitState"
    "TestOwnerLeaseCollisionDoesNotReplaceExistingArtifacts"
    "TestOwnerLeaseDirectoryCreationRefusesExistingLease"
    "TestOwnerRuntimeModeSurvivesRestrictiveUmask"
    "TestOwnerRuntimeParentCreationHonorsUmaskAndRefusesPrivateExistingParent"
    "TestOwnerRecoveryAllowsOnlyAuthenticatedLegacyRuntimeMode"
    "TestOwnerCleanupRemovesOnlyRecordedServiceCredentialArtifact"
    "TestOwnerRecoveryRecordRequiresExactHelperAndProcessIdentity"
    "TestOwnerRecoveryWithoutMarkerIsIdempotentOnlyWhenExactArtifactsAreAbsent"
    "TestOwnerRecoveryRejectsUnknownOrContradictorySystemdState"
    "TestOwnerRecordDecoderAcceptsValidOptionalsAndRejectsNullOptionals"
    "TestOwnerCleanupRetainsMarkerOnPinParentFailureAndRetries"
    "TestOwnerLeaseMarkerRefusesForeignOwnerWithoutCleanup"
  ];
  runPattern = "^(${pkgs.lib.concatStringsSep "|" ownerTestNames})$";
in
pkgs.testers.runNixOSTest {
  name = "agentsh-nethelper-owner-root-tests";

  nodes.machine = _: {
    system.stateVersion = "25.11";
    fileSystems."/sys/fs/bpf" = {
      device = "bpffs";
      fsType = "bpf";
      options = [ "mode=0700" ];
    };
    users.users.owner-test = {
      isNormalUser = true;
      uid = 1234;
      group = "users";
    };
    virtualisation = {
      memorySize = 2048;
      cores = 2;
    };
    environment.systemPackages = [
      ownerTestArtifacts
      pkgs.util-linux
    ];
    systemd.services.pi-auto-run-farmcli = {
      description = "FARM actual foreground owner helper recovery test";
      serviceConfig = {
        Type = "exec";
        User = "root";
        Group = "root";
        UMask = "0077";
        RuntimeMaxSec = "15min";
        ExecStart = "${ownerTestArtifacts}/bin/agentsh nethelper bootstrap-foreground --uid 1234 --gid 100 --lease ${foregroundLease} --owner-unit ${foregroundUnit}";
        ExecStopPost = "${foregroundStopHook}";
      };
    };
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
    pin_cleanup_binary = "${ownerTestArtifacts}/bin/agentsh-nethelper-pin-cleanup.test"
    pin_cleanup_log = machine.succeed(
      pin_cleanup_binary + " -test.v -test.timeout=30s "
      + "-test.run=^TestRemoveEmptyPinDirectoriesContinuesMissingLeafAndRetainsUnknowns$"
    )
    map_identity_log = machine.succeed(
      pin_cleanup_binary + " -test.v -test.timeout=30s "
      + "-test.run=^TestProgramMapIDsBelongToPinnedSet$"
    )
    print("PIN_CLEANUP_REGRESSION_LOG_BEGIN")
    print(pin_cleanup_log)
    print(map_identity_log)
    print("PIN_CLEANUP_REGRESSION_LOG_END")
    assert "PASS: TestRemoveEmptyPinDirectoriesContinuesMissingLeafAndRetainsUnknowns" in pin_cleanup_log, pin_cleanup_log
    assert "PASS: TestProgramMapIDsBelongToPinnedSet" in map_identity_log, map_identity_log
    foreground_log = machine.succeed(
      "systemd-run --pipe --wait --unit=pi-auto-run-farmtest "
      + "--property=UMask=0077 --setenv=AGENTSH_OWNER_FARM_SYSTEMD=1 "
      + "--setenv=AGENTSH_FARM_AGENTSH_BINARY=${ownerTestArtifacts}/bin/agentsh "
      + "--setenv=AGENTSH_FARM_RUNUSER=${pkgs.util-linux}/bin/runuser -- "
      + "${ownerTestArtifacts}/bin/agentsh-nethelper-owner.test -test.v "
      + "-test.timeout=30s -test.run=^TestOwnerForegroundRuntimeAccessUnderSystemd$"
    )
    print("FOREGROUND_SYSTEMD_TEST_LOG_BEGIN")
    print(foreground_log)
    print("FOREGROUND_SYSTEMD_TEST_LOG_END")
    assert "PASS: TestOwnerForegroundRuntimeAccessUnderSystemd" in foreground_log, foreground_log
    farm_env = (
      "AGENTSH_FARM_AGENTSH_BINARY=${ownerTestArtifacts}/bin/agentsh "
      + "AGENTSH_FARM_OWNER_RECORD=/var/lib/agentsh-owner-farm/farmtest/cleanup.json "
      + "AGENTSH_FARM_OWNER_LEASE=lease-22222222-2222-4222-8222-222222222222 "
    )
    negative_log = machine.succeed(
      farm_env + "${ownerTestArtifacts}/bin/agentsh-nethelper-owner.test -test.v "
      + "-test.timeout=30s -test.run=^TestOwnerRecoveryOfflineNegativeCases$"
    )
    print("OFFLINE_RECOVERY_NEGATIVE_TEST_LOG_BEGIN")
    print(negative_log)
    print("OFFLINE_RECOVERY_NEGATIVE_TEST_LOG_END")
    unknown = "/run/agentsh/nethelper/1234/lease-22222222-2222-4222-8222-222222222222/unknown-farm-artifact"
    recovery = (
      "${ownerTestArtifacts}/bin/agentsh nethelper recover-owner "
      + "--owner-record /var/lib/agentsh-owner-farm/farmtest/cleanup.json "
      + "--lease lease-22222222-2222-4222-8222-222222222222"
    )
    machine.fail(recovery)
    machine.succeed("test -f " + unknown + " && test -f " + unknown.rsplit("/", 1)[0] + "/owner-identity.json")
    machine.succeed("rm -- " + unknown)
    machine.succeed(recovery)
    machine.succeed(recovery)
    machine.succeed("test ! -e " + unknown.rsplit("/", 1)[0])

    machine.succeed("rmdir /run/agentsh/nethelper/1234 /run/agentsh/nethelper /run/agentsh")
    actual_unit = "${foregroundUnit}"
    actual_runtime = "${foregroundRuntime}"
    actual_lease = "${foregroundLease}"
    actual_record = "${foregroundRecord}"
    machine.succeed("systemctl start " + actual_unit)
    machine.wait_for_unit(actual_unit)
    machine.wait_until_succeeds("test -S " + actual_runtime + "/nethelper.sock", timeout=90)
    machine.succeed("test \"$(stat -c '%u:%g:%a' " + actual_runtime + ")\" = 0:0:711")
    machine.succeed("test \"$(stat -c '%u:%g:%a' " + actual_runtime + "/root-credential)\" = 0:0:400")
    machine.succeed("test \"$(stat -c '%u:%g:%a' " + actual_runtime + "/instance-credential)\" = 1234:100:400")
    machine.succeed("test \"$(stat -c '%u:%g:%a' " + actual_runtime + "/agentsh-nethelper-instance-credential)\" = 0:0:400")
    actual_status = machine.succeed(
      "${pkgs.util-linux}/bin/runuser --preserve-environment --user 1234 --group 100 -- "
      + "${ownerTestArtifacts}/bin/agentsh nethelper status --socket "
      + actual_runtime + "/nethelper.sock --credential-file "
      + actual_runtime + "/instance-credential --lease " + actual_lease
    )
    assert "active ephemeral nethelper lease" in actual_status, actual_status
    machine.succeed(
      "AGENTSH_FARM_ACTUAL_OWNER_RECORD=" + actual_record
      + " AGENTSH_FARM_AGENTSH_BINARY=${ownerTestArtifacts}/bin/agentsh "
      + "AGENTSH_FARM_RUNUSER=${pkgs.util-linux}/bin/runuser "
      + "AGENTSH_FARM_ACTUAL_OWNER_UNIT=" + actual_unit
      + " AGENTSH_FARM_ACTUAL_OWNER_LEASE=" + actual_lease
      + " AGENTSH_FARM_ACTUAL_TARGET_FILE=/var/lib/agentsh-owner-farm/farmcli/target-cgroup "
      + "AGENTSH_FARM_ACTUAL_SUPERVISOR_PID_FILE=/var/lib/agentsh-owner-farm/farmcli/supervisor.pid "
      + "${ownerTestArtifacts}/bin/agentsh-nethelper-owner.test -test.v "
      + "-test.timeout=30s -test.run=^TestOwnerPrepareActualForegroundRecoveryRecord$"
    )
    actual_unknown = actual_runtime + "/unknown-actual-farm-artifact"
    machine.succeed("touch -- " + actual_unknown)
    machine.succeed("systemctl stop --no-block " + actual_unit)
    machine.wait_until_succeeds(
      "test \"$(systemctl show --property=ActiveState --value " + actual_unit + ")\" = failed",
      timeout=90,
    )
    machine.succeed("test -f " + actual_runtime + "/owner-identity.json && test -f " + actual_unknown)
    machine.succeed("systemctl reset-failed " + actual_unit)
    machine.succeed(
      "test \"$(systemctl show --property=LoadState --value " + actual_unit + ")\" = loaded "
      + "&& test \"$(systemctl show --property=ActiveState --value " + actual_unit + ")\" = inactive"
    )
    actual_recovery = (
      "${ownerTestArtifacts}/bin/agentsh nethelper recover-owner --owner-record "
      + actual_record + " --lease " + actual_lease
    )
    machine.fail(actual_recovery)
    machine.succeed("test -f " + actual_runtime + "/owner-identity.json && test -f " + actual_unknown)
    supervisor_pid = machine.succeed("cat /var/lib/agentsh-owner-farm/farmcli/supervisor.pid").strip()
    target_cgroup = machine.succeed("cat /var/lib/agentsh-owner-farm/farmcli/target-cgroup").strip()
    machine.succeed("kill -TERM " + supervisor_pid)
    machine.wait_until_fails("kill -0 " + supervisor_pid, timeout=30)
    machine.fail(actual_recovery)
    machine.succeed("test -f " + actual_runtime + "/owner-identity.json && test -f " + actual_unknown)
    machine.succeed("rm -- " + actual_unknown)
    machine.succeed(actual_recovery)
    machine.succeed(actual_recovery)
    machine.succeed("test ! -e " + target_cgroup + " || rmdir " + target_cgroup)
    machine.succeed("test ! -e " + actual_runtime)
    machine.succeed("test ! -e /sys/fs/bpf/agentsh/nethelper-ephemeral/1234/" + actual_lease)
    for test_name in ${builtins.toJSON ownerTestNames}:
        assert "--- PASS: " + test_name in root_log, (test_name, root_log)
  '';
}
