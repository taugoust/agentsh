# PTY commands under the strict command jail. An unprivileged supervisor with a
# leased helper (the setup of the dos hosts) runs `agentsh exec --pty`, whose
# wrapper starts ptrace-stopped and is released by the supervisor. The check
# asserts that the session starts ready, that PTY commands run in their own PID
# namespace without network access, that a failed command leaves the session
# ready for later commands, and that plain exec keeps working around them.
#
# The command-local release failure (resuming the stopped PTY child fails after
# enforcement succeeded) is not exercised here: it needs the child to die in the
# short gap between the enforcement hook and the resume, which the VM cannot
# hit deterministically. internal/api/command_local_setup_failure_test.go covers
# its classification.
{
  pkgs,
  self,
}:
let
  system = pkgs.stdenv.hostPlatform.system;
  agentsh = self.packages.${system}.default;
  yaml = pkgs.formats.yaml { };

  policyDir = pkgs.writeTextDir "ptytest.yaml" ''
    version: 1
    name: ptytest
    description: Allow-all policy for the PTY command-jail VM check.

    command_rules:
      - name: allow-all-commands
        commands: ["*"]
        decision: allow

    file_rules:
      - name: allow-all-files
        paths: ["/**"]
        operations: ["*"]
        decision: allow

    network_rules:
      - name: default-deny-network
        domains: ["*"]
        decision: deny
  '';

  aliceConfig = yaml.generate "agentsh-alice-config.yaml" {
    auth.type = "none";
    approvals = {
      enabled = true;
      mode = "api";
      timeout = "5m";
    };
    policies = {
      dir = "${policyDir}";
      default = "ptytest";
    };
    sessions = {
      base_dir = "/home/alice/.local/state/agentsh/sessions";
      workspace_overlay.enabled = false;
    };
    sandbox = {
      fuse.enabled = false;
      cgroups.enabled = true;
      network = {
        enabled = true;
        transparent.enabled = false;
        ebpf = {
          enabled = true;
          enforce = true;
          required = true;
        };
      };
      unix_sockets = {
        enabled = true;
        wrapper_bin = "${agentsh}/bin/agentsh-unixwrap";
      };
      seccomp = {
        execve.enabled = true;
        file_monitor = {
          enabled = true;
          enforce_without_fuse = true;
          block_io_uring = true;
        };
      };
      ptrace.enabled = false;
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "agentsh-pty-command-jail-vm";

  nodes.agent = _: {
    system.stateVersion = "25.11";
    virtualisation = {
      memorySize = 2048;
      cores = 4;
    };
    security.sudo.wheelNeedsPassword = false;
    users.users.alice = {
      isNormalUser = true;
      uid = 1000;
      extraGroups = [ "wheel" ];
    };
    environment.systemPackages = [
      agentsh
      pkgs.curl
      pkgs.jq
      pkgs.python3
    ];
  };

  testScript = ''
    import json, shlex

    AG = "${agentsh}/bin/agentsh"
    BASH = "${pkgs.bash}/bin/bash"

    agent.wait_for_unit("multi-user.target")
    agent.succeed("loginctl enable-linger alice")
    agent.succeed("systemctl start user@1000.service")
    agent.wait_until_succeeds("test -S /run/user/1000/bus")
    agent.succeed(
        "install -d -o alice -g users /home/alice/work /home/alice/.config "
        "/home/alice/.config/agentsh")
    agent.succeed("ln -s ${aliceConfig} /home/alice/.config/agentsh/config.yaml")

    def alice(cmd, lease=None):
        env = ("HOME=/home/alice USER=alice LOGNAME=alice XDG_RUNTIME_DIR=/run/user/1000 "
               "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "
               "PATH=/run/wrappers/bin:/run/current-system/sw/bin")
        if lease is not None:
            env += (" AGENTSH_DETACHED_SUPERVISOR_SYSTEMD_RUN=1"
                    f" AGENTSH_NETHELPER_SOCKET={lease['socket']}"
                    f" AGENTSH_NETHELPER_CREDENTIAL_FILE={lease['credential']}"
                    f" AGENTSH_NETHELPER_BOOTSTRAP_RESULT={lease['result']}")
        return ("cd /home/alice/work && runuser -u alice -- env " + env + " " + BASH + " -c " +
                shlex.quote(cmd))

    lease_id = agent.succeed(alice(f"{AG} nethelper lease-id")).strip()
    agent.succeed(alice(
        f"sudo -n -- {AG} nethelper bootstrap --uid 1000 --gid 100 --lease {lease_id} "
        "--runtime 2h 2>&1"))
    root = f"/run/agentsh/nethelper/1000/{lease_id}"
    result = json.loads(agent.succeed(f"cat {root}/bootstrap.json"))
    lease = {
        "socket": result["socket_path"],
        "credential": result["credential_file"],
        "result": root + "/bootstrap.json",
    }

    rc, out = agent.execute(alice(
        f"{AG} --client-timeout 10m session start --detach --policy ptytest "
        "--workspace /home/alice/work --workspace-mode direct --runtime-home real "
        "--env-inherit PATH --json 2>/tmp/session-start.err", lease))
    print("session start rc", rc, out, agent.succeed("cat /tmp/session-start.err"))
    assert rc == 0
    sess = json.loads(out)
    SID = sess["session_id"]
    SOCK = sess["supervisor_sock"]

    def client(args):
        return alice(f"{AG} --client-timeout 10m --server unix://{SOCK} {args}")

    def run(args):
        rc, out = agent.execute(client(args) + " 2>&1 </dev/null", timeout=300)
        print(f"$ agentsh {args}\nrc={rc}\n{out}")
        return rc, out

    def plain(script):
        return run(f"exec {SID} -- {BASH} -c {shlex.quote(script)}")

    def pty(script):
        return run(f"exec --pty {SID} -- {BASH} -c {shlex.quote(script)}")

    def network_status():
        raw = agent.succeed(alice(
            f"curl -sf --unix-socket {SOCK} http://agentsh/api/v1/sessions/{SID}"))
        report = json.loads(raw).get("network_enforcement") or {}
        return report.get("status"), report.get("readiness"), report.get("detail")

    def wait_ready():
        # A finished command's attachment may still be listed for a moment.
        status = network_status()
        for _ in range(30):
            if status[:2] == ("ready", "ready"):
                break
            agent.sleep(1)
            status = network_status()
        return status

    with subtest("the strict session starts ready"):
        rc, out = plain("echo plain-ok")
        assert rc == 0 and "plain-ok" in out, out
        status = wait_ready()
        print("network enforcement:", status)
        assert status[:2] == ("ready", "ready"), status

    with subtest("a PTY command runs under the strict command jail"):
        for attempt in range(5):
            rc, out = pty("echo pty-ok-$((40 + 2))")
            assert rc == 0 and "pty-ok-42" in out, (attempt, out)
        rc, out = pty("exit 7")
        assert rc == 7, out
        rc, out = pty("test -t 0 && test -t 1 && echo pty-is-tty")
        assert rc == 0 and "pty-is-tty" in out, out

    with subtest("a PTY command runs in its own PID namespace"):
        host_ns = agent.succeed(alice("readlink /proc/self/ns/pid")).strip()
        rc, out = pty('echo "pidns=$(readlink /proc/self/ns/pid)"')
        assert rc == 0 and "pidns=pid:[" in out, out
        assert f"pidns={host_ns}" not in out, (host_ns, out)

    with subtest("a PTY command cannot reach the network"):
        agent.succeed(
            "install -d /srv/pty-net && echo pty-net-reachable > /srv/pty-net/marker")
        agent.succeed(
            "systemd-run --unit=pty-net-target ${pkgs.python3}/bin/python3 "
            "-m http.server 18081 --bind 0.0.0.0 --directory /srv/pty-net")
        agent.wait_for_open_port(18081)
        addr = agent.succeed(
            "ip -4 -o addr show scope global | awk 'NR==1 {print $4}' | cut -d/ -f1"
        ).strip()
        assert addr, "no global IPv4 address"
        url = f"http://{addr}:18081/marker"
        # The target is reachable outside the session ...
        out = agent.succeed(alice(f"curl -sS --max-time 5 {url}"))
        assert "pty-net-reachable" in out, out
        # ... but not from a PTY command under the default-deny policy: the
        # agentsh proxy refuses it ...
        rc, out = pty(
            f"curl -sS -w http=%{{http_code}} --max-time 5 {url}; echo curl-rc=$?")
        assert rc == 0 and "curl-rc=" in out, out
        assert "pty-net-reachable" not in out, out
        assert "http=403" in out or "curl-rc=0" not in out, out
        # ... and a direct connection that bypasses the proxy fails.
        rc, out = pty(f"curl -sS --noproxy '*' --max-time 5 {url}; echo curl-rc=$?")
        assert rc == 0 and "curl-rc=" in out, out
        assert "curl-rc=0" not in out and "pty-net-reachable" not in out, out
        status = wait_ready()
        print("network enforcement after denied connect:", status)
        assert status[:2] == ("ready", "ready"), status

    with subtest("plain exec still works after PTY commands"):
        rc, out = plain("echo plain-after-pty")
        assert rc == 0 and "plain-after-pty" in out, out

    with subtest("a failed PTY command leaves the session ready"):
        rc, out = run(f"exec --pty {SID} -- /nonexistent/agentsh-pty-missing")
        assert rc != 0, out
        status = network_status()
        print("network enforcement after failed PTY:", status)
        assert status[0] != "failed" and status[1] != "failed", status
        rc, out = plain("echo plain-after-failed-pty")
        assert rc == 0 and "plain-after-failed-pty" in out, out
        rc, out = pty("echo pty-after-failed-pty")
        assert rc == 0 and "pty-after-failed-pty" in out, out

    with subtest("a failed plain command leaves the session ready"):
        rc, out = run(f"exec {SID} -- /nonexistent/agentsh-plain-missing")
        assert rc != 0, out
        rc, out = pty("echo pty-after-failed-plain")
        assert rc == 0 and "pty-after-failed-plain" in out, out
        rc, out = plain("echo plain-after-failed-plain")
        assert rc == 0 and "plain-after-failed-plain" in out, out
  '';
}
