# Checks that the session proxy reaches only loopback listeners owned by the
# session's own commands. A command of session A starts dev servers and
# reaches them through its proxy. Through the same proxy it must not reach a
# dev server of session B, session B's proxy, or a service on the host, unless
# a host_service policy rule opts that service in.
{
  pkgs,
  self,
}:
let
  inherit (pkgs) lib;
  system = pkgs.stdenv.hostPlatform.system;
  agentsh = self.packages.${system}.default;
  yaml = pkgs.formats.yaml { };
  stateDir = "/var/lib/agentsh-loopback";

  policy = yaml.generate "loopback-test.yaml" {
    version = 1;
    name = "loopback-test";
    command_rules = [
      {
        name = "allow-all-commands";
        commands = [ "*" ];
        decision = "allow";
      }
    ];
    file_rules = [
      {
        name = "allow-all-files";
        paths = [ "/**" ];
        operations = [ "*" ];
        decision = "allow";
      }
    ];
    network_rules = [
      {
        name = "host-opted-in";
        cidrs = [ "127.0.0.1/32" ];
        ports = [ 19090 ];
        decision = "allow";
        host_service = true;
      }
      {
        name = "allow-localhost";
        cidrs = [
          "127.0.0.0/8"
          "0.0.0.0/32"
          "::1/128"
        ];
        decision = "allow";
      }
    ];
    audit = {
      log_allowed = true;
      log_denied = true;
    };
  };

  policyDirectory = pkgs.runCommand "agentsh-loopback-policies" { } ''
    mkdir -p "$out"
    cp ${policy} "$out/loopback-test.yaml"
  '';

  serverConfig = yaml.generate "agentsh-loopback-config.yaml" {
    server = {
      http.addr = "127.0.0.1:18080";
      grpc.enabled = false;
    };
    auth.type = "none";
    logging = {
      level = "info";
      format = "text";
      output = "stderr";
    };
    approvals.enabled = false;
    metrics.enabled = false;
    policies = {
      dir = policyDirectory;
      default = "loopback-test";
    };
    sessions = {
      base_dir = "${stateDir}/sessions";
      workspace_overlay.enabled = false;
      workspace_shadow.enabled = false;
    };
    audit = {
      enabled = true;
      output = "${stateDir}/audit.jsonl";
      storage.sqlite_path = "${stateDir}/events.db";
    };
    sandbox = {
      fuse.enabled = false;
      # Every command runs in its own cgroup, which is what the proxy uses
      # to attribute listeners to the session. eBPF connect tracing places
      # commands in attach-only cgroups, which need no resource controllers.
      cgroups.enabled = false;
      network = {
        enabled = true;
        transparent.enabled = false;
        ebpf = {
          enabled = true;
          enforce = false;
          required = false;
        };
      };
      unix_sockets.enabled = false;
      seccomp.enabled = false;
      ptrace.enabled = false;
      env_inject.PATH = lib.makeBinPath [
        pkgs.bash
        pkgs.coreutils
        pkgs.curl
        pkgs.gnugrep
        pkgs.python3
      ];
    };
  };

  # Commands start before the post-start hook moves them into their command
  # cgroup, named agentsh-<session>-<command>. Wait for the move so their
  # listeners are created inside it.
  waitCommandCgroup = pkgs.writeShellScript "wait-command-cgroup" ''
    for _ in $(seq 200); do
      grep -q agentsh- /proc/self/cgroup && exit 0
      sleep 0.1
    done
    echo "command never moved into its cgroup" >&2
    exit 1
  '';

  # Runs exec_bash: $1 is the session ID, $2 the request JSON and $3 the
  # response file. Commands start stopped under ptrace, and releasing them
  # sometimes fails with E_PRE_EXEC_RELEASE before the command starts. That
  # failure is unrelated to this check, so such a command is retried.
  execBash = pkgs.writeShellScript "exec-bash" ''
    set -u
    for _ in 1 2 3 4 5; do
      ${pkgs.curl}/bin/curl -sS -o "$3" -H 'content-type: application/json' -X POST \
        "http://127.0.0.1:18080/api/v1/sessions/$1/tools/exec_bash" --data "$2"
      ${pkgs.gnugrep}/bin/grep -q E_PRE_EXEC_RELEASE "$3" || exit 0
    done
  '';

  # The command of session A. $1 is the session's proxy and $2 the proxy of
  # session B.
  probeScript = pkgs.writeShellScript "loopback-probe" ''
    set -u
    ${waitCommandCgroup}
    python3 -m http.server 18500 --bind 127.0.0.1 >/dev/null 2>&1 &
    v4=$!
    python3 -m http.server 18501 --bind ::1 >/dev/null 2>&1 &
    v6=$!
    for _ in $(seq 100); do
      curl -s -o /dev/null --noproxy '*' http://127.0.0.1:18500/ \
        && curl -s -o /dev/null --noproxy '*' 'http://[::1]:18501/' && break
      sleep 0.1
    done
    get() { curl -s -o /dev/null -w '%{http_code}' --noproxy ''' -x "$1" "$2"; }
    tunnel() { curl -s -o /dev/null -w '%{http_connect}' --noproxy ''' -x "$1" -p "$2"; }
    echo "own=$(get "$1" http://127.0.0.1:18500/)"
    echo "own_any=$(get "$1" http://0.0.0.0:18500/)"
    echo "own_v6=$(get "$1" 'http://[::1]:18501/')"
    echo "own_connect=$(tunnel "$1" http://127.0.0.1:18500/)"
    echo "other_dev=$(get "$1" http://127.0.0.1:18600/)"
    echo "other_dev_connect=$(tunnel "$1" http://127.0.0.1:18600/)"
    echo "other_proxy=$(tunnel "$1" "$2")"
    echo "host=$(get "$1" http://127.0.0.1:19091/)"
    echo "host_any=$(get "$1" http://0.0.0.0:19091/)"
    echo "host_opted_in=$(get "$1" http://127.0.0.1:19090/)"
    kill "$v4" "$v6"
  '';
in
pkgs.testers.runNixOSTest {
  name = "agentsh-proxy-loopback-ownership";

  nodes.machine = {
    system.stateVersion = "25.11";
    virtualisation = {
      memorySize = 2048;
      cores = 2;
    };
    environment.systemPackages = [
      agentsh
      pkgs.curl
      pkgs.iproute2
      pkgs.jq
      pkgs.procps
      pkgs.python3
    ];
    systemd.tmpfiles.rules = [
      "d ${stateDir} 0700 root root -"
      "d ${stateDir}/a 0755 root root -"
      "d ${stateDir}/b 0755 root root -"
    ];
    # Services on the host that no session owns.
    systemd.services.host-service-opted-in = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 19090 --bind 127.0.0.1";
    };
    systemd.services.host-service-private = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 19091 --bind 127.0.0.1";
    };
    systemd.services.loopback-supervisor = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      # exec_bash looks up bash on the supervisor's PATH.
      path = [
        pkgs.bash
        pkgs.coreutils
      ];
      serviceConfig = {
        ExecStart = "${agentsh}/bin/agentsh server --config ${serverConfig}";
        # agentsh creates per-command cgroups below its own.
        Delegate = true;
        StandardOutput = "append:${stateDir}/server.log";
        StandardError = "append:${stateDir}/server.log";
      };
    };
  };

  testScript = ''
    import json
    import shlex

    machine.start()
    machine.wait_for_unit("multi-user.target")
    try:
        machine.wait_for_unit("loopback-supervisor.service")
        machine.wait_until_succeeds("curl -fsS http://127.0.0.1:18080/health", timeout=60)
    except Exception:
        print(machine.execute("cat ${stateDir}/server.log")[1])
        print(machine.execute(
            "systemd-run --wait --pipe -p Delegate=yes ${agentsh}/bin/agentsh detect 2>&1; "
            "cat /sys/fs/cgroup/cgroup.subtree_control"
        )[1])
        raise
    machine.wait_for_open_port(19090)
    machine.wait_for_open_port(19091)

    def api(path, body):
        out = "/tmp/agentsh-loopback-response.json"
        machine.succeed(
            "curl -sS -o " + out + " -H 'content-type: application/json' -X POST "
            "http://127.0.0.1:18080/api/v1" + path + " --data " + shlex.quote(json.dumps(body))
        )
        return json.loads(machine.succeed("cat " + out))

    def create_session(workspace):
        session = api("/sessions", {"workspace": workspace, "policy": "loopback-test"})
        assert session.get("proxy_url", "").startswith("http://127.0.0.1:"), session
        return session

    def server_log():
        return machine.succeed(
            "tail -n 100 ${stateDir}/server.log; "
            "jq -c 'select(.type | test(\"cgroup\"))' ${stateDir}/audit.jsonl | tail -n 20"
        )

    session_a = create_session("${stateDir}/a")
    session_b = create_session("${stateDir}/b")

    with subtest("session B runs a dev server in its command cgroup"):
        request_b = json.dumps({
            "command": "${waitCommandCgroup} && exec python3 -m http.server 18600 --bind 127.0.0.1",
            "cwd": "${stateDir}/b",
            "timeout_ms": 300000,
        })
        machine.succeed(
            "systemd-run --unit=session-b-dev-server -- ${execBash} " + session_b["id"] + " "
            + shlex.quote(request_b) + " /tmp/session-b.json"
        )
        try:
            machine.wait_until_succeeds("ss -Hltn 'sport = :18600' | grep -q LISTEN", timeout=90)
        except Exception:
            print(machine.execute("cat /tmp/session-b.json")[1])
            print(server_log())
            raise
        pid = machine.succeed(
            "ss -Hltnp 'sport = :18600' | grep -o 'pid=[0-9]*' | head -n1 | cut -d= -f2"
        ).strip()
        machine.succeed("grep -q agentsh- /proc/" + pid + "/cgroup")

    with subtest("session A reaches only its own listeners and opted-in host services"):
        request_a = json.dumps({
            "command": "${probeScript} " + shlex.quote(session_a["proxy_url"]) + " "
            + shlex.quote(session_b["proxy_url"]),
            "cwd": "${stateDir}/a",
            "timeout_ms": 120000,
        })
        machine.succeed(
            "${execBash} " + session_a["id"] + " " + shlex.quote(request_a)
            + " /tmp/session-a.json"
        )
        result = json.loads(machine.succeed("cat /tmp/session-a.json"))
        stdout = (result.get("result") or {}).get("stdout", "")
        codes = dict(line.split("=", 1) for line in stdout.split() if "=" in line)
        expected = {
            "own": "200",
            "own_any": "200",
            "own_v6": "200",
            "own_connect": "200",
            "other_dev": "403",
            "other_dev_connect": "403",
            "other_proxy": "403",
            "host": "403",
            "host_any": "403",
            "host_opted_in": "200",
        }
        if result.get("ok") is not True or codes != expected:
            raise AssertionError(
                json.dumps({"codes": codes, "result": result}) + "\n" + server_log()
            )

    with subtest("refusals are audited with the guard that made them"):
        def denied(remote, rule):
            machine.succeed(
                "jq -s -e --arg remote " + shlex.quote(remote) + " --arg rule " + rule + " "
                "'[.[] | select(.type == \"net_connect\" and .remote == $remote and "
                ".policy.rule == $rule and .policy.effective_decision == \"deny\")] "
                "| length >= 1' ${stateDir}/audit.jsonl >/dev/null"
            )

        denied("127.0.0.1:18600", "session-listener-guard")
        denied("127.0.0.1:19091", "session-listener-guard")
        denied(session_b["proxy_url"].removeprefix("http://"), "supervisor-listener-guard")

    machine.succeed("pkill -f 'http.server 18600'")
    machine.wait_until_fails("systemctl is-active --quiet session-b-dev-server", timeout=60)
  '';
}
