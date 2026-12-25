# Checks that the session proxy reaches only loopback listeners owned by the
# session's own commands where the proxy is the commands' only path to the
# network.
#
# Strict part: the deployed setup (AgentSH NixOS module, root nethelper,
# cgroups, eBPF enforce and required, so every command runs in a strict jail
# behind the proxy-required gate) with detached sessions of alice. One command
# of session A starts dev servers on a background lane, and a later command
# of session A reaches them through the proxy. Through the same proxy it must
# not reach a dev server of session B, session B's proxy, or a service on the
# host, unless a host_service policy rule opts that service in.
#
# Transparent part: a root server whose sessions run in a network namespace
# whose TCP is redirected to the transparent proxy. A command there must not
# reach a host service through it unless a host_service rule opts it in.
{
  pkgs,
  self,
}:
let
  system = pkgs.stdenv.hostPlatform.system;
  agentsh = self.packages.${system}.default;
  yaml = pkgs.formats.yaml { };
  bash = "${pkgs.bash}/bin/bash";
  curl = "${pkgs.curl}/bin/curl";
  python = "${pkgs.python3}/bin/python3";
  transparentState = "/var/lib/agentsh-transparent";

  # The transparent namespace's host side lives in 10.250.0.0/16.
  policy = {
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
    unix_socket_rules = [
      {
        name = "allow-all-unix";
        paths = [ "/**" ];
        decision = "allow";
      }
    ];
    network_rules = [
      {
        name = "host-opted-in";
        cidrs = [
          "127.0.0.1/32"
          "10.250.0.0/16"
        ];
        ports = [ 19090 ];
        decision = "allow";
        host_service = true;
      }
      {
        name = "allow-local";
        cidrs = [
          "127.0.0.0/8"
          "0.0.0.0/32"
          "::1/128"
          "10.250.0.0/16"
        ];
        decision = "allow";
      }
      {
        name = "default-deny-network";
        domains = [ "*" ];
        decision = "deny";
      }
    ];
    audit = {
      log_allowed = true;
      log_denied = true;
    };
  };

  policyDirectory = pkgs.writeTextDir "loopback-test.yaml" (builtins.toJSON policy);

  transparentConfig = yaml.generate "agentsh-transparent-config.yaml" {
    server = {
      http.addr = "127.0.0.1:18081";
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
      base_dir = "${transparentState}/sessions";
      workspace_overlay.enabled = false;
      workspace_shadow.enabled = false;
    };
    audit = {
      enabled = true;
      output = "${transparentState}/audit.jsonl";
      storage.sqlite_path = "${transparentState}/events.db";
    };
    sandbox = {
      fuse.enabled = false;
      network = {
        enabled = true;
        transparent.enabled = true;
      };
      unix_sockets.enabled = false;
      seccomp.enabled = false;
      ptrace.enabled = false;
    };
  };

  # Dev servers of session A, started on a background lane.
  devServers = pkgs.writeShellScript "loopback-dev-servers" ''
    ${python} -m http.server 18500 --bind 127.0.0.1 >/dev/null 2>&1 &
    ${python} -m http.server 18501 --bind ::1 >/dev/null 2>&1 &
    sleep 300
  '';

  # A later command of session A. $1 is the proxy of session B.
  probeScript = pkgs.writeShellScript "loopback-probe" ''
    set -u
    proxy="''${HTTP_PROXY:?}"
    echo "proxy=$proxy"
    get() { ${curl} -s -o /dev/null -w '%{http_code}' --noproxy ''' -x "$proxy" "$1"; }
    tunnel() { ${curl} -s -o /dev/null -w '%{http_connect}' --noproxy ''' -x "$proxy" -p "$1"; }
    echo "own=$(get http://127.0.0.1:18500/)"
    echo "own_any=$(get http://0.0.0.0:18500/)"
    echo "own_v6=$(get 'http://[::1]:18501/')"
    echo "own_connect=$(tunnel http://127.0.0.1:18500/)"
    echo "other_dev=$(get http://127.0.0.1:18600/)"
    echo "other_dev_connect=$(tunnel http://127.0.0.1:18600/)"
    echo "other_proxy=$(tunnel "$1")"
    echo "own_proxy=$(tunnel "$proxy")"
    echo "host=$(get http://127.0.0.1:19091/)"
    echo "host_any=$(get http://0.0.0.0:19091/)"
    echo "host_opted_in=$(get http://127.0.0.1:19090/)"
  '';

  # A command in the transparent namespace. It reaches the host through the
  # host side of its veth, which the namespace's routes use as gateway.
  transparentProbe = pkgs.writeShellScript "loopback-transparent-probe" ''
    set -u
    gw=$(${pkgs.iproute2}/bin/ip -4 route show default | ${pkgs.gawk}/bin/awk '{print $3}')
    # Connect directly, so the namespace redirects the connection to the
    # transparent proxy.
    get() { ${curl} -sS -o /dev/null -w '%{http_code}' --max-time 10 --noproxy '*' "$1"; }
    echo "gateway=$gw"
    echo "host=$(get "http://$gw:19091/")"
    echo "host_opted_in=$(get "http://$gw:19090/")"
  '';

  # Runs exec_bash on the transparent server: $1 is the session ID, $2 the
  # request JSON and $3 the response file. Commands with a cgroup hook start
  # stopped under ptrace, and releasing them sometimes fails with
  # E_PRE_EXEC_RELEASE before the command starts. That failure is unrelated to
  # this check, so such a command is retried.
  execBash = pkgs.writeShellScript "exec-bash" ''
    set -u
    for _ in 1 2 3 4 5; do
      ${curl} -sS -o "$3" -H 'content-type: application/json' -X POST \
        "http://127.0.0.1:18081/api/v1/sessions/$1/tools/exec_bash" --data "$2"
      ${pkgs.gnugrep}/bin/grep -q E_PRE_EXEC_RELEASE "$3" || exit 0
    done
  '';

  hostService = port: {
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" ];
    serviceConfig.ExecStart = "${python} -m http.server ${toString port} --bind 0.0.0.0";
  };
in
pkgs.testers.runNixOSTest {
  name = "agentsh-proxy-loopback-ownership";

  nodes.machine = {
    imports = [ self.nixosModules.default ];
    system.stateVersion = "25.11";
    virtualisation = {
      memorySize = 4096;
      cores = 4;
    };
    users.users.alice = {
      isNormalUser = true;
      uid = 1000;
    };
    environment.systemPackages = [
      pkgs.curl
      pkgs.iproute2
      pkgs.jq
      pkgs.procps
      pkgs.python3
    ];
    environment.etc = {
      "agentsh-api-keys.yaml" = {
        text = ''
          - id: "test"
            key: "sk-test-key"
            role: "admin"
        '';
        mode = "0444";
      };
      "agentsh-nethelper-alice" = {
        text = "5e2d3b0f9c8e7d6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f";
        mode = "0400";
      };
    };

    # The deployed setup.
    services.agentsh = {
      enable = true;
      package = agentsh;
      auth = {
        type = "api_key";
        apiKey.keysFile = "/etc/agentsh-api-keys.yaml";
      };
      nethelper = {
        enable = true;
        instances.alice = {
          user = "alice";
          uid = 1000;
          credentialFile = "/etc/agentsh-nethelper-alice";
        };
      };
      policies = {
        source = policyDirectory;
        default = "loopback-test";
      };
      sandbox = {
        cgroups.enable = true;
        network = {
          ebpf = {
            enforce = true;
            required = true;
          };
          transparent.enable = true;
        };
      };
    };
    systemd = {
      services = {
        agentsh.path = [
          pkgs.bash
          pkgs.coreutils
        ];

        # Services on the host that no session owns.
        host-service-opted-in = hostService 19090;
        host-service-private = hostService 19091;

        loopback-transparent = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          # exec_bash looks up bash on the supervisor's PATH, and the session
          # namespace is set up with ip and iptables.
          path = [
            pkgs.bash
            pkgs.coreutils
            pkgs.iproute2
            pkgs.iptables
          ];
          serviceConfig = {
            ExecStart = "${agentsh}/bin/agentsh server --config ${transparentConfig}";
            StandardOutput = "append:${transparentState}/server.log";
            StandardError = "append:${transparentState}/server.log";
          };
        };
      };
      tmpfiles.rules = [
        "d ${transparentState} 0700 root root -"
        "d ${transparentState}/work 0755 root root -"
      ];
    };
  };

  testScript = ''
    import json
    import re
    import shlex

    AG = "${agentsh}/bin/agentsh"

    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("agentsh.service")
    machine.wait_for_unit("host-service-opted-in.service")
    machine.wait_for_unit("host-service-private.service")
    machine.wait_for_open_port(19090)
    machine.wait_for_open_port(19091)
    machine.succeed("loginctl enable-linger alice")
    machine.succeed("systemctl start user@1000.service")
    machine.wait_until_succeeds("test -S /run/user/1000/bus")
    machine.wait_for_unit("agentsh-nethelper-alice.socket")
    machine.succeed("install -d -o alice -g users /home/alice/a /home/alice/b")

    def alice(cmd):
        env = ("HOME=/home/alice USER=alice LOGNAME=alice XDG_RUNTIME_DIR=/run/user/1000 "
               "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "
               "PATH=/run/current-system/sw/bin")
        return ("cd /home/alice && ${pkgs.util-linux}/bin/runuser -u alice -- env " + env +
                " ${bash} -c " +
                shlex.quote(". /etc/profile.d/agentsh-nethelper.sh; " + cmd))

    def start_session(workspace):
        rc, out = machine.execute(alice(
            f"{AG} --client-timeout 30m --api-key sk-test-key session start --detach "
            f"--policy loopback-test --workspace {workspace} --workspace-mode direct "
            "--env-inherit PATH --json") + " 2>/tmp/session-start.err")
        assert rc == 0, out + machine.succeed("cat /tmp/session-start.err")
        return json.loads(out)

    def exec_cmd(sess, cmd):
        return (f"{AG} --client-timeout 30m --api-key sk-test-key "
                f"--server unix://{sess['supervisor_sock']} exec {sess['session_id']} -- "
                f"${bash} -c {shlex.quote(cmd)}")

    def sx(sess, cmd):
        rc, out = machine.execute(alice(exec_cmd(sess, cmd + "; echo __RC=$?")) + " 2>&1")
        m = re.findall(r"__RC=(\d+)", out)
        return (int(m[-1]) if m else 1000 + rc), out

    def listening(port, unit):
        try:
            machine.wait_until_succeeds(
                f"ss -Hltn 'sport = :{port}' | grep -q LISTEN", timeout=120
            )
        except Exception:
            print(machine.execute(f"journalctl -u {unit} --no-pager | tail -n 60")[1])
            print(machine.execute("cat /tmp/session-a-dev.json 2>/dev/null")[1])
            raise
        pid = machine.succeed(
            f"ss -Hltnp 'sport = :{port}' | grep -o 'pid=[0-9]*' | head -n1 | cut -d= -f2"
        ).strip()
        # Created in a command cgroup, named agentsh-<session>-<command>.
        machine.succeed(f"grep -q /agentsh-session- /proc/{pid}/cgroup")

    def background(unit, cmd):
        return ("systemd-run --unit=" + unit +
                " --setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin -- ${bash} -c " +
                shlex.quote(cmd))

    def events(sess):
        out = machine.succeed(f"cat {sess['state_dir']}/events.jsonl 2>/dev/null || true")
        parsed = []
        for line in out.splitlines():
            try:
                parsed.append(json.loads(line))
            except ValueError:
                pass
        return parsed

    def denied(evs, remote, rule):
        return any(
            ev.get("type") == "net_connect" and ev.get("remote") == remote
            and (ev.get("policy") or {}).get("rule") == rule
            and (ev.get("policy") or {}).get("effective_decision") == "deny"
            for ev in evs
        )

    session_a = start_session("/home/alice/a")
    session_b = start_session("/home/alice/b")

    rc, out = sx(session_b, "printenv HTTP_PROXY")
    print("session B proxy:", out)
    assert rc == 0, out
    proxy_match = re.search(r"http://127\.0\.0\.1:\d+", out)
    assert proxy_match is not None, out
    proxy_b = proxy_match.group(0)

    with subtest("session B runs a dev server in a jailed command"):
        machine.succeed(
            background("session-b-dev-server", alice(exec_cmd(
                session_b, "exec ${python} -m http.server 18600 --bind 127.0.0.1"
            )))
        )
        listening(18600, "session-b-dev-server")

    with subtest("one command of session A starts dev servers on a background lane"):
        request = json.dumps({
            "command": "${devServers}",
            "request_id": "6f1d2c3b-4a59-4e8f-9b7a-1c2d3e4f5a6b",
            "background": True,
            "timeout_ms": 600000,
        })
        machine.succeed(
            background("session-a-dev-servers", alice(
                "${curl} -sS -o /tmp/session-a-dev.json -H 'content-type: application/json' "
                "-H 'X-API-Key: sk-test-key' --unix-socket " + session_a["supervisor_sock"] +
                " -X POST http://localhost/api/v1/sessions/" + session_a["session_id"] +
                "/tools/exec_bash --data " + shlex.quote(request)
            ))
        )
        listening(18500, "session-a-dev-servers")
        listening(18501, "session-a-dev-servers")

    with subtest("a later command of session A reaches only its own listeners"):
        # exec_bash runs beside the background lane. agentsh exec would wait
        # for the lane to finish.
        request = json.dumps({
            "command": "${probeScript} " + shlex.quote(proxy_b),
            "timeout_ms": 120000,
        })
        machine.succeed(alice(
            "${curl} -sS -o /tmp/session-a-probe.json -H 'content-type: application/json' "
            "-H 'X-API-Key: sk-test-key' --unix-socket " + session_a["supervisor_sock"] +
            " -X POST http://localhost/api/v1/sessions/" + session_a["session_id"] +
            "/tools/exec_bash --data " + shlex.quote(request)
        ))
        response = json.loads(machine.succeed("cat /tmp/session-a-probe.json"))
        result = response.get("result") or {}
        rc = result.get("exit_code")
        out = result.get("stdout", "")
        codes = dict(re.findall(r"^(\w+)=(\S*)$", out, re.M))
        proxy_a = codes.pop("proxy", "")
        expected = {
            "own": "200",
            "own_any": "200",
            "own_v6": "200",
            "own_connect": "200",
            "other_dev": "403",
            "other_dev_connect": "403",
            "other_proxy": "403",
            "own_proxy": "403",
            "host": "403",
            "host_any": "403",
            "host_opted_in": "200",
        }
        assert rc == 0 and codes == expected, json.dumps({"codes": codes, "response": response})


    with subtest("strict refusals are audited with the guard that made them"):
        # Each detached session has its own supervisor process, so session
        # B's proxy is another process's listener to session A, not one of
        # session A's supervisor listeners.
        wanted = [
            ("127.0.0.1:19091", "session-listener-guard"),
            ("0.0.0.0:19091", "session-listener-guard"),
            (proxy_b.removeprefix("http://"), "session-listener-guard"),
            (proxy_a.removeprefix("http://"), "supervisor-listener-guard"),
        ]
        connects = []
        for _ in range(30):
            connects = [ev for ev in events(session_a) if ev.get("type") == "net_connect"]
            if all(denied(connects, remote, rule) for remote, rule in wanted):
                break
            machine.sleep(1)
        missing = [w for w in wanted if not denied(connects, *w)]
        assert not missing, json.dumps({
            "missing": missing,
            "net_connect": [
                {"remote": ev.get("remote"), "policy": ev.get("policy")} for ev in connects
            ],
        })

    # The bracket keeps pkill from matching the shell that runs it.
    machine.succeed("pkill -f '[h]ttp.server 18600' || true")
    machine.succeed("pkill -f '[l]oopback-dev-servers' || true")
    machine.succeed("pkill -f '[h]ttp.server 1850' || true")

    with subtest("transparent proxy refuses host services it was not told to open"):
        machine.wait_for_unit("loopback-transparent.service")
        machine.wait_until_succeeds("curl -fsS http://127.0.0.1:18081/health", timeout=60)
        machine.succeed(
            "curl -sS -o /tmp/transparent-session.json -H 'content-type: application/json' "
            "-X POST http://127.0.0.1:18081/api/v1/sessions --data " + shlex.quote(json.dumps({
                "workspace": "${transparentState}/work", "policy": "loopback-test",
            }))
        )
        transparent = json.loads(machine.succeed("cat /tmp/transparent-session.json"))
        assert "id" in transparent, transparent
        machine.succeed(
            "jq -s -e --arg s " + transparent["id"] + " "
            "'[.[] | select(.type == \"transparent_net_ready\" and .session_id == $s)] "
            "| length == 1' ${transparentState}/audit.jsonl >/dev/null"
        )
        request = json.dumps({
            "command": "${transparentProbe}",
            "cwd": "${transparentState}/work",
            "timeout_ms": 120000,
        })
        machine.succeed(
            "${execBash} " + transparent["id"] + " " + shlex.quote(request) +
            " /tmp/transparent-probe.json"
        )
        result = json.loads(machine.succeed("cat /tmp/transparent-probe.json"))
        stdout = (result.get("result") or {}).get("stdout", "")
        codes = dict(re.findall(r"^(\w+)=(\S*)$", stdout, re.M))
        gateway = codes.get("gateway", "")
        if not (gateway.startswith("10.250.") and codes.get("host") == "000"
                and codes.get("host_opted_in") == "200"):
            print(machine.execute(
                "jq -c 'select(.type | test(\"net_|transparent\"))' "
                "${transparentState}/audit.jsonl | tail -n 20; "
                "tail -n 40 ${transparentState}/server.log; iptables -t nat -S; iptables -S INPUT"
            )[1])
            raise AssertionError(json.dumps(result))
        machine.succeed(
            "jq -s -e --arg remote " + shlex.quote(gateway + ":19091") + " "
            "'[.[] | select(.type == \"net_connect\" and .remote == $remote and "
            ".policy.rule == \"session-listener-guard\" and "
            ".policy.effective_decision == \"deny\")] | length >= 1' "
            "${transparentState}/audit.jsonl >/dev/null"
        )
  '';
}
