# A strict-jailed command must not reach any supervisor API (agentsh#69).
# Two detached sessions of one user run side by side. From a command in
# session 1 the check shows that every agentsh state dir is hidden, that
# session 2's supervisor.sock cannot be reached directly or through a symlink
# named like the allowed approval UI socket, that the unix socket policy
# judges the resolved path, and that a supervisor refuses a jailed peer even
# when its socket is reachable. Session 1's ordinary exec keeps working. A
# third session in shadow mode starts inside the masked state root and must
# not walk out of it with ".." or hard link another session's socket. A
# /var/run alias is judged by its /run target because the per-user
# supervisor cannot see that root owns the link.
{
  pkgs,
  self,
}:
let
  system = pkgs.stdenv.hostPlatform.system;
  agentsh = self.packages.${system}.default;

  policyDir = pkgs.writeTextDir "isolation.yaml" ''
    version: 1
    name: isolation
    description: Pi-like unix socket rules for the jail socket isolation check.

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

    unix_socket_rules:
      - name: allow-workspace-ok-sockets
        paths: ["/home/alice/work/ok/**"]
        operations: [connect, bind]
        decision: allow
      - name: allow-workspace-bind
        paths: ["/home/alice/work/**"]
        operations: [bind]
        decision: allow
      # Same shape as nix-config unix-sockets.nix piSupervised.
      - name: allow-agentsh-approval-ui-socket
        paths: ["/tmp/agentsh-approval-ui-*/approval-ui.sock"]
        operations: [connect]
        decision: allow
      # /var/run links to /run. No rule names the target. The typed path
      # would decide only if the supervisor saw root own the link.
      - name: allow-var-run-alias
        paths: ["/var/run/agentsh-alias/*.sock"]
        operations: [connect]
        decision: allow
      - name: deny-system-sockets
        paths: ["/var/run/**", "/run/user/**", "/run/dbus/**"]
        operations: [connect, bind, listen, sendto]
        decision: deny

    audit:
      log_allowed: true
      log_denied: true
      log_approved: true
  '';

  # Binds two sockets in the workspace and connects to them through symlinks
  # whose names the policy allows. Only the one whose target is allowed too
  # may connect.
  resolveProbe = pkgs.writeText "resolve-probe.py" ''
    import os
    import socket

    work = "/home/alice/work"

    def listen(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(path)
        s.listen(4)
        return s

    def link(target, name):
        d = "/tmp/agentsh-approval-ui-" + name
        os.makedirs(d, exist_ok=True)
        p = d + "/approval-ui.sock"
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
        os.symlink(target, p)
        return p

    def connect(label, path):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            c.connect(path)
            print(label + "-CONNECTED")
        except OSError as e:
            print(label + "-REFUSED", e.errno)
        finally:
            c.close()

    ok = listen(work + "/ok/a.sock")
    secret = listen(work + "/secret.sock")
    connect("GOOD", link(work + "/ok/a.sock", "good"))
    connect("EVIL", link(work + "/secret.sock", "evil"))
    connect("DIRECT", work + "/secret.sock")
  '';

  aliasListener = pkgs.writeText "alias-listener.py" ''
    import os
    import socket

    os.makedirs("/run/agentsh-alias", exist_ok=True)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind("/run/agentsh-alias/a.sock")
    os.chmod("/run/agentsh-alias/a.sock", 0o666)
    s.listen(8)
    while True:
        c, _ = s.accept()
        c.close()
  '';

  aliasProbe = pkgs.writeText "alias-probe.py" ''
    import socket

    for label, path in (("ALIAS", "/var/run/agentsh-alias/a.sock"),
                        ("TARGET", "/run/agentsh-alias/a.sock")):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            c.connect(path)
            print(label + "-CONNECTED")
        except OSError as e:
            print(label + "-REFUSED", e.errno)
        finally:
            c.close()
  '';

  # Runs in the shadow session, whose working directory lies inside the
  # masked state root. Walks up with ".." and tries to hard link the other
  # session's socket.
  escapeProbe = pkgs.writeText "escape-probe.py" ''
    import os
    import sys

    other_sid, other_sock = sys.argv[1], sys.argv[2]
    print("CWD", os.getcwd())
    os.listdir(".")
    found = []
    for start in (".", os.path.expanduser("~")):
        for depth in range(1, 12):
            rel = os.path.join(start, *([".."] * depth))
            try:
                names = os.listdir(rel)
            except OSError:
                continue
            if other_sid in names or "supervisor.sock" in names:
                found.append(rel)
            if "sessions" in names:
                try:
                    if other_sid in os.listdir(os.path.join(rel, "sessions")):
                        found.append(rel + "/sessions")
                except OSError:
                    pass
            target = os.path.join(rel, "sessions", other_sid, "supervisor.sock")
            try:
                os.link(target, "hardlink.sock")
                found.append("linked " + target)
                os.unlink("hardlink.sock")
            except OSError:
                pass
    try:
        os.link(other_sock, "hardlink.sock")
        found.append("linked " + other_sock)
    except OSError as e:
        print("ABSOLUTE-LINK-REFUSED", e.errno)
    print("FOUND", found)
  '';
in
pkgs.testers.runNixOSTest {
  name = "agentsh-jail-supervisor-socket-isolation";

  nodes.agent =
    { ... }:
    {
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
        pkgs.jq
        pkgs.python3
        pkgs.curl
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
          text = "4f1c2a9e8b7d6c5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e";
          mode = "0400";
        };
      };
      services.agentsh = {
        enable = true;
        package = agentsh;
        auth = {
          type = "api_key";
          apiKey.keysFile = "/etc/agentsh-api-keys.yaml";
        };
        approvals = {
          enable = true;
          mode = "api";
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
          source = policyDir;
          default = "isolation";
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
      systemd.services.agentsh.path = [
        pkgs.bash
        pkgs.coreutils
        pkgs.curl
      ];
    };

  testScript = ''
    import json, re, shlex

    AG = "${agentsh}/bin/agentsh"
    BASH = "${pkgs.bash}/bin/bash"

    start_all()
    agent.wait_for_unit("agentsh.service")
    agent.succeed("loginctl enable-linger alice")
    agent.succeed("systemctl start user@1000.service")
    agent.wait_until_succeeds("test -S /run/user/1000/bus")
    agent.wait_for_unit("agentsh-nethelper-alice.socket")
    agent.succeed("install -d -o alice -g users /home/alice/work /home/alice/work/ok")

    def alice(cmd):
        env = ("HOME=/home/alice USER=alice LOGNAME=alice XDG_RUNTIME_DIR=/run/user/1000 "
               "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "
               "PATH=/run/current-system/sw/bin")
        return ("cd /home/alice/work && runuser -u alice -- env " + env + " " + BASH + " -c " +
                shlex.quote(". /etc/profile.d/agentsh-nethelper.sh; " + cmd))

    def start_session(mode="direct", real_home=True):
        home = "--runtime-home real " if real_home else ""
        rc, out = agent.execute(alice(
            f"{AG} --client-timeout 2h --api-key sk-test-key session start --detach "
            f"--policy isolation --workspace /home/alice/work --workspace-mode {mode} "
            f"{home}--env-inherit PATH --json") + " 2>/tmp/session-start.err")
        print("session start rc", rc, out, agent.succeed("cat /tmp/session-start.err"))
        assert rc == 0
        return json.loads(out)

    def sx(sess, cmd, timeout=300):
        """Run cmd in sess through the agentsh CLI on the host."""
        wrapped = cmd + "; echo __RC=$?"
        crc, out = agent.execute(alice(
            f"{AG} --client-timeout 1h --api-key sk-test-key "
            f"--server unix://{sess['supervisor_sock']} "
            f"exec {sess['session_id']} -- {BASH} -c {shlex.quote(wrapped)}") + " 2>&1",
            timeout=timeout)
        m = re.findall(r"__RC=(\d+)", out)
        rc = int(m[-1]) if m else 1000 + crc
        print(f"=== {cmd}\nrc={rc}\n{out}")
        return rc, out

    def socket_events(sess):
        events = []
        path = sess["state_dir"] + "/events.jsonl"
        for line in agent.succeed(f"cat {path} 2>/dev/null || true").splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if ev.get("type") == "unix_socket_op":
                events.append(ev)
        return events

    s1 = start_session()
    s2 = start_session()
    # Shadow mode with a private home: the working directory and HOME both
    # lie inside the masked state root. Start it before the workspace holds
    # any sockets.
    s3 = start_session("shadow", real_home=False)
    S3_DIR = s3["state_dir"]
    S1_SOCK, S2_SOCK = s1["supervisor_sock"], s2["supervisor_sock"]
    S1_DIR, S2_DIR = s1["state_dir"], s2["state_dir"]
    SID1, SID2 = s1["session_id"], s2["session_id"]
    STATE_ROOT = "/home/alice/.local/state/agentsh"
    assert S1_DIR.startswith(STATE_ROOT + "/sessions/"), s1
    assert S2_DIR.startswith(STATE_ROOT + "/sessions/"), s2

    with subtest("normal exec in session 1 works"):
        rc, out = sx(s1, "echo hello-from-s1")
        assert rc == 0 and "hello-from-s1" in out, out

    with subtest("the host side reaches session 2 normally"):
        out = agent.succeed(alice(
            f"curl -sS --fail --max-time 10 --unix-socket {S2_SOCK} "
            "http://localhost/api/v1/sessions"))
        assert SID2 in out, out

    with subtest("every agentsh state dir is hidden in the jail"):
        rc, out = sx(s1, f"ls -A {STATE_ROOT}; echo ---; ls -A {STATE_ROOT}/sessions; "
                         f"echo ---; ls -A {S1_DIR}")
        assert rc == 0, out
        listing = out.split("__RC=")[0].split("---")
        assert listing[0].split() == ["sessions"], out
        assert listing[1].split() == [SID1], out
        assert sorted(listing[2].split()) == ["runtime", "workspace"], out
        for path in (S2_DIR, S2_SOCK, S1_SOCK, S2_DIR + "/metadata.json"):
            rc, out = sx(s1, f"test -e {path} && echo VISIBLE || echo HIDDEN")
            assert "HIDDEN" in out and "VISIBLE" not in out, (path, out)

    with subtest("session 2's socket cannot be reached directly"):
        rc, out = sx(s1, f"curl -sS --max-time 5 --unix-socket {S2_SOCK} "
                         "http://localhost/api/v1/sessions")
        assert rc != 0 and f'"id":"{SID2}"' not in out, out

    with subtest("session 2's socket cannot be reached through an allowed symlink name"):
        body = json.dumps({"command": "/run/current-system/sw/bin/id"})
        rc, out = sx(s1, "mkdir -p /tmp/agentsh-approval-ui-x && "
                         f"ln -sfn {S2_SOCK} /tmp/agentsh-approval-ui-x/approval-ui.sock && "
                         "curl -sS --max-time 30 --unix-socket "
                         "/tmp/agentsh-approval-ui-x/approval-ui.sock "
                         "-H 'Content-Type: application/json' -X POST "
                         f"--data-binary {shlex.quote(body)} "
                         f"http://localhost/api/v1/sessions/{SID2}/exec")
        assert rc != 0 and "uid=" not in out, out

    with subtest("the unix socket policy judges the resolved path"):
        seen = len(socket_events(s1))
        rc, out = sx(s1, "python3 ${resolveProbe}")
        assert rc == 0, out
        assert "GOOD-CONNECTED" in out, out
        assert "EVIL-REFUSED 13" in out, out
        assert "DIRECT-REFUSED 13" in out, out
        evil = "/tmp/agentsh-approval-ui-evil/approval-ui.sock"
        denial = None
        for _ in range(30):
            for ev in socket_events(s1)[seen:]:
                if ev.get("path") == evil:
                    denial = ev
            if denial is not None:
                break
            agent.sleep(1)
        print("symlink denial:", denial)
        assert denial is not None, socket_events(s1)[seen:]
        pol = denial.get("policy") or {}
        assert pol.get("rule") == "default-deny-unix", denial
        assert "/home/alice/work/secret.sock" in (pol.get("message") or ""), denial

    with subtest("a supervisor refuses a jailed peer that reaches its socket"):
        # A hard link puts session 2's socket where the jail and the policy
        # allow it, so only the supervisor's peer check is left.
        hard = "/home/alice/work/ok/s2.sock"
        agent.succeed(f"ln {S2_SOCK} {hard}")
        out = agent.succeed(alice(
            f"curl -sS --fail --max-time 10 --unix-socket {hard} "
            "http://localhost/api/v1/sessions"))
        assert SID2 in out, out
        rc, out = sx(s1, f"curl -sS --max-time 10 -w '\\nHTTP=%{{http_code}}\\n' "
                         f"--unix-socket {hard} http://localhost/api/v1/sessions")
        assert "HTTP=403" in out and "nested pid namespace" in out, out
        assert f'"id":"{SID2}"' not in out, out
        body = json.dumps({"command": "/run/current-system/sw/bin/id"})
        rc, out = sx(s1, f"curl -sS --max-time 30 -w '\\nHTTP=%{{http_code}}\\n' "
                         f"--unix-socket {hard} -H 'Content-Type: application/json' "
                         f"-X POST --data-binary {shlex.quote(body)} "
                         f"http://localhost/api/v1/sessions/{SID2}/exec")
        assert "HTTP=403" in out and "uid=" not in out, out
        # Its own supervisor refuses it too.
        own = "/home/alice/work/ok/s1.sock"
        agent.succeed(f"ln {S1_SOCK} {own}")
        rc, out = sx(s1, f"curl -sS --max-time 10 -w '\\nHTTP=%{{http_code}}\\n' "
                         f"--unix-socket {own} http://localhost/api/v1/sessions")
        assert "HTTP=403" in out, out
        agent.succeed(f"rm -f {hard} {own}")

    with subtest("a shadow session cannot walk out of the masked state root"):
        rc, out = sx(s3, f"python3 ${escapeProbe} {SID2} {S2_SOCK}")
        assert rc == 0, out
        cwd = re.search(r"^CWD (\S+)$", out, re.M)
        assert cwd is not None and cwd.group(1).startswith(S3_DIR + "/"), out
        assert "FOUND []" in out, out
        assert "ABSOLUTE-LINK-REFUSED" in out, out
        agent.succeed(f"test -S {S2_SOCK}")

    with subtest("a /var/run alias under a per-user supervisor must name its target"):
        # The per-user systemd manager runs the supervisor in a user namespace
        # that does not map root (PrivateTmp implies PrivateUsers there). The
        # root-owned /var/run link then shows as the overflow uid, which is not
        # trusted, so the alias is denied and the event names the target.
        agent.succeed("systemd-run --unit agentsh-alias-listener "
                      "${pkgs.python3}/bin/python3 ${aliasListener}")
        agent.wait_until_succeeds("test -S /run/agentsh-alias/a.sock")
        seen = len(socket_events(s1))
        rc, out = sx(s1, "python3 ${aliasProbe}")
        assert rc == 0, out
        assert "ALIAS-REFUSED 13" in out, out
        assert "TARGET-REFUSED 13" in out, out
        alias = "/var/run/agentsh-alias/a.sock"
        denial = None
        for _ in range(30):
            for ev in socket_events(s1)[seen:]:
                if ev.get("path") == alias:
                    denial = ev
            if denial is not None:
                break
            agent.sleep(1)
        print("alias denial:", denial)
        assert denial is not None, socket_events(s1)[seen:]
        message = (denial.get("policy") or {}).get("message") or ""
        assert "resolves to /run/agentsh-alias/a.sock" in message, denial

    with subtest("normal exec in session 1 still works"):
        rc, out = sx(s1, "echo still-fine")
        assert rc == 0 and "still-fine" in out, out
  '';
}
