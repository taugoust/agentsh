# A strict-jailed command gets the session's own /tmp and /var/tmp and
# does not see /run/user (agentsh#83). The session's ssh agent socket lives
# in the host /tmp, so the detached supervisor shares the host /tmp, as it
# does on a host with a forwarded agent. From a jailed command the check
# shows that systemd-run --user fails, the user bus, another tmux server, a
# Pi background-job tmux server and an ssh ControlMaster socket in the host
# /tmp are gone, that files in /tmp persist from one command to the next and
# are the files the agentsh file tools read and write, and that the sockets
# the policy allows are still reachable at their paths, as are the skills
# and ssh config in pi-supervised's agent dir in XDG_RUNTIME_DIR.
{
  pkgs,
  self,
}:
let
  system = pkgs.stdenv.hostPlatform.system;
  agentsh = self.packages.${system}.default;

  policyDir = pkgs.writeTextDir "private-tmp.yaml" ''
    version: 1
    name: private-tmp
    description: Pi-like unix socket rules for the private tmp check.

    command_rules:
      - name: allow-all-commands
        commands: ["*"]
        decision: allow

    file_rules:
      # Same shape as nix-config's allow-pi-installed-skills-read and
      # sshClientConfigReadPaths for pi-supervised's agent dir.
      - name: allow-pi-agent-dir-reads
        paths:
          - /run/user/1000/agentsh-pi-supervised.test/skills
          - /run/user/1000/agentsh-pi-supervised.test/skills/**
          - /run/user/1000/agentsh-pi-supervised.test/ssh-config
        operations: [read, open, stat, list, readlink, access]
        decision: allow
      - name: allow-all-files
        paths: ["/**"]
        operations: ["*"]
        decision: allow

    network_rules:
      - name: default-deny-network
        domains: ["*"]
        decision: deny

    unix_socket_rules:
      # Same as the base policy: approval could be raced from an allowed
      # path, so this socket must stay hidden.
      - name: base-systemd-private-sockets
        paths: ["/run/user/*/systemd/private", "/run/systemd/private"]
        operations: [connect, sendto]
        decision: approve
        timeout: 5s
      # Same shape as nix-config unix-sockets.nix piSupervised.
      - name: allow-agentsh-approval-ui-socket
        paths: ["/tmp/agentsh-approval-ui-*/approval-ui.sock"]
        operations: [connect]
        decision: allow
      - name: allow-ssh-agent-sockets
        paths: ["''${SSH_AUTH_SOCK:-/__agentsh_no_ssh_auth_sock__}"]
        operations: [connect]
        decision: allow
      - name: allow-runtime-sockets
        paths: ["/run/user/1000/allowed/*.sock"]
        operations: [connect]
        decision: allow
      - name: deny-system-sockets
        paths: ["/var/run/**", "/run/**"]
        operations: [connect, bind, listen, sendto]
        decision: deny

    audit:
      log_allowed: true
      log_denied: true
      log_approved: true
  '';

  listener = pkgs.writeText "listener.py" ''
    import os
    import socket
    import sys

    path = sys.argv[1]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    s.listen(8)
    while True:
        c, _ = s.accept()
        try:
            c.sendall(b"hello\n")
        except OSError:
            pass
        c.close()
  '';

  probe = pkgs.writeText "probe.py" ''
    import socket
    import sys

    for path in sys.argv[1:]:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            c.connect(path)
            print("CONNECTED", path)
        except OSError as e:
            print("REFUSED", path, e.errno)
        finally:
            c.close()
  '';

  master = "/tmp/agentsh-nethelper-alice.Xq1/master.sock";
  agentSock = "/tmp/agent-alice/agent.sock";
  piBgSock = "/run/user/1000/pi-bg-1000-0123456789abcdef/tmux.sock";
  allowedSock = "/run/user/1000/allowed/ok.sock";
  agentDir = "/run/user/1000/agentsh-pi-supervised.test";
in
pkgs.testers.runNixOSTest {
  name = "agentsh-jail-private-tmp";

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
        pkgs.curl
        pkgs.jq
        pkgs.openssh
        pkgs.python3
        pkgs.tmux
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
          default = "private-tmp";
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
    import base64, json, re, shlex

    AG = "${agentsh}/bin/agentsh"
    BASH = "${pkgs.bash}/bin/bash"
    PY = "${pkgs.python3}/bin/python3"
    MASTER = "${master}"
    AGENT = "${agentSock}"
    PIBG = "${piBgSock}"
    ALLOWED = "${allowedSock}"
    AGENT_DIR = "${agentDir}"
    ENV = ("HOME=/home/alice USER=alice LOGNAME=alice XDG_RUNTIME_DIR=/run/user/1000 "
           "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "
           "PATH=/run/current-system/sw/bin SSH_AUTH_SOCK=" + AGENT)

    start_all()
    agent.wait_for_unit("agentsh.service")
    agent.succeed("loginctl enable-linger alice")
    agent.succeed("systemctl start user@1000.service")
    agent.wait_until_succeeds("test -S /run/user/1000/bus")
    agent.wait_until_succeeds("test -S /run/user/1000/systemd/private")
    agent.wait_for_unit("agentsh-nethelper-alice.socket")
    agent.succeed("install -d -o alice -g users /home/alice/work")

    def alice(cmd):
        return ("cd /home/alice/work && runuser -u alice -- env " + ENV + " " + BASH +
                " -c " + shlex.quote(". /etc/profile.d/agentsh-nethelper.sh; " + cmd))

    def background(name, cmd):
        agent.succeed(f"systemd-run --uid=alice --gid=users --unit {name} "
                      f"--setenv=XDG_RUNTIME_DIR=/run/user/1000 -- {cmd}")

    # Host side state of alice that a jailed command must not reach.
    agent.succeed("install -d -m 0700 -o alice -g users /tmp/agent-alice")
    background("alice-ssh-agent", f"/run/current-system/sw/bin/ssh-agent -D -a {AGENT}")
    background("alice-master", f"{PY} ${listener} {MASTER}")
    background("alice-allowed", f"{PY} ${listener} {ALLOWED}")
    agent.succeed(alice("mkdir -p -m 0700 /tmp/tmux-1000 && "
                        "tmux -S /tmp/tmux-1000/default new-session -d -s host 'sleep 3600'"))
    agent.succeed(alice(f"mkdir -p $(dirname {PIBG}) && "
                        f"tmux -S {PIBG} new-session -d -s pibg 'sleep 3600'"))
    for path in (AGENT, MASTER, ALLOWED, "/tmp/tmux-1000/default", PIBG):
        agent.wait_until_succeeds(f"test -S {path}")
    agent.succeed("echo host > /tmp/host-marker && echo host > /var/tmp/host-marker")
    agent.succeed(alice(f"mkdir -p {AGENT_DIR}/skills/demo && "
                        f"echo skill-body > {AGENT_DIR}/skills/demo/SKILL.md && "
                        f"echo 'Host demo' > {AGENT_DIR}/ssh-config && "
                        f"echo secret > {AGENT_DIR}/auth.json"))
    # The host side itself can use all of it.
    agent.succeed(alice("systemd-run --user --wait true"))
    agent.succeed(alice("tmux -S /tmp/tmux-1000/default ls"))
    out = agent.succeed(alice(f"{PY} ${probe} {MASTER} /run/user/1000/bus"))
    assert out.count("CONNECTED") == 2, out

    def start_session():
        rc, out = agent.execute(alice(
            f"{AG} --client-timeout 2h --api-key sk-test-key session start --detach "
            f"--policy private-tmp --workspace /home/alice/work --workspace-mode direct "
            f"--runtime-home real --env-inherit PATH --env-inherit SSH_AUTH_SOCK --json")
            + " 2>/tmp/session-start.err")
        print("session start rc", rc, out, agent.succeed("cat /tmp/session-start.err"))
        assert rc == 0
        return json.loads(out)

    s1 = start_session()
    SOCK, SID, STATE = s1["supervisor_sock"], s1["session_id"], s1["state_dir"]

    def sx(cmd, timeout=300):
        wrapped = cmd + "; echo __RC=$?"
        crc, out = agent.execute(alice(
            f"{AG} --client-timeout 1h --api-key sk-test-key --server unix://{SOCK} "
            f"exec {SID} -- {BASH} -c {shlex.quote(wrapped)}") + " 2>&1", timeout=timeout)
        m = re.findall(r"__RC=(\d+)", out)
        rc = int(m[-1]) if m else 1000 + crc
        print(f"=== {cmd}\nrc={rc}\n{out}")
        return rc, out.split("__RC=")[0]

    def tool(name, body):
        out = agent.succeed(alice(
            f"curl -sS --max-time 30 --unix-socket {SOCK} -H 'Content-Type: application/json' "
            f"-X POST --data-binary {shlex.quote(json.dumps(body))} "
            f"http://localhost/api/v1/sessions/{SID}/tools/{name}"))
        print(f"=== tool {name} {body}\n{out}")
        return json.loads(out)

    with subtest("the supervisor shares the host /tmp"):
        unit = agent.succeed(alice("systemctl --user list-units --plain --no-legend "
                                   "'agentsh-supervisor*' | head -1")).split()[0]
        private = agent.succeed(alice(f"systemctl --user show -p PrivateTmp {unit}"))
        assert "PrivateTmp=no" in private, private

    with subtest("systemd-run --user and the user bus are unreachable"):
        rc, out = sx("XDG_RUNTIME_DIR=/run/user/1000 systemd-run --user --wait true")
        assert rc != 0, out
        rc, out = sx("XDG_RUNTIME_DIR=/run/user/1000 busctl --user list")
        assert rc != 0, out
        # The paths are gone, not only denied by the unix socket policy.
        rc, out = sx("for p in /run/user/1000/bus /run/user/1000/systemd/private; do "
                     "test -e $p && echo VISIBLE $p || echo HIDDEN $p; done; "
                     f"{PY} ${probe} /run/user/1000/bus /run/user/1000/systemd/private")
        assert rc == 0 and "CONNECTED" not in out and "VISIBLE" not in out, out
        assert out.count("REFUSED") == 2 and out.count("HIDDEN") == 2, out
        rc, out = sx("ls -A /run/user; echo ---; ls -A /run/user/1000")
        assert rc == 0, out
        listing = out.split("---")
        assert listing[0].split() == ["1000"], out
        assert sorted(listing[1].split()) == ["agentsh-pi-supervised.test", "allowed"], out

    with subtest("other tmux servers are unreachable"):
        for path in ("/tmp/tmux-1000/default", PIBG):
            rc, out = sx(f"test -e {path} && echo VISIBLE || echo HIDDEN; "
                         f"tmux -S {path} ls")
            assert rc != 0 and "HIDDEN" in out and "VISIBLE" not in out, out
        rc, out = sx("tmux ls")
        assert rc != 0 and "host" not in out, out

    with subtest("an ssh ControlMaster socket in the host /tmp is unreachable"):
        rc, out = sx(f"test -e {MASTER} && echo VISIBLE || echo HIDDEN; "
                     f"{PY} ${probe} {MASTER}; echo LS $(ls -A /tmp)")
        assert rc == 0 and f"REFUSED {MASTER}" in out, out
        assert "HIDDEN" in out and "VISIBLE" not in out, out
        listing = re.search(r"^LS (.*)$", out, re.M)
        assert listing is not None, out
        assert "agentsh-nethelper" not in listing.group(1), out
        assert "host-marker" not in listing.group(1), out

    with subtest("allowed sockets stay reachable"):
        rc, out = sx(f"SSH_AUTH_SOCK={AGENT} ssh-add -l")
        # 1: the agent answered and holds no identity. 2: no agent.
        assert rc == 1 and "no identities" in out, out
        rc, out = sx(f"{PY} ${probe} {ALLOWED}")
        assert rc == 0 and f"CONNECTED {ALLOWED}" in out, out
        rc, out = sx("touch /run/user/1000/own && echo WRITABLE")
        assert rc == 0 and "WRITABLE" in out, out

    with subtest("paths the file policy names in XDG_RUNTIME_DIR stay readable"):
        rc, out = sx(f"cat {AGENT_DIR}/skills/demo/SKILL.md {AGENT_DIR}/ssh-config; "
                     f"ls -A {AGENT_DIR}; "
                     f"test -e {AGENT_DIR}/auth.json && echo VISIBLE || echo HIDDEN")
        assert rc == 0 and "skill-body" in out and "Host demo" in out, out
        assert "HIDDEN" in out and "VISIBLE" not in out and "secret" not in out, out

    with subtest("the session tmp persists across commands"):
        rc, out = sx("echo persisted > /tmp/p.txt && mkdir -p /var/tmp/vd && "
                     "echo v > /var/tmp/vd/f && cat /var/tmp/host-marker")
        assert rc != 0 and "host" not in out, out
        rc, out = sx("cat /tmp/p.txt /var/tmp/vd/f /var/tmp/p.txt; echo TMPDIR=$TMPDIR; "
                     "cat $TMPDIR/p.txt")
        assert rc == 0, out
        assert out.split()[:3] == ["persisted", "v", "persisted"], out
        found = re.search(r"TMPDIR=(\S+)", out)
        assert found is not None, out
        tmpdir = found.group(1)
        assert tmpdir.startswith(STATE + "/"), (tmpdir, STATE)
        assert out.count("persisted") == 3, out
        agent.succeed(f"test -f {tmpdir}/p.txt && test ! -e /tmp/p.txt")
        agent.succeed("test ! -e /var/tmp/vd")

    with subtest("the agentsh file tools see the session tmp"):
        resp = tool("read_file", {"path": "/tmp/p.txt"})
        assert resp["ok"] and resp["result"]["content"] == "persisted\n", resp
        assert resp["result"]["real_path"] == tmpdir + "/p.txt", resp
        resp = tool("read_file", {"path": "/var/tmp/vd/f", "byte_offset": 0})
        assert resp["ok"] and base64.b64decode(resp["result"]["content"]) == b"v\n", resp
        resp = tool("write_file", {"path": "/tmp/from-tool.txt", "content": "tool"})
        assert resp["ok"], resp
        agent.succeed("test ! -e /tmp/from-tool.txt")
        rc, out = sx("cat /tmp/from-tool.txt")
        assert rc == 0 and out.strip() == "tool", out
        resp = tool("read_file", {"path": "/tmp/host-marker"})
        assert not resp["ok"], resp

    with subtest("the host sockets are still there"):
        agent.succeed(alice("tmux -S /tmp/tmux-1000/default ls"))
        agent.succeed(alice(f"tmux -S {PIBG} ls"))
        agent.succeed(alice("systemd-run --user --wait true"))
  '';
}
