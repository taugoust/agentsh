# A strict-jailed command gets the session's own /tmp and /var/tmp, its own
# /dev/shm, and does not see /run/user (agentsh#83). The session's ssh agent
# socket lives in the host /tmp, so the detached supervisor shares the host
# /tmp, as it does on a host with a forwarded agent. From a jailed command
# the check shows that systemd-run --user fails, the user bus, another tmux
# server, a Pi background-job tmux server, an ssh ControlMaster socket in the
# host /tmp, the host /dev/shm and a host abstract unix socket are out of
# reach, that /run/user is read-only and the jail's runtime dir writable,
# that files in /tmp persist from one command to the next, are the files the
# agentsh file tools read, write and edit, and work as a command's working
# directory, and that the sockets the policy allows are still reachable at
# their paths, as are the skills and ssh config in pi-supervised's agent dir
# in XDG_RUNTIME_DIR. A directory there that holds a socket the policy does
# not allow stays hidden.
#
# With landlock set, the supervisor also enables Landlock and the seccomp
# file monitor as nix-config's agentsh-pi-host does, and the policy allows
# writes only below the directories a session uses.
{
  pkgs,
  self,
  landlock ? false,
}:
let
  system = pkgs.stdenv.hostPlatform.system;
  agentsh = self.packages.${system}.default;

  # The whole file_rules section, with its items at the key's indentation,
  # so that the parts keep their indentation when they are joined and
  # interpolated.
  fileRules = ''
    file_rules:
    # Same shape as nix-config's allow-pi-installed-skills-read and
    # sshClientConfigReadPaths for pi-supervised's agent dir.
    - name: allow-pi-agent-dir-reads
      paths:
        - /run/user/1000/agentsh-pi-supervised.test/skills
        - /run/user/1000/agentsh-pi-supervised.test/skills/**
        - /run/user/1000/agentsh-pi-supervised.test/ssh-config
        - /run/user/1000/agentsh-pi-supervised.test/tools
        - /run/user/1000/agentsh-pi-supervised.test/tools/**
      operations: [read, open, stat, list, readlink, access]
      decision: allow
    # pi-supervised's agent dir is read-only by policy, although the rules
    # below allow writes to /run/user/**.
    - name: deny-pi-agent-dir-writes
      paths:
        - /run/user/1000/agentsh-pi-supervised.test
        - /run/user/1000/agentsh-pi-supervised.test/**
      operations: [write, create, delete, rename, chmod, chown, link, symlink]
      decision: deny
  ''
  + (if landlock then landlockFileRules else openFileRules);

  landlockFileRules = ''
    - name: allow-execute
      paths: ["/nix/store/**", "/run/current-system/**"]
      operations: [execute, read, open, stat, list, readlink, access]
      decision: allow
    - name: allow-reads
      paths: ["/**"]
      operations: [read, open, stat, list, readlink, access]
      decision: allow
    - name: allow-session-writes
      paths:
        - /home/alice/**
        - /tmp/**
        - /var/tmp/**
        - /dev/shm/**
        - /run/user/**
        - /dev/null
        - /dev/tty
        - /dev/pts/**
      operations: ["*"]
      decision: allow
  '';

  openFileRules = ''
    - name: allow-all-files
      paths: ["/**"]
      operations: ["*"]
      decision: allow
  '';

  policyDir = pkgs.writeTextDir "private-tmp.yaml" ''
    version: 1
    name: private-tmp
    description: Pi-like unix socket rules for the private tmp check.

    command_rules:
      - name: allow-all-commands
        commands: ["*"]
        decision: allow

    ${fileRules}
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
      # The policy allows these abstract sockets, so only the Landlock scope
      # keeps the jail off the host's one.
      - name: allow-test-abstract-sockets
        paths: ["@fix83-*"]
        operations: [connect, bind, listen, sendto]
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
    if path.startswith("@"):
        path = "\0" + path[1:]
    else:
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

  # Connects to each path. "@name" is an abstract address.
  probe = pkgs.writeText "probe.py" ''
    import socket
    import sys

    for path in sys.argv[1:]:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        address = "\0" + path[1:] if path.startswith("@") else path
        try:
            c.connect(address)
            print("CONNECTED", path)
        except OSError as e:
            print("REFUSED", path, e.errno)
        finally:
            c.close()
  '';

  # Listens on an abstract socket and connects to it from a child process:
  # a jail-internal listener must keep working under the Landlock scope.
  innerAbstract = pkgs.writeText "inner-abstract.py" ''
    import os
    import socket

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind("\0fix83-inner")
    s.listen(1)
    if os.fork() == 0:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect("\0fix83-inner")
        c.sendall(b"inner\n")
        os._exit(0)
    conn, _ = s.accept()
    print("INNER", conn.recv(16).decode().strip())
    os.wait()
  '';

  master = "/tmp/agentsh-nethelper-alice.Xq1/master.sock";
  agentSock = "/tmp/agent-alice/agent.sock";
  piBgSock = "/run/user/1000/pi-bg-1000-0123456789abcdef/tmux.sock";
  allowedSock = "/run/user/1000/allowed/ok.sock";
  agentDir = "/run/user/1000/agentsh-pi-supervised.test";
in
pkgs.testers.runNixOSTest {
  name = "agentsh-jail-private-tmp" + (if landlock then "-landlock" else "");

  nodes.agent =
    { lib, ... }:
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
        pkgs.git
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
        }
        // lib.optionalAttrs landlock {
          # Same as nix-config's agentsh-pi-host.
          seccomp.fileMonitor = {
            enable = true;
            enforceWithoutFUSE = true;
            interceptMetadata = false;
            writeOnlyOpens = false;
            openatEmulation = true;
            blockIOUring = true;
          };
        };
        extraConfig = lib.optionalAttrs landlock {
          landlock = {
            enabled = true;
            allow_execute = [
              "/nix/store"
              "/run/current-system"
            ];
            network = {
              allow_connect_tcp = true;
              allow_bind_tcp = true;
            };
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
    LANDLOCK = ${if landlock then "True" else "False"}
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
    abi = int(agent.succeed(f"{PY} -c 'import ctypes; "
                            "print(ctypes.CDLL(None).syscall(444, None, 0, 1))'").strip())
    print("Landlock ABI", abi)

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
    background("alice-abstract", f"{PY} ${listener} @fix83-host")
    background("alice-tools", f"{PY} ${listener} {AGENT_DIR}/tools/hidden.sock")
    agent.succeed(alice("mkdir -p -m 0700 /tmp/tmux-1000 && "
                        "tmux -S /tmp/tmux-1000/default new-session -d -s host 'sleep 3600'"))
    agent.succeed(alice(f"mkdir -p $(dirname {PIBG}) && "
                        f"tmux -S {PIBG} new-session -d -s pibg 'sleep 3600'"))
    for path in (AGENT, MASTER, ALLOWED, "/tmp/tmux-1000/default", PIBG,
                 f"{AGENT_DIR}/tools/hidden.sock"):
        agent.wait_until_succeeds(f"test -S {path}")
    agent.succeed("echo host > /tmp/host-marker && echo host > /var/tmp/host-marker")
    agent.succeed(alice("echo host > /dev/shm/host-shm-marker"))
    agent.succeed(alice(f"mkdir -p {AGENT_DIR}/skills/demo && "
                        f"echo skill-body > {AGENT_DIR}/skills/demo/SKILL.md && "
                        f"echo 'Host demo' > {AGENT_DIR}/ssh-config && "
                        f"echo tool-body > {AGENT_DIR}/tools/README && "
                        f"echo secret > {AGENT_DIR}/auth.json"))
    # The host side itself can use all of it.
    agent.succeed(alice("systemd-run --user --wait true"))
    agent.succeed(alice("tmux -S /tmp/tmux-1000/default ls"))
    out = agent.succeed(alice(f"{PY} ${probe} {MASTER} /run/user/1000/bus @fix83-host"))
    assert out.count("CONNECTED") == 3, out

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
            f"curl -sS --max-time 120 --unix-socket {SOCK} "
            "-H 'Content-Type: application/json' "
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
        rc, out = sx("ls -A /run/user 2>&1; echo ---; ls -A /run/user/1000")
        assert rc == 0, out
        listing = out.split("---")
        if LANDLOCK:
            # No file rule lets a command list /run/user itself.
            assert (listing[0].split() == ["1000"] or
                    "Permission denied" in listing[0]), out
        else:
            assert listing[0].split() == ["1000"], out
        assert sorted(listing[1].split()) == ["agentsh-pi-supervised.test", "allowed"], out

    with subtest("/run/user is read-only and the jail's runtime dir writable"):
        rc, out = sx("mkdir /run/user/1000/d && touch /run/user/1000/d/own && echo WRITABLE; "
                     "touch /run/user/x 2>&1; mkdir /run/user/y 2>&1")
        assert "WRITABLE" in out, out
        assert out.count("Read-only file system") == 2, out
        rc, out = sx("test -e /run/user/1000/d && echo LEFT || echo FRESH")
        assert "FRESH" in out, out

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

    with subtest("/dev/shm is private to each command"):
        rc, out = sx("test -e /dev/shm/host-shm-marker && echo VISIBLE || echo HIDDEN; "
                     "echo mine > /dev/shm/jail-shm && cat /dev/shm/jail-shm")
        assert rc == 0 and "HIDDEN" in out and "mine" in out, out
        rc, out = sx("test -e /dev/shm/jail-shm && echo LEFT || echo FRESH")
        assert "FRESH" in out, out
        agent.succeed("test ! -e /dev/shm/jail-shm && test -e /dev/shm/host-shm-marker")

    with subtest("abstract unix sockets of the host are unreachable"):
        rc, out = sx(f"{PY} ${probe} @fix83-host; {PY} ${innerAbstract}")
        assert "INNER inner" in out, out
        if abi >= 6:
            # EPERM from the Landlock scope, although the policy allows it.
            assert "REFUSED @fix83-host 1" in out, out
        else:
            print("kernel lacks Landlock ABI 6, abstract sockets stay shared")
        agent.succeed(alice(f"{PY} ${probe} @fix83-host | grep CONNECTED"))

    with subtest("allowed sockets stay reachable"):
        rc, out = sx(f"SSH_AUTH_SOCK={AGENT} ssh-add -l")
        # 1: the agent answered and holds no identity. 2: no agent.
        assert rc == 1 and "no identities" in out, out
        rc, out = sx(f"{PY} ${probe} {ALLOWED}")
        assert rc == 0 and f"CONNECTED {ALLOWED}" in out, out

    with subtest("paths the file policy names in XDG_RUNTIME_DIR stay readable"):
        rc, out = sx(f"cat {AGENT_DIR}/skills/demo/SKILL.md {AGENT_DIR}/ssh-config; "
                     f"ls -A {AGENT_DIR}; "
                     f"test -e {AGENT_DIR}/auth.json && echo VISIBLE || echo HIDDEN")
        assert rc == 0 and "skill-body" in out and "Host demo" in out, out
        assert "HIDDEN" in out and "VISIBLE" not in out and "secret" not in out, out
        # Read-only by policy, so the bind-backs are read-only mounts, also
        # below the writable runtime tmpfs and its Landlock write rule.
        # statvfs, unlike /proc/self/mountinfo, is not subject to Landlock.
        rc, out = sx(f"echo x >> {AGENT_DIR}/ssh-config && echo WROTE-CONFIG; "
                     f"touch {AGENT_DIR}/skills/new && echo WROTE-SKILLS; "
                     f"{PY} -c 'import os, sys; [print(\"MOUNT\", "
                     "\"ro\" if os.statvfs(p).f_flag & os.ST_RDONLY else \"rw\", p) "
                     f"for p in sys.argv[1:]]' {AGENT_DIR}/ssh-config {AGENT_DIR}/skills "
                     "/run/user/1000")
        assert "WROTE-CONFIG" not in out and "WROTE-SKILLS" not in out, out
        assert f"MOUNT ro {AGENT_DIR}/ssh-config" in out, out
        assert f"MOUNT ro {AGENT_DIR}/skills" in out, out
        assert "MOUNT rw /run/user/1000" in out, out
        agent.succeed(f"test \"$(cat {AGENT_DIR}/ssh-config)\" = 'Host demo'")
        agent.succeed(f"test ! -e {AGENT_DIR}/skills/new")
        # tools holds a socket the socket rules do not allow, so it stays hidden.
        rc, out = sx(f"test -e {AGENT_DIR}/tools && echo TOOLS-VISIBLE || echo TOOLS-HIDDEN")
        assert "TOOLS-HIDDEN" in out, out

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
        resp = tool("edit_file",
                    {"path": "/tmp/from-tool.txt", "oldText": "tool", "newText": "edited"})
        assert resp["ok"], resp
        rc, out = sx("cat /tmp/from-tool.txt")
        assert rc == 0 and out.strip() == "edited", out
        resp = tool("read_file", {"path": "/tmp/host-marker"})
        assert not resp["ok"], resp
        # A symlink a jailed command leaves in /tmp does not lead the tools out.
        rc, out = sx("ln -sfn /etc/hostname /tmp/escape && ln -sfn /etc /tmp/escape-dir")
        assert rc == 0, out
        for path in ("/tmp/escape", "/tmp/escape-dir/hostname"):
            resp = tool("read_file", {"path": path})
            assert not resp["ok"] and "escapes" in resp.get("error", ""), resp
        resp = tool("write_file", {"path": "/tmp/escape-dir/agentsh-x", "content": "x"})
        assert not resp["ok"], resp
        agent.succeed("test ! -e /etc/agentsh-x")

    with subtest("a working directory below /tmp names the session tmp"):
        rc, out = sx("git init -q /tmp/repo && cd /tmp/repo && "
                     "git -c user.email=a@b.c -c user.name=a commit -q --allow-empty -m x && "
                     "git worktree add -q /tmp/wt")
        assert rc == 0, out
        resp = tool("exec_bash", {"command": "git status --short --branch; pwd",
                                  "cwd": "/tmp/wt"})
        assert resp["ok"], resp
        result = resp["result"]
        assert result["exit_code"] == 0 and "## wt" in result["stdout"], resp
        assert result["stdout"].strip().endswith("/tmp/wt"), resp

    with subtest("a leftover at a mountpoint does not block the next command"):
        agent.succeed(f"rm -rf {tmpdir}/agent-alice && ln -s /etc {tmpdir}/agent-alice")
        rc, out = sx(f"SSH_AUTH_SOCK={AGENT} ssh-add -l; ls -A /tmp")
        assert rc == 0 and "no identities" in out, out
        assert ".agentsh-displaced-" in out, out
        agent.succeed("test ! -e /etc/agent.sock")

    with subtest("the host sockets are still there"):
        agent.succeed(alice("tmux -S /tmp/tmux-1000/default ls"))
        agent.succeed(alice(f"tmux -S {PIBG} ls"))
        agent.succeed(alice("systemd-run --user --wait true"))
  '';
}
