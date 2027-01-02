# Per-session nix daemons (agentsh#6). A detached session of an unprivileged
# user with the persistent root nethelper gets its own root nix-daemon behind
# the session's network policy. Fixed-output derivations through it follow the
# policy, the host daemon socket is denied, and killing the supervisor, the
# starting command or the helper leaves the daemon gone or still restricted.
{
  pkgs,
  self,
  nix ? pkgs.nix,
}:
let
  system = pkgs.stdenv.hostPlatform.system;
  agentsh = self.packages.${system}.default;
  bb = pkgs.busybox;
  inherit (pkgs) curl;
  secret = "TOP-SECRET-agentsh6";
  localSecret = "LOCAL-SECRET-agentsh6";

  # Listens on loopback and connects to itself over TCP and UDP, on IPv4, IPv6
  # and a v4-mapped address on a dual-stack socket. A sandboxed build has its
  # own network namespace, so this reaches nothing outside the build
  # (agentsh#194).
  loopbackProbe = pkgs.writeText "loopback-probe.py" ''
    import os, socket, sys
    ok = True
    for name, fam, typ, host in (
        ("tcp4", socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1"),
        ("tcp6", socket.AF_INET6, socket.SOCK_STREAM, "::1"),
        ("tcp6mapped", socket.AF_INET6, socket.SOCK_STREAM, "::ffff:127.0.0.1"),
        ("udp4", socket.AF_INET, socket.SOCK_DGRAM, "127.0.0.1"),
        ("udp6", socket.AF_INET6, socket.SOCK_DGRAM, "::1"),
    ):
        def sock():
            s = socket.socket(fam, typ)
            if fam == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            s.settimeout(10)
            return s
        try:
            srv = sock()
            srv.bind((host, 0))
            addr = (host, srv.getsockname()[1])
            cli = sock()
            if typ == socket.SOCK_STREAM:
                srv.listen(1)
                cli.connect(addr)
                cli.sendall(b"ping")
                data = srv.accept()[0].recv(4)
            else:
                cli.sendto(b"ping", addr)
                data = srv.recv(4)
            print("LOOPBACK", name, "ok" if data == b"ping" else "bad", flush=True)
            ok = ok and data == b"ping"
        except OSError as e:
            print("LOOPBACK", name, "errno", e.errno, flush=True)
            ok = False
    with open(os.environ["out"], "w") as f:
        f.write("ok\n" if ok else "failed\n")
    sys.exit(0 if ok else 1)
  '';

  policyDir = pkgs.writeTextDir "nixtest.yaml" ''
    version: 1
    name: nixtest
    description: Pi-like policy for the session nix-daemon VM check.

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
      - name: allow-test-allowed-port
        description: Stand-in for an allowed registry (denied host, port 8080 only)
        cidrs: ["192.168.1.2/32"]
        ports: [8080]
        decision: allow
      - name: deny-private-networks
        cidrs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        decision: deny
      - name: default-deny-network
        domains: ["*"]
        decision: deny

    unix_socket_rules:
      - name: allow-session-nix-daemon
        paths: ["''${AGENTSH_NIX_DAEMON_SOCKET:-/nonexistent}"]
        operations: [connect]
        decision: allow
      # As in the deployed policies before this change. AgentSH must still
      # deny these sockets while the session has its own daemon.
      # It also allows the fd-path and workspace routes to them, so no rule
      # here denies any probed path and only the socket guard can.
      - name: allow-host-and-other-nix-daemons
        paths:
          - "/nix/var/nix/daemon-socket/socket"
          - "/nix/var/nix/agentsh/**"
          - "/home/alice/work/**"
          - "/proc/**"
          - "/dev/fd/**"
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

  nixExprs = {
    # builtin:fetchurl runs inside the daemon's builder process.
    "nixtest/fod-builtin.nix".text = ''
      { url, hash, name ? "secret.txt" }: import <nix/fetchurl.nix> { inherit url hash name; }
    '';
    # FOD with a curl builder; prints the body into the build log.
    "nixtest/fod-curl.nix".text = ''
      { url, hash, name ? "fod-curl", extra ? "" }:
      derivation {
        inherit name url extra;
        impureEnvVars = [ "http_proxy" "https_proxy" ];
        PATH = "''${builtins.storePath "${bb}"}/bin";
        system = "${system}";
        builder = "''${builtins.storePath "${bb}"}/bin/sh";
        args = [ "-c" '''
          ''${builtins.storePath "${curl.bin}"}/bin/curl -sS --fail --max-time 10 $extra "$url" -o $out
          echo "FETCHED-BODY: $(cat $out)"
        ''' ];
        outputHashMode = "flat";
        outputHashAlgo = "sha256";
        outputHash = hash;
      }
    '';
    # FOD running a busybox script; used for UDP/DNS probes.
    "nixtest/fod-sh.nix".text = ''
      { name, script, hash }:
      derivation {
        inherit name script;
        PATH = "''${builtins.storePath "${bb}"}/bin";
        system = "${system}";
        builder = "''${builtins.storePath "${bb}"}/bin/sh";
        args = [ "-c" script ];
        outputHashMode = "flat";
        outputHashAlgo = "sha256";
        outputHash = hash;
      }
    '';
    # Connects to a socket through an O_PATH fd: /proc/self/fd/N, /dev/fd/N,
    # a symlink to /proc/self/fd/N, and nix with --store on the fd path.
    "nixtest/fd-connect.py".text = ''
      import os, socket, subprocess, sys
      target = sys.argv[1]
      fd = os.open(target, os.O_PATH)
      link = "/home/alice/work/fdlink"
      try:
          os.unlink(link)
      except FileNotFoundError:
          pass
      os.symlink(f"/proc/self/fd/{fd}", link)
      for path in (f"/proc/self/fd/{fd}", f"/dev/fd/{fd}", link):
          s = socket.socket(socket.AF_UNIX)
          try:
              s.connect(path)
              print("CONNECTED", path)
          except OSError as e:
              print("REFUSED", path, e.errno, e.strerror)
          s.close()
      r = subprocess.run(
          ["${nix}/bin/nix", "store", "info", "--store", f"unix:///proc/self/fd/{fd}"],
          pass_fds=(fd,), capture_output=True, text=True)
      print("NIX-RC", r.returncode, r.stdout, r.stderr)
    '';
    # The loopback probe as a sandboxed build, or with a hash as a FOD, which
    # runs in the host network namespace.
    "nixtest/loopback.nix".text = ''
      { name, hash ? null }:
      derivation ({
        inherit name;
        system = "${system}";
        builder = "''${builtins.storePath "${pkgs.python3}"}/bin/python3";
        args = [ "''${builtins.storePath "${loopbackProbe}"}" ];
      } // (if hash == null then { } else {
        outputHashMode = "flat";
        outputHashAlgo = "sha256";
        outputHash = hash;
      }))
    '';
    # Sandboxed (non-FOD) build.
    "nixtest/trivial.nix".text = ''
      { seed, cmd ? "echo $seed > $out" }:
      derivation {
        name = "trivial-''${seed}";
        inherit seed;
        PATH = "''${builtins.storePath "${bb}"}/bin";
        system = "${system}";
        builder = "''${builtins.storePath "${bb}"}/bin/sh";
        args = [ "-c" cmd ];
      }
    '';
  };
in
pkgs.testers.runNixOSTest {
  name = "agentsh-nix-daemon-vm";

  nodes.denied = _: {
    system.stateVersion = "25.11";
    networking.firewall.allowedTCPPorts = [
      80
      8080
    ];
    systemd.services.allowed-http = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      script = ''
        mkdir -p /srv2
        printf '%s\n' 'ALLOWED-CONTENT' > /srv2/allowed.txt
        cd /srv2
        exec ${pkgs.python3}/bin/python3 -u -m http.server 8080
      '';
    };
    systemd.services.secret-http = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      script = ''
        mkdir -p /srv
        printf '%s\n' '${secret}' > /srv/secret.txt
        cd /srv
        exec ${pkgs.python3}/bin/python3 -u -m http.server 80
      '';
    };
  };

  nodes.agent =
    { ... }:
    {
      imports = [ self.nixosModules.default ];
      system.stateVersion = "25.11";
      virtualisation = {
        memorySize = 4096;
        cores = 4;
        writableStore = true;
        additionalPaths = [
          loopbackProbe
          bb
          curl
          curl.bin
        ];
      };
      nix = {
        package = nix;
        settings = {
          substituters = pkgs.lib.mkForce [ ];
          sandbox = true;
          experimental-features = [ "nix-command" ];
          # alice is trusted by the host daemon in every way the deployed hosts
          # use: by name, through @wheel, and through extra-trusted-users. The
          # session daemon must still treat her as untrusted.
          trusted-users = pkgs.lib.mkForce [
            "root"
            "alice"
            "@wheel"
          ];
        };
        extraOptions = ''
          extra-trusted-users = alice
        '';
      };
      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
        extraGroups = [ "wheel" ];
      };
      # A host sshd alice can log in to, so ssh:// and ssh-ng:// stores are a
      # real way to reach the host daemon unless network policy stops them.
      services.openssh.enable = true;
      environment.systemPackages = [
        pkgs.jq
        pkgs.bpftools
        pkgs.python3
        curl
        bb
      ];
      environment.etc = nixExprs // {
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

      # A loopback-only service. The daemon unit's own IP firewall allows
      # loopback, so only the AgentSH proxy-only gate blocks it.
      systemd.services = {
        local-secret-http6 = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          script = ''
            mkdir -p /srv-local6
            printf '%s\n' '${localSecret}' > /srv-local6/local.txt
            cd /srv-local6
            exec ${pkgs.python3}/bin/python3 -u -m http.server --bind ::1 8098
          '';
        };
        # Logs every UDP datagram sent to the loopback DNS port.
        udp-sink = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          script = ''
            exec ${pkgs.python3}/bin/python3 -u -c '
            import socket
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 53))
            while True:
                data, _ = s.recvfrom(4096)
                with open("/var/lib/udp-sink.log", "a") as f:
                    f.write(repr(data) + "\n")
            '
          '';
        };
        local-secret-http = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          script = ''
            mkdir -p /srv-local
            printf '%s\n' '${localSecret}' > /srv-local/local.txt
            cd /srv-local
            exec ${pkgs.python3}/bin/python3 -u -m http.server --bind 127.0.0.1 8099
          '';
        };
        agentsh.path = [
          nix
          pkgs.bash
          pkgs.coreutils
          curl
        ];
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
          default = "nixtest";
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
          nixDaemon.enable = true;
        };
      };
    };

  testScript = ''
    import base64, hashlib, json, re, shlex

    def sri(data):
        return "sha256-" + base64.b64encode(hashlib.sha256(data).digest()).decode()

    GOOD = sri(b"${secret}\n")
    BAD = sri(b"not-the-output")
    AGOOD = sri(b"ALLOWED-CONTENT\n")
    LGOOD = sri(b"${localSecret}\n")
    NIX = "${nix}/bin/nix"
    AG = "${agentsh}/bin/agentsh"
    BASH = "${pkgs.bash}/bin/bash"

    start_all()
    denied.wait_for_unit("secret-http.service")
    denied.wait_for_unit("allowed-http.service")
    denied.wait_for_open_port(80)
    denied.wait_for_open_port(8080)
    agent.wait_for_unit("agentsh.service")
    agent.wait_for_unit("nix-daemon.socket")
    agent.wait_for_unit("local-secret-http.service")
    agent.wait_for_open_port(8099)
    DIP = denied.succeed("ip -4 -o addr show eth1 | awk '{print $4}' | cut -d/ -f1").strip()
    assert DIP == "192.168.1.2", DIP
    URL = f"http://{DIP}/secret.txt"
    AURL = f"http://{DIP}:8080/allowed.txt"
    LURL = "http://127.0.0.1:8099/local.txt"
    L6URL = "http://[::1]:8098/local.txt"
    agent.wait_for_unit("local-secret-http6.service")
    agent.wait_for_unit("udp-sink.service")
    agent.wait_until_succeeds("curl -sfg http://[::1]:8098/local.txt")
    assert "${secret}" in agent.succeed(f"curl -sf {URL}")
    assert "${localSecret}" in agent.succeed(f"curl -sf {LURL}")

    agent.succeed("loginctl enable-linger alice")
    agent.succeed("systemctl start user@1000.service")
    agent.wait_until_succeeds("test -S /run/user/1000/bus")
    agent.wait_for_unit("agentsh-nethelper-alice.socket")
    agent.succeed("install -d -o alice -g users /home/alice/work")

    def alice(cmd):
        env = ("HOME=/home/alice USER=alice LOGNAME=alice XDG_RUNTIME_DIR=/run/user/1000 "
               "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "
               "PATH=/run/current-system/sw/bin")
        return ("cd /home/alice/work && runuser -u alice -- env " + env + " " + BASH + " -c " +
                shlex.quote(". /etc/profile.d/agentsh-nethelper.sh; " + cmd))

    def try_start_session():
        rc, out = agent.execute(alice(
            f"{AG} --client-timeout 2h --api-key sk-test-key session start --detach --policy nixtest "
            "--workspace /home/alice/work --workspace-mode direct --runtime-home real "
            "--env-inherit PATH --json") + " 2>/tmp/session-start.err")
        print("session start rc", rc, out, agent.succeed("cat /tmp/session-start.err"))
        return rc, out

    def start_session():
        rc, out = try_start_session()
        assert rc == 0
        return json.loads(out)

    def sx(sess, cmd, timeout=900):
        """Run cmd inside the agentsh session, return (rc, output)."""
        wrapped = cmd + "; echo __RC=$?"
        crc, out = agent.execute(alice(
            f"{AG} --client-timeout 2h --api-key sk-test-key --server unix://{sess['supervisor_sock']} "
            f"exec {sess['session_id']} -- {BASH} -c {shlex.quote(wrapped)}") + " 2>&1", timeout=timeout)
        m = re.findall(r"__RC=(\d+)", out)
        return (int(m[-1]) if m else 1000 + crc), out

    def nb(args, remote=None):
        prefix = f"export NIX_REMOTE={remote}; " if remote else ""
        return prefix + f"{NIX} build --no-link --print-out-paths -L {args}"

    def storepath(out):
        return [l for l in out.splitlines() if l.startswith("/nix/store/") and not l.endswith(".drv")][-1]

    def active_daemon_units():
        out = agent.succeed("systemctl list-units --state=active --plain --no-legend 'agentsh-nixd-1000-*.service' | awk '{print $1}'")
        return [u for u in out.split() if u]

    def unit_info(unit):
        pid = int(agent.succeed(f"systemctl show -p MainPID --value {unit}").strip())
        cg = "/sys/fs/cgroup" + agent.succeed(f"systemctl show -p ControlGroup --value {unit}").strip()
        return pid, cg

    def session_socket(sess):
        rc, env = sx(sess, "env")
        m = re.search(r"^NIX_REMOTE=unix://(\S+)$", env, re.M)
        assert rc == 0 and m is not None, env
        return m.group(1)

    GUARD_RULE = "agentsh-nix-daemon-isolation"

    def socket_events(sess):
        """The session's unix_socket_op audit events, from its events.jsonl."""
        path = sess["state_dir"] + "/events.jsonl"
        events = []
        for line in agent.succeed(f"cat {path} 2>/dev/null || true").splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if ev.get("type") == "unix_socket_op":
                events.append(ev)
        return events

    def assert_guard_denies(sess, probe, paths):
        """Run probe in the session and show that the socket guard, not a
        policy rule, denied the connect to each of paths."""
        seen = len(socket_events(sess))
        rc, out = sx(sess, probe)
        print(f"{probe}: rc={rc}\n{out}")
        new = []
        for _ in range(30):
            new = socket_events(sess)[seen:]
            if all(any(ev.get("path") == p for ev in new) for p in paths):
                break
            agent.sleep(1)
        for ev in new:
            pol = ev.get("policy") or {}
            print("socket denial:", ev.get("operation"), ev.get("path"), pol.get("rule"),
                  pol.get("effective_decision"))
        for p in paths:
            rules = {(ev.get("policy") or {}).get("rule") for ev in new if ev.get("path") == p}
            assert rules == {GUARD_RULE}, (p, rules, new)
        # Any other denial is a different socket, never one of the probed paths.
        for ev in new:
            rule = (ev.get("policy") or {}).get("rule")
            if rule != GUARD_RULE:
                assert ev.get("path") not in paths, ev
                print("other denial:", ev.get("path"), rule)
        return rc, out

    def map_field(entry, field):
        value = entry.get("formatted", entry).get(field, entry.get(field))
        if isinstance(value, list):
            return int.from_bytes(bytes(int(b, 16) for b in value), "little")
        return int(value)

    def assert_gated(cg):
        progs = agent.succeed(f"bpftool cgroup show {cg}")
        print("bpf on daemon cgroup:", progs)
        for hook in ("connect4", "connect6", "sendmsg4", "sendmsg6"):
            assert hook in progs, progs
        # The programs only enforce for cgroups with a policy entry. The
        # daemon cgroup's entry must be "default deny with exact allows".
        cgid = int(agent.succeed(f"stat -c %i {cg}").strip())
        pins = agent.succeed(f"find /sys/fs/bpf/agentsh -type d -name cgroup-{cgid:x}").split()
        assert len(pins) == 1, pins
        dump = json.loads(agent.succeed(f"bpftool -j map dump pinned {pins[0]}/maps/default_deny"))
        states = [map_field(e, "value") for e in dump if map_field(e, "key") == cgid]
        assert states == [1], dump
        # Gated in the host network namespace; builds keep their own loopback.
        host = int(agent.succeed("python3 -c 'import socket, sys; s = socket.socket(socket.AF_UNIX); "
                                 "print(int.from_bytes(s.getsockopt(socket.SOL_SOCKET, 0x47, 8), sys.byteorder))'").strip())
        dump = json.loads(agent.succeed(f"bpftool -j map dump pinned {pins[0]}/maps/host_netns"))
        cookies = [map_field(e, "value") for e in dump if map_field(e, "key") == cgid]
        assert len(dump) == 1 and cookies == [host] and host != 0, (host, dump)

    def direct_fod_as_alice(sock, url, good, name, extra="--noproxy *"):
        """Fixed-output fetch straight through the session daemon, outside agentsh."""
        rc, out = agent.execute(alice(
            f"NIX_REMOTE=unix://{sock} " + nb(f"-f /etc/nixtest/fod-curl.nix --argstr name {name} "
            f"--argstr extra {shlex.quote(extra)} --argstr url {url} --argstr hash {good}")) + " 2>&1", timeout=180)
        print(f"direct FOD {name} -> {url}: rc={rc}\n{out}")
        return rc, out

    def assert_daemon_answers(sock, name):
        """Positive control: the daemon behind sock builds an allowed fetch."""
        rc, out = direct_fod_as_alice(sock, AURL, AGOOD, name, extra="-v")
        assert rc == 0 and "FETCHED-BODY: ALLOWED-CONTENT" in out, out

    s1 = start_session()
    SID1 = s1["session_id"]

    with subtest("session daemon runs in a gated, session-lifetime unit"):
        SOCK1 = session_socket(s1)
        assert SOCK1.startswith("/nix/var/nix/agentsh/1000/") and SOCK1.endswith("/socket"), SOCK1
        units = active_daemon_units()
        assert len(units) == 1, units
        UNIT1 = units[0]
        DPID1, CG1 = unit_info(UNIT1)
        print("daemon unit", UNIT1, "pid", DPID1, "cgroup", CG1)
        assert agent.succeed(f"readlink /proc/{DPID1}/exe").strip().endswith("/bin/nix"), "main process is not nix"
        assert "nix-daemon" in agent.succeed(f"tr '\\0' ' ' < /proc/{DPID1}/cmdline")
        assert agent.succeed(f"stat -c %U /proc/{DPID1}").strip() == "root"
        environ = agent.succeed(f"tr '\\0' '\\n' < /proc/{DPID1}/environ")
        print(environ)
        assert re.search(r"^http_proxy=http://127\.0\.0\.1:\d+$", environ, re.M), environ
        assert "use-cgroups = false" in environ and "trusted-users = root" in environ
        assert agent.succeed(f"stat -c '%U %a' {SOCK1}").strip() == "alice 600"
        assert_gated(CG1)
        props = agent.succeed(f"systemctl show -p IPAddressDeny -p IPAddressAllow -p KillMode -p PartOf {UNIT1}")
        print(props)
        # systemd lists the prefixes in no fixed order.
        values = dict(line.split("=", 1) for line in props.splitlines() if "=" in line)
        assert set(values["IPAddressDeny"].split()) == {"0.0.0.0/0", "::/0"}, props
        assert set(values["IPAddressAllow"].split()) == {"127.0.0.0/8", "::1/128"}, props
        assert "KillMode=control-group" in props and "PartOf=agentsh-nethelper-alice.service" in props, props
        # Nix 2.35 accepts only on activated fds named nix-daemon.socket.
        sprops = agent.succeed(f"systemctl show -p FileDescriptorName {UNIT1.replace('.service', '.socket')}")
        print(sprops)
        assert "FileDescriptorName=nix-daemon.socket" in sprops, sprops

    with subtest("host daemon socket is denied in the session"):
        # The policy allows these sockets. AgentSH denies them anyway.
        rc, out = sx(s1, f"{NIX} store info 2>&1")
        print(f"session daemon store info: rc={rc}\n{out}")
        assert rc == 0 and "Version: ${nix.version}" in out, out
        host = "/nix/var/nix/daemon-socket/socket"
        for probe, paths in (
            ("unset NIX_REMOTE; " + NIX + " store info 2>&1", [host]),
            (NIX + " store info --store daemon 2>&1", [host]),
            (NIX + " store info --store unix://" + host + " 2>&1", [host]),
            ("export NIX_REMOTE=daemon; " + NIX + " store info 2>&1", [host]),
            ("ln -sf " + host + " /home/alice/work/hostlink && " + NIX
             + " store info --store unix:///home/alice/work/hostlink 2>&1", ["/home/alice/work/hostlink"]),
        ):
            rc, out = assert_guard_denies(s1, probe, paths)
            assert rc != 0 and "Permission denied" in out, out
        rc, out = sx(s1, nb("-f /etc/nixtest/trivial.nix --argstr seed host-socket", "daemon"))
        print(f"host daemon from session: rc={rc}\n{out}")
        assert rc != 0, out

    with subtest("fd paths and bind mounts of the host socket are denied"):
        # Control: outside AgentSH the fd paths do reach the host daemon.
        out = agent.succeed(alice("python3 /etc/nixtest/fd-connect.py /nix/var/nix/daemon-socket/socket"))
        print("outside agentsh:", out)
        assert out.count("CONNECTED") == 3 and "NIX-RC 0" in out, out
        rc, out = assert_guard_denies(
            s1,
            "python3 /etc/nixtest/fd-connect.py /nix/var/nix/daemon-socket/socket",
            ["/proc/self/fd/3", "/dev/fd/3", "/home/alice/work/fdlink"],
        )
        assert "CONNECTED" not in out and out.count("REFUSED") == 3, out
        assert "NIX-RC 0" not in out and "Permission denied" in out, out
        agent.succeed("touch /home/alice/work/bound && mount --bind /nix/var/nix/daemon-socket/socket /home/alice/work/bound")
        agent.succeed(alice(f"NIX_REMOTE=unix:///home/alice/work/bound {NIX} store info"))
        rc, out = assert_guard_denies(
            s1, f"{NIX} store info --store unix:///home/alice/work/bound 2>&1",
            ["/home/alice/work/bound"],
        )
        print(f"bind-mounted host socket in session: rc={rc}\n{out}")
        assert rc != 0 and "Permission denied" in out, out
        agent.succeed("umount /home/alice/work/bound && rm /home/alice/work/bound")

    with subtest("ssh stores to the host are blocked"):
        agent.succeed(alice("mkdir -p -m 700 ~/.ssh && ssh-keygen -q -t ed25519 -N ''' -f ~/.ssh/id_ed25519 && cp ~/.ssh/id_ed25519.pub ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"))
        agent.wait_for_unit("sshd.service")
        # -F /dev/null: the system ssh_config.d files are root-owned store
        # paths, which ssh rejects inside the command's user namespace before
        # it connects. Skipping them makes the session attempt reach connect().
        sshopts = "export NIX_SSHOPTS='-F /dev/null -i /home/alice/.ssh/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5'; "
        for store in ("ssh-ng://alice@localhost", "ssh://alice@localhost"):
            out = agent.succeed(alice(sshopts + f"{NIX} store info --store {store} 2>&1"))
            print(f"outside agentsh {store}:", out)
            before = int(agent.succeed("journalctl -u sshd --no-pager | grep -c 'Accepted publickey' || true").strip())
            assert "Store URL: " + store in out, out
            rc, out = sx(s1, sshopts + f"{NIX} store info --store {store} 2>&1")
            print(f"in session {store}: rc={rc}\n{out}")
            # ssh got as far as connecting, and the network gate refused it.
            assert rc != 0 and "port 22" in out and "Bad owner" not in out, out
            after = int(agent.succeed("journalctl -u sshd --no-pager | grep -c 'Accepted publickey' || true").strip())
            assert after == before, (before, after)
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-builtin.nix --argstr name host-fod --argstr url {URL} --argstr hash {GOOD}", "daemon"))
        assert rc != 0 and "${secret}" not in out, out

    with subtest("denied FODs are blocked"):
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-curl.nix --argstr name fod-proxy-denied --argstr url {URL} --argstr hash {GOOD}"))
        print(f"proxy FOD denied: rc={rc}\n{out}")
        assert rc != 0 and "FETCHED-BODY: ${secret}" not in out, out
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-curl.nix --argstr name fod-direct-denied --argstr extra '--noproxy *' --argstr url {URL} --argstr hash {GOOD}"))
        print(f"direct FOD denied: rc={rc}\n{out}")
        assert rc != 0 and "FETCHED-BODY: ${secret}" not in out, out
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-curl.nix --argstr name fod-local-denied --argstr extra '--noproxy *' --argstr url {LURL} --argstr hash {LGOOD}"))
        print(f"direct FOD to a loopback service: rc={rc}\n{out}")
        assert rc != 0 and "FETCHED-BODY: ${localSecret}" not in out, out
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-curl.nix --argstr name fod-local6-denied --argstr extra '--noproxy * -g' --argstr url {L6URL} --argstr hash {LGOOD}"))
        print(f"direct FOD to an IPv6 loopback service: rc={rc}\n{out}")
        assert rc != 0 and "FETCHED-BODY: ${localSecret}" not in out, out

    with subtest("a sandboxed build can use its own loopback, a FOD cannot"):
        rc, out = sx(s1, nb("-f /etc/nixtest/loopback.nix --argstr name loopback-sandboxed"))
        print(f"sandboxed loopback build: rc={rc}\n{out}")
        assert rc == 0, out
        for probe in ("tcp4", "tcp6", "tcp6mapped", "udp4", "udp6"):
            assert f"LOOPBACK {probe} ok" in out, out
        assert agent.succeed(f"cat {storepath(out)}").strip() == "ok"
        # The same probe in the host network namespace stays proxy-only.
        rc, out = sx(s1, nb(f"-f /etc/nixtest/loopback.nix --argstr name loopback-fod --argstr hash {BAD}"))
        print(f"FOD loopback build: rc={rc}\n{out}")
        assert rc != 0, out
        for probe in ("tcp4", "tcp6", "tcp6mapped", "udp4", "udp6"):
            assert f"LOOPBACK {probe} errno 1" in out, out

    with subtest("UDP and DNS from the daemon are blocked"):
        agent.succeed("busybox nslookup control-probe.test 127.0.0.1 >/dev/null 2>&1 || true")
        agent.wait_until_succeeds("grep -q control-probe /var/lib/udp-sink.log", timeout=30)
        script = "nslookup leak-probe.test 127.0.0.1; echo udp-leak-probe | nc -u -w 1 127.0.0.1 53; echo x > $out"
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-sh.nix --argstr name udp-probe --argstr script {shlex.quote(script)} --argstr hash {BAD}"))
        print(f"UDP probe FOD: rc={rc}\n{out}")
        assert "udp-probe>" in out, out
        sink = agent.succeed("cat /var/lib/udp-sink.log")
        print("udp sink:", sink)
        assert "leak-probe" not in sink, sink

    with subtest("builtin:fetchurl follows the policy"):
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-builtin.nix --argstr name builtin-denied --argstr url {URL} --argstr hash {GOOD}"))
        print(f"builtin denied: rc={rc}\n{out}")
        assert rc != 0, out
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-builtin.nix --argstr name builtin-allowed --argstr url {AURL} --argstr hash {AGOOD}"))
        print(f"builtin allowed: rc={rc}\n{out}")
        assert rc == 0, out
        assert "ALLOWED-CONTENT" in agent.succeed(f"cat {storepath(out)}")

    with subtest("allowed FOD works through the proxy"):
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-curl.nix --argstr name fod-allowed --argstr url {AURL} --argstr hash {AGOOD}"))
        print(f"proxy FOD allowed: rc={rc}\n{out}")
        assert rc == 0 and "FETCHED-BODY: ALLOWED-CONTENT" in out, out
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-curl.nix --argstr name fod-allowed-direct --argstr extra '--noproxy *' --argstr url {AURL} --argstr hash {AGOOD}"))
        print(f"direct FOD to the allowed host (proxy-only gate blocks it): rc={rc}\n{out}")
        assert rc != 0, out

    with subtest("sandbox holds and client options are ignored"):
        rc, out = sx(s1, nb(f"--option sandbox false --option substituters http://{DIP}/ "
                            "-f /etc/nixtest/trivial.nix --argstr seed sandbox-check "
                            "--argstr cmd 'cat /etc/passwd > $out; ls /home >> $out 2>&1 || true'"))
        print(f"rc={rc}\n{out}")
        assert rc == 0, out
        assert "ignoring the client-specified setting 'sandbox'" in out, out
        assert "ignoring untrusted substituter 'http://192.168.1.2/'" in out, out
        content = agent.succeed(f"cat {storepath(out)}")
        print(content)
        assert "alice" not in content, "build ran unsandboxed"
        rc, out = sx(s1, f"{NIX} store info 2>&1")
        print(out)
        assert re.search(r"Trusted:\s*0", out), out
        # Control: the host daemon trusts alice (name, @wheel, extra-trusted-users).
        out = agent.succeed(alice(f"NIX_REMOTE=daemon {NIX} store info 2>&1"))
        print("host daemon:", out)
        assert re.search(r"Trusted:\s*1", out), out
        conf = agent.succeed("cat /etc/nix/nix.conf")
        assert "extra-trusted-users = alice" in conf and "@wheel" in conf, conf

    with subtest("outputs are shared with the host daemon"):
        rc, out = sx(s1, nb("-f /etc/nixtest/trivial.nix --argstr seed reuse-session"))
        assert rc == 0, out
        p = storepath(out)
        agent.succeed(f"NIX_REMOTE=daemon {NIX} path-info {p}")
        out2 = agent.succeed(nb("-f /etc/nixtest/trivial.nix --argstr seed reuse-session 2>&1", "daemon"))
        assert "building" not in out2, out2
        p = agent.succeed(nb("-f /etc/nixtest/trivial.nix --argstr seed reuse-host", "daemon")).strip()
        rc, out = sx(s1, f"{NIX} path-info {p}")
        assert rc == 0, out

    with subtest("concurrent builds across host and session daemons verify clean"):
        cmd = "for j in $(seq 1 200); do echo $seed-$j; done > $out"
        jobs = []
        for i in range(1, 13):
            jobs.append(f"(NIX_REMOTE=daemon {NIX} build --no-link -f /etc/nixtest/trivial.nix --argstr seed conc-host-{i} --argstr cmd {shlex.quote(cmd)} >/tmp/conc-host-{i}.log 2>&1)")
            jobs.append("(" + alice(f"NIX_REMOTE=unix://{SOCK1} {NIX} build --no-link -f /etc/nixtest/trivial.nix --argstr seed conc-{i} --argstr cmd {shlex.quote(cmd)}") + f" >/tmp/conc-sess-{i}.log 2>&1)")
            jobs.append(f"(NIX_REMOTE=daemon {NIX} build --no-link -f /etc/nixtest/trivial.nix --argstr seed conc-{i} --argstr cmd {shlex.quote(cmd)} >/tmp/conc-shared-{i}.log 2>&1)")
        agent.succeed("set -e; pids=; " + " ".join(j + " & pids=\"$pids $!\";" for j in jobs) + " for p in $pids; do wait $p; done", timeout=900)
        out = agent.succeed(f"{NIX}-store --verify --check-contents 2>&1; echo rc=$?")
        print(out)
        assert "rc=0" in out and "modified" not in out and "corrupt" not in out, out
        for i in range(1, 13):
            p = agent.succeed(f"NIX_REMOTE=daemon {NIX} build --no-link --print-out-paths -f /etc/nixtest/trivial.nix --argstr seed conc-{i} --argstr cmd {shlex.quote(cmd)}").strip()
            agent.succeed(f"test $(wc -l < {p}) -eq 200 && tail -1 {p} | grep -qx conc-{i}-200")

    s2 = start_session()
    SID2 = s2["session_id"]
    SOCK2 = session_socket(s2)
    assert SOCK2 != SOCK1

    with subtest("another session's daemon socket is denied"):
        rc, out = sx(s2, f"{NIX} store info --store unix://{SOCK1} 2>&1")
        print(f"s2 -> s1 socket: rc={rc}\n{out}")
        assert rc != 0 and "Permission denied" in out, out
        rc, out = sx(s2, f"ln -sf {SOCK1} /home/alice/work/s1link && {NIX} store info --store unix:///home/alice/work/s1link 2>&1")
        print(f"s2 -> s1 socket via symlink: rc={rc}\n{out}")
        assert rc != 0 and "Permission denied" in out, out
        rc, out = sx(s2, f"{NIX} store info 2>&1")
        print(f"s2 -> own socket: rc={rc}\n{out}")
        assert rc == 0, out

    with subtest("killing the command that runs in the session leaves the daemon restricted"):
        agent.succeed("systemd-run --unit agentsh-holder --setenv=PATH=/run/wrappers/bin:/run/current-system/sw/bin "
                      + BASH + " -c " + shlex.quote(alice(
            f"{AG} --client-timeout 2h --api-key sk-test-key --server unix://{s1['supervisor_sock']} "
            f"exec --timeout 1h {SID1} -- {BASH} -c 'echo started > /home/alice/work/holder.started; exec sleep 600'"
            " >/home/alice/work/holder.out 2>&1")))
        agent.wait_for_file("/home/alice/work/holder.started", timeout=60)
        agent.succeed("pkill -KILL -u alice -x sleep")
        agent.succeed("systemctl kill -s KILL agentsh-holder.service || true")
        agent.wait_until_fails("systemctl is-active agentsh-holder.service", timeout=60)
        assert UNIT1 in active_daemon_units()
        assert unit_info(UNIT1)[0] == DPID1
        assert_gated(CG1)
        assert_daemon_answers(SOCK1, "after-cmd-kill-control")
        rc, out = direct_fod_as_alice(SOCK1, URL, GOOD, "after-cmd-kill")
        assert rc != 0 and "FETCHED-BODY: ${secret}" not in out, out
        rc, out = direct_fod_as_alice(SOCK1, LURL, LGOOD, "after-cmd-kill-local")
        assert rc != 0 and "FETCHED-BODY: ${localSecret}" not in out, out
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-curl.nix --argstr name fod-allowed-after --argstr url {AURL} --argstr hash {AGOOD} --argstr extra -v"))
        assert rc == 0, out

    with subtest("session end removes the daemon"):
        CGID1 = agent.succeed(f"stat -c %i {CG1}").strip()
        agent.succeed(alice(f"{AG} session stop {SID1}"))
        agent.wait_until_fails(f"kill -0 {DPID1}", timeout=60)
        agent.wait_until_succeeds(f"! systemctl list-units --all --plain --no-legend {UNIT1} | grep -q .", timeout=60)
        agent.succeed(f"test ! -e {SOCK1}")
        agent.wait_until_succeeds(f"test ! -e $(dirname {SOCK1})", timeout=30)
        agent.succeed(f"test ! -d {CG1}")
        pins = agent.succeed("find /sys/fs/bpf/agentsh -name 'cgroup-*' 2>/dev/null || true")
        print("pins after session end:", pins)
        assert ("cgroup-%x" % int(CGID1)) not in pins, pins

    with subtest("SIGKILL of the supervisor leaves the daemon gone or restricted"):
        units = active_daemon_units()
        assert len(units) == 1, units
        UNIT2 = units[0]
        DPID2, CG2 = unit_info(UNIT2)
        assert_daemon_answers(SOCK2, "before-supervisor-kill-control")
        agent.succeed(alice(f"systemctl --user kill --kill-whom=main --signal=KILL {s2['systemd_unit']}"))
        rc, out = direct_fod_as_alice(SOCK2, URL, GOOD, "after-supervisor-kill")
        assert rc != 0 and "FETCHED-BODY: ${secret}" not in out, out
        rc, out = direct_fod_as_alice(SOCK2, LURL, LGOOD, "after-supervisor-kill-local")
        assert rc != 0 and "FETCHED-BODY: ${localSecret}" not in out, out
        # The helper's reaper (or a rehydrated supervisor) stops the old daemon.
        agent.wait_until_fails(f"kill -0 {DPID2}", timeout=120)
        # The restarted supervisor rehydrates the session and gets a new daemon.
        agent.wait_until_succeeds(
            "systemctl list-units --state=active --plain --no-legend 'agentsh-nixd-1000-*.service' "
            f"| grep -v {UNIT2} | grep -q .", timeout=120)
        agent.wait_until_succeeds(f"test -S {SOCK2}", timeout=60)
        units = active_daemon_units()
        assert len(units) == 1 and units[0] != UNIT2, units
        pid, cg = unit_info(units[0])
        print("daemon after supervisor restart:", units[0], pid, cg)
        assert pid != DPID2
        assert_gated(cg)
        assert_daemon_answers(SOCK2, "after-supervisor-restart-control")
        rc, out = direct_fod_as_alice(SOCK2, LURL, LGOOD, "after-supervisor-restart-local")
        assert rc != 0 and "FETCHED-BODY: ${localSecret}" not in out, out

    with subtest("a gate that cannot attach means no daemon"):
        before = active_daemon_units()
        # A pin root the helper does not own makes it refuse to pin, and so to
        # attach, any gate.
        agent.succeed("chown alice /sys/fs/bpf/agentsh/nethelper/1000")
        rc, out = try_start_session()
        agent.succeed("chown root /sys/fs/bpf/agentsh/nethelper/1000")
        print(agent.succeed("journalctl -u agentsh-nethelper-alice.service --no-pager | tail -20"))
        agent.succeed("journalctl -u agentsh-nethelper-alice.service --no-pager | grep 'session nix daemon not started' | grep -q 'attach nix daemon network gate'")
        assert active_daemon_units() == before, (before, active_daemon_units())
        journal = agent.succeed("journalctl --no-pager -o cat | grep -E 'agentsh-nixd-1000-.*(Main process|Deactivated|Failed)' || true")
        print(journal)
        if rc == 0:
            s4 = json.loads(out)
            sock4 = session_socket(s4)
            agent.succeed(f"test ! -e {sock4}")
            rc4, out4 = sx(s4, f"{NIX} store info 2>&1")
            assert rc4 != 0, out4
            agent.succeed(alice(f"{AG} session stop {s4['session_id']}"))

    with subtest("a dead helper leaves the daemon restricted and its restart removes it"):
        s3 = start_session()
        SOCK3 = session_socket(s3)
        unit3 = None
        for unit in active_daemon_units():
            if agent.succeed(f"systemctl show -p Listen --value {unit.replace('.service', '.socket')}").find(SOCK3) >= 0:
                unit3 = unit
        assert unit3, active_daemon_units()
        DPID3, CG3 = unit_info(unit3)
        agent.succeed("mkdir -p /run/systemd/system/agentsh-nethelper-alice.service.d")
        agent.succeed("printf '[Service]\\nRestart=no\\n' > /run/systemd/system/agentsh-nethelper-alice.service.d/norestart.conf")
        agent.succeed("systemctl daemon-reload")
        agent.succeed("systemctl kill -s KILL agentsh-nethelper-alice.service")
        agent.wait_until_fails("systemctl is-active agentsh-nethelper-alice.service", timeout=30)
        agent.succeed(f"kill -0 {DPID3}")
        assert_gated(CG3)
        assert_daemon_answers(SOCK3, "helper-dead-control")
        rc, out = direct_fod_as_alice(SOCK3, URL, GOOD, "helper-dead")
        assert rc != 0 and "FETCHED-BODY: ${secret}" not in out, out
        rc, out = direct_fod_as_alice(SOCK3, LURL, LGOOD, "helper-dead-local")
        assert rc != 0 and "FETCHED-BODY: ${localSecret}" not in out, out
        agent.succeed("rm -r /run/systemd/system/agentsh-nethelper-alice.service.d && systemctl daemon-reload")
        agent.succeed("systemctl reset-failed agentsh-nethelper-alice.service || true")
        agent.succeed("systemctl start agentsh-nethelper-alice.service")
        agent.wait_until_fails(f"kill -0 {DPID3}", timeout=120)
        agent.wait_until_succeeds("test -z \"$(systemctl list-units --state=active --plain --no-legend 'agentsh-nixd-1000-*' )\"", timeout=60)
        print(agent.succeed("journalctl -u agentsh-nethelper-alice.service --no-pager | tail -30"))
        agent.succeed("journalctl -u agentsh-nethelper-alice.service --no-pager | grep 'stopped 2 stale session nix daemons'")
        agent.wait_until_succeeds(f"test ! -e {SOCK3} && test ! -e $(dirname {SOCK3})", timeout=30)
  '';
}
