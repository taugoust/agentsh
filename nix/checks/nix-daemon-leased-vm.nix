# Per-session nix daemons with a leased helper (agentsh#6). This is the setup
# of Home Manager hosts without a persistent helper: no AgentSH NixOS module,
# an unprivileged supervisor with ~/.config/agentsh/config.yaml, and a
# temporary root helper that the user starts through sudo with the real
# bootstrap command. The check asserts that the lease unit keeps its
# hardening, that its session daemons follow the session policy, and that
# lease release, lease expiry and SIGKILL of the helper leave no daemon.
{
  pkgs,
  self,
  nix ? pkgs.nix,
}:
let
  system = pkgs.stdenv.hostPlatform.system;
  agentsh = self.packages.${system}.default;
  bb = pkgs.busybox;
  curl = pkgs.curl;
  yaml = pkgs.formats.yaml { };
  secret = "TOP-SECRET-agentsh6-lease";
  localSecret = "LOCAL-SECRET-agentsh6-lease";

  policyDir = pkgs.writeTextDir "nixtest.yaml" ''
    version: 1
    name: nixtest
    description: Pi-like policy for the leased session nix-daemon VM check.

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
      # AgentSH must deny these sockets anyway. The rule also allows the
      # fd-path and workspace routes to them, so only the socket guard can
      # deny a probed path.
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

  # The unprivileged user config of the dos hosts, reduced to what the check
  # needs. There is no server, no NixOS module and no persistent helper.
  # sandbox.nix_daemon requires policies.dir and sandbox.unix_sockets.enabled.
  aliceConfig = yaml.generate "agentsh-alice-config.yaml" {
    auth.type = "none";
    approvals = {
      enabled = true;
      mode = "api";
      timeout = "5m";
    };
    policies = {
      dir = "${policyDir}";
      default = "nixtest";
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
      seccomp.file_monitor = {
        enabled = true;
        enforce_without_fuse = true;
        block_io_uring = true;
      };
      ptrace.enabled = false;
      nix_daemon.enabled = true;
    };
  };

  nixExprs = {
    "nixtest/fod-builtin.nix".text = ''
      { url, hash, name ? "secret.txt" }: import <nix/fetchurl.nix> { inherit url hash name; }
    '';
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
    # Ignores SIGTERM. Once moved into a session daemon cgroup it probes a
    # denied host and a loopback service twice a second and logs the result.
    "nixtest/survivor.py".text = ''
      import signal, socket, sys, time
      signal.signal(signal.SIGTERM, signal.SIG_IGN)
      while "agentsh-nixd-" not in open("/proc/self/cgroup").read():
          time.sleep(0.1)
      while True:
          res = []
          for host, port in (("192.168.1.2", 80), ("127.0.0.1", 8099)):
              s = socket.socket()
              s.settimeout(2)
              try:
                  s.connect((host, port))
                  res.append(f"CONNECTED {host}:{port}")
              except OSError as e:
                  res.append(f"REFUSED {host}:{port} {e.errno}")
              s.close()
          with open(sys.argv[1], "a") as f:
              f.write(" ".join(res) + "\n")
          time.sleep(0.5)
    '';
    "nixtest/trivial.nix".text = ''
      { seed }:
      derivation {
        name = "trivial-''${seed}";
        inherit seed;
        PATH = "''${builtins.storePath "${bb}"}/bin";
        system = "${system}";
        builder = "''${builtins.storePath "${bb}"}/bin/sh";
        args = [ "-c" "echo $seed > $out" ];
      }
    '';
  };
in
pkgs.testers.runNixOSTest {
  name = "agentsh-nix-daemon-leased-vm";

  nodes.denied =
    { ... }:
    {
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
      system.stateVersion = "25.11";
      virtualisation = {
        memorySize = 4096;
        cores = 4;
        writableStore = true;
        additionalPaths = [
          bb
          curl
          curl.bin
        ];
      };
      nix.package = nix;
      nix.settings = {
        substituters = pkgs.lib.mkForce [ ];
        sandbox = true;
        experimental-features = [ "nix-command" ];
        # The host daemon trusts alice by name, through @wheel and through
        # extra-trusted-users. The session daemon must not.
        trusted-users = pkgs.lib.mkForce [
          "root"
          "alice"
          "@wheel"
        ];
      };
      nix.extraOptions = ''
        extra-trusted-users = alice
      '';
      # A host sshd alice can log in to, so ssh:// and ssh-ng:// stores are a
      # real way to reach the host daemon unless network policy stops them.
      services.openssh.enable = true;
      # The user starts the lease through sudo, as pi-supervised does.
      security.sudo.wheelNeedsPassword = false;
      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
        extraGroups = [ "wheel" ];
      };
      environment.systemPackages = [
        agentsh
        pkgs.jq
        pkgs.bpftools
        pkgs.python3
        curl
        bb
      ];
      environment.etc = nixExprs;
      systemd.services.local-secret-http = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network.target" ];
        script = ''
          mkdir -p /srv-local
          printf '%s\n' '${localSecret}' > /srv-local/local.txt
          cd /srv-local
          exec ${pkgs.python3}/bin/python3 -u -m http.server --bind 127.0.0.1 8099
        '';
      };
    };

  testScript = ''
    import base64, hashlib, json, re, shlex

    def sri(data):
        return "sha256-" + base64.b64encode(hashlib.sha256(data).digest()).decode()

    GOOD = sri(b"${secret}\n")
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
    agent.wait_for_unit("multi-user.target")
    agent.wait_for_unit("nix-daemon.socket")
    agent.wait_for_open_port(8099)
    DIP = denied.succeed("ip -4 -o addr show eth1 | awk '{print $4}' | cut -d/ -f1").strip()
    assert DIP == "192.168.1.2", DIP
    URL = f"http://{DIP}/secret.txt"
    AURL = f"http://{DIP}:8080/allowed.txt"
    LURL = "http://127.0.0.1:8099/local.txt"
    assert "${secret}" in agent.succeed(f"curl -sf {URL}")

    agent.succeed("loginctl enable-linger alice")
    agent.succeed("systemctl start user@1000.service")
    agent.wait_until_succeeds("test -S /run/user/1000/bus")
    agent.succeed("install -d -o alice -g users /home/alice/work /home/alice/.config /home/alice/.config/agentsh")
    # Home Manager links the user config into place.
    agent.succeed("ln -s ${aliceConfig} /home/alice/.config/agentsh/config.yaml")

    def alice(cmd, lease=None):
        env = ("HOME=/home/alice USER=alice LOGNAME=alice XDG_RUNTIME_DIR=/run/user/1000 "
               "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "
               "PATH=/run/wrappers/bin:/run/current-system/sw/bin")
        if lease is not None:
            # What agentsh_local_nethelper_prepare exports after bootstrap.
            env += (" AGENTSH_DETACHED_SUPERVISOR_SYSTEMD_RUN=1"
                    f" AGENTSH_NETHELPER_SOCKET={lease['socket']}"
                    f" AGENTSH_NETHELPER_CREDENTIAL_FILE={lease['credential']}"
                    f" AGENTSH_NETHELPER_BOOTSTRAP_RESULT={lease['result']}")
        return ("cd /home/alice/work && runuser -u alice -- env " + env + " " + BASH + " -c " +
                shlex.quote(cmd))

    def bootstrap(runtime="2h"):
        """Start a lease through sudo, like agentsh_local_nethelper_bootstrap."""
        lease = agent.succeed(alice(f"{AG} nethelper lease-id")).strip()
        out = agent.succeed(alice(
            f"sudo -n -- {AG} nethelper bootstrap --uid 1000 --gid 100 --lease {lease} --runtime {runtime} 2>&1"))
        print("bootstrap", lease, out)
        root = f"/run/agentsh/nethelper/1000/{lease}"
        result = json.loads(agent.succeed(f"cat {root}/bootstrap.json"))
        assert result["lease_id"] == lease and result["socket_path"] == root + "/nethelper.sock", result
        return {
            "id": lease,
            "socket": result["socket_path"],
            "credential": result["credential_file"],
            "result": root + "/bootstrap.json",
            "unit": result["unit_name"],
            "pin_root": result["pin_root"],
            "pin_lease_dir": "/sys/fs/bpf/agentsh/nethelper-ephemeral/1000/" + lease,
            "output": out,
        }

    def release(lease):
        agent.succeed(alice(
            f"{AG} nethelper release --socket {lease['socket']} "
            f"--credential-file {lease['credential']} --lease {lease['id']}"))
        agent.wait_until_fails(f"systemctl is-active {lease['unit']}", timeout=60)

    def start_session(lease):
        rc, out = agent.execute(alice(
            f"{AG} --client-timeout 2h session start --detach --policy nixtest "
            "--workspace /home/alice/work --workspace-mode direct --runtime-home real "
            "--env-inherit PATH --json 2>/tmp/session-start.err", lease))
        print("session start rc", rc, out, agent.succeed("cat /tmp/session-start.err"))
        assert rc == 0
        return json.loads(out)

    def stop_session(sess):
        rc, out = agent.execute(alice(f"{AG} session stop {sess['session_id']} 2>&1"))
        print("session stop rc", rc, out)
        # Pins of a live supervisor are never reaped, so wait for it to exit.
        agent.wait_until_fails(alice(f"systemctl --user is-active {sess['systemd_unit']}"), timeout=60)

    def sx(sess, cmd, timeout=900):
        wrapped = cmd + "; echo __RC=$?"
        crc, out = agent.execute(alice(
            f"{AG} --client-timeout 2h --server unix://{sess['supervisor_sock']} "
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

    def cgroup_pins(cgid):
        return agent.succeed(f"find /sys/fs/bpf/agentsh -type d -name cgroup-{cgid:x}").split()

    def assert_gated(cg, lease):
        progs = agent.succeed(f"bpftool cgroup show {cg}")
        print("bpf on daemon cgroup:", progs)
        for hook in ("connect4", "connect6", "sendmsg4", "sendmsg6"):
            assert hook in progs, progs
        cgid = int(agent.succeed(f"stat -c %i {cg}").strip())
        pins = cgroup_pins(cgid)
        # The gate is pinned below the lease's own pin root, which is the only
        # bpffs path the hardened lease unit can write.
        assert len(pins) == 1 and pins[0].startswith(lease["pin_root"] + "/"), pins
        dump = json.loads(agent.succeed(f"bpftool -j map dump pinned {pins[0]}/maps/default_deny"))
        states = [map_field(e, "value") for e in dump if map_field(e, "key") == cgid]
        assert states == [1], dump
        return cgid

    def direct_fod_as_alice(sock, url, good, name, extra="--noproxy *"):
        rc, out = agent.execute(alice(
            f"NIX_REMOTE=unix://{sock} " + nb(f"-f /etc/nixtest/fod-curl.nix --argstr name {name} "
            f"--argstr extra {shlex.quote(extra)} --argstr url {url} --argstr hash {good}")) + " 2>&1", timeout=180)
        print(f"direct FOD {name} -> {url}: rc={rc}\n{out}")
        return rc, out

    def assert_daemon_answers(sock, name):
        rc, out = direct_fod_as_alice(sock, AURL, AGOOD, name, extra="-v")
        assert rc == 0 and "FETCHED-BODY: ALLOWED-CONTENT" in out, out

    def assert_daemon_gone(unit, pid, sock):
        agent.wait_until_fails(f"kill -0 {pid}", timeout=120)
        agent.wait_until_succeeds(f"! systemctl list-units --all --plain --no-legend {unit} | grep -q .", timeout=60)
        agent.wait_until_succeeds(f"test ! -e {sock} && test ! -e $(dirname {sock})", timeout=30)

    with subtest("the host has no persistent helper and no socket dir"):
        agent.fail("systemctl cat 'agentsh-nethelper-*.service' 2>/dev/null | grep -q .")
        agent.fail("grep -Rqs /nix/var/nix/agentsh /etc/tmpfiles.d")
        agent.fail("test -e /nix/var/nix/agentsh")
        caps = json.loads(agent.succeed(alice(f"{AG} nethelper capabilities --json")))
        assert caps["nix_daemon"] == "lease-scoped-host-v1", caps

    A = bootstrap()

    with subtest("the lease runs the unchanged hardened ephemeral helper unit"):
        props = agent.succeed(
            f"systemctl show {A['unit']} -p KillMode -p Restart -p NoNewPrivileges -p ProtectSystem "
            "-p ProtectControlGroups -p ProtectHome -p PrivateTmp -p PrivateDevices -p PrivateIPC "
            "-p PrivateMounts -p RestrictAddressFamilies -p IPAddressDeny -p CapabilityBoundingSet "
            "-p AmbientCapabilities -p ReadOnlyPaths -p ReadWritePaths -p RuntimeMaxUSec -p ExecStart")
        print(props)
        p = dict(l.split("=", 1) for l in props.splitlines() if "=" in l)
        for key, want in {
            "KillMode": "mixed", "Restart": "no", "NoNewPrivileges": "yes", "ProtectSystem": "strict",
            "ProtectControlGroups": "yes", "ProtectHome": "yes", "PrivateTmp": "yes",
            "PrivateDevices": "yes", "PrivateIPC": "yes", "PrivateMounts": "yes",
            "RestrictAddressFamilies": "AF_UNIX", "RuntimeMaxUSec": "2h",
        }.items():
            assert p[key] == want, (key, p[key])
        assert "0.0.0.0/0" in p["IPAddressDeny"] and "::/0" in p["IPAddressDeny"], p["IPAddressDeny"]
        assert set(p["CapabilityBoundingSet"].split()) == {"cap_chown", "cap_net_admin", "cap_perfmon", "cap_bpf"}, p
        assert set(p["AmbientCapabilities"].split()) == {"cap_net_admin", "cap_perfmon", "cap_bpf"}, p
        assert set(p["ReadOnlyPaths"].split()) == {"/run", "/sys/fs/cgroup"}, p
        assert set(p["ReadWritePaths"].split()) == {f"/run/agentsh/nethelper/1000/{A['id']}", A["pin_lease_dir"]}, p
        assert "--nix-daemon host" in p["ExecStart"], p["ExecStart"]

    s1 = start_session(A)

    with subtest("the leased helper starts a gated session daemon"):
        SOCK1 = session_socket(s1)
        assert SOCK1.startswith("/nix/var/nix/agentsh/1000/") and SOCK1.endswith("/socket"), SOCK1
        units = active_daemon_units()
        assert len(units) == 1, units
        UNIT1 = units[0]
        DPID1, CG1 = unit_info(UNIT1)
        props = agent.succeed(f"systemctl show -p BindsTo -p PartOf -p KillMode -p IPAddressDeny {UNIT1}")
        print(props)
        assert f"BindsTo={A['unit']}" in props and f"PartOf={A['unit']}" in props, props
        assert "KillMode=control-group" in props, props
        sprops = agent.succeed(
            f"systemctl show -p BindsTo -p ExecStartPre -p FileDescriptorName {UNIT1.replace('.service', '.socket')}")
        print(sprops)
        assert f"BindsTo={A['unit']}" in sprops and "nix-daemon-prepare" in sprops, sprops
        # Nix 2.35 accepts only on activated fds named nix-daemon.socket.
        assert "FileDescriptorName=nix-daemon.socket" in sprops, sprops
        # The daemon is the host's own nix-daemon, picked by the root helper.
        host_nix = agent.succeed("readlink -f /run/current-system/sw/bin/nix-daemon").strip()
        assert agent.succeed(f"readlink /proc/{DPID1}/exe").strip() == host_nix, host_nix
        assert agent.succeed(f"stat -c %U /proc/{DPID1}").strip() == "root"
        environ = agent.succeed(f"tr '\\0' '\\n' < /proc/{DPID1}/environ")
        assert re.search(r"^http_proxy=http://127\.0\.0\.1:\d+$", environ, re.M), environ
        assert "trusted-users = root" in environ and "sandbox = true" in environ, environ
        # The socket unit created the directories as root, without tmpfiles.
        for d in ("/nix/var/nix/agentsh", "/nix/var/nix/agentsh/1000", SOCK1.rsplit("/", 1)[0]):
            assert agent.succeed(f"stat -c '%U %a %F' {d}").strip() == "root 755 directory", d
        assert agent.succeed(f"stat -c '%U %a' {SOCK1}").strip() == "alice 600"
        CGID1 = assert_gated(CG1, A)

    with subtest("the proxy owner check works inside the hardened lease unit"):
        # The helper starts a daemon only after it found the session proxy as a
        # TCP listener of alice in /proc/net/tcp. Check the helper's own view.
        HPID_A = int(agent.succeed(f"systemctl show -p MainPID --value {A['unit']}").strip())
        port = int(re.findall(r"^http_proxy=http://127\.0\.0\.1:(\d+)$", environ, re.M)[0])
        table = agent.succeed(f"nsenter -t {HPID_A} -m -n cat /proc/net/tcp")
        rows = [l.split() for l in table.splitlines()[1:]]
        listeners = [r for r in rows if r[3] == "0A" and r[1] == f"0100007F:{port:04X}"]
        assert len(listeners) == 1 and listeners[0][7] == "1000", (port, listeners)
        agent.fail(f"journalctl -u {A['unit']} --no-pager | grep -q 'session proxy endpoint'")

    with subtest("the host daemon socket is denied in the session"):
        rc, out = sx(s1, f"{NIX} store info 2>&1")
        print(f"session daemon store info: rc={rc}\n{out}")
        assert rc == 0 and "Version: ${nix.version}" in out, out
        # The policy allows these sockets. The socket guard denies them anyway.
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
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-builtin.nix --argstr name host-fod --argstr url {URL} --argstr hash {GOOD}", "daemon"))
        assert rc != 0 and "${secret}" not in out, out

    with subtest("fd paths and bind mounts of the host socket are denied"):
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
        sshopts = "export NIX_SSHOPTS='-F /dev/null -i /home/alice/.ssh/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5'; "
        for store in ("ssh-ng://alice@localhost", "ssh://alice@localhost"):
            out = agent.succeed(alice(sshopts + f"{NIX} store info --store {store} 2>&1"))
            print(f"outside agentsh {store}:", out)
            assert "Store URL: " + store in out, out
            before = int(agent.succeed("journalctl -u sshd --no-pager | grep -c 'Accepted publickey' || true").strip())
            rc, out = sx(s1, sshopts + f"{NIX} store info --store {store} 2>&1")
            print(f"in session {store}: rc={rc}\n{out}")
            assert rc != 0 and "port 22" in out and "Bad owner" not in out, out
            after = int(agent.succeed("journalctl -u sshd --no-pager | grep -c 'Accepted publickey' || true").strip())
            assert after == before, (before, after)

    with subtest("the session daemon does not trust the session user"):
        rc, out = sx(s1, f"{NIX} store info 2>&1")
        print(out)
        assert rc == 0 and re.search(r"Trusted:\s*0", out), out
        out = agent.succeed(alice(f"NIX_REMOTE=daemon {NIX} store info 2>&1"))
        print("host daemon:", out)
        assert re.search(r"Trusted:\s*1", out), out
        conf = agent.succeed("cat /etc/nix/nix.conf")
        assert "extra-trusted-users = alice" in conf and "@wheel" in conf, conf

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
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-builtin.nix --argstr name builtin-denied --argstr url {URL} --argstr hash {GOOD}"))
        print(f"builtin denied: rc={rc}\n{out}")
        assert rc != 0, out

    with subtest("allowed FODs work through the proxy"):
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-curl.nix --argstr name fod-allowed --argstr url {AURL} --argstr hash {AGOOD}"))
        print(f"proxy FOD allowed: rc={rc}\n{out}")
        assert rc == 0 and "FETCHED-BODY: ALLOWED-CONTENT" in out, out
        rc, out = sx(s1, nb(f"-f /etc/nixtest/fod-builtin.nix --argstr name builtin-allowed --argstr url {AURL} --argstr hash {AGOOD}"))
        print(f"builtin allowed: rc={rc}\n{out}")
        assert rc == 0, out
        assert "ALLOWED-CONTENT" in agent.succeed(f"cat {storepath(out)}")
        rc, out = sx(s1, nb("-f /etc/nixtest/trivial.nix --argstr seed leased"))
        assert rc == 0, out

    with subtest("a concurrent lease keeps the first lease's daemon"):
        B = bootstrap()
        assert UNIT1 in active_daemon_units(), active_daemon_units()
        assert unit_info(UNIT1)[0] == DPID1
        assert_daemon_answers(SOCK1, "after-second-lease")
        release(B)
        assert UNIT1 in active_daemon_units(), active_daemon_units()

    with subtest("lease release stops the daemon and removes socket and gate"):
        release(A)
        assert_daemon_gone(UNIT1, DPID1, SOCK1)
        agent.succeed(f"test ! -d {CG1}")
        assert cgroup_pins(CGID1) == [], cgroup_pins(CGID1)
        agent.succeed(f"test ! -e {A['pin_root']}")
        stop_session(s1)

    C = bootstrap()
    s2 = start_session(C)

    with subtest("SIGKILL of the leased helper leaves the daemon cgroup gated until it is empty"):
        SOCK2 = session_socket(s2)
        units = active_daemon_units()
        assert len(units) == 1, units
        UNIT2 = units[0]
        DPID2, CG2 = unit_info(UNIT2)
        CGID2 = assert_gated(CG2, C)
        assert_daemon_answers(SOCK2, "before-helper-kill")
        # A process in the daemon cgroup that ignores SIGTERM. It keeps the
        # cgroup populated for the unit's TimeoutStopSec=10s after the helper
        # dies and keeps probing a denied host and a loopback service.
        spid = int(agent.succeed(
            "setsid python3 /etc/nixtest/survivor.py /tmp/survivor.log </dev/null >/dev/null 2>&1 & echo $!").strip())
        agent.succeed(f"echo {spid} > {CG2}/cgroup.procs")
        agent.wait_until_succeeds("grep -q REFUSED /tmp/survivor.log", timeout=30)
        HPID = int(agent.succeed(f"systemctl show -p MainPID --value {C['unit']}").strip())
        agent.succeed(f"kill -KILL {HPID}")
        agent.wait_until_fails(f"systemctl is-active {C['unit']}", timeout=10)
        killed_at = len(agent.succeed("cat /tmp/survivor.log").splitlines())
        # The lease unit is inactive and its daemon units are stopping. The
        # cgroup still has a process, and its gate and pins are still there.
        agent.succeed(f"kill -0 {spid} && grep -qx 'populated 1' {CG2}/cgroup.events")
        assert_gated(CG2, C)
        agent.wait_until_succeeds(f"test $(wc -l < /tmp/survivor.log) -gt {killed_at}", timeout=6)
        probes = agent.succeed("cat /tmp/survivor.log")
        print("survivor:", probes)
        assert "CONNECTED" not in probes, probes
        after = probes.splitlines()[killed_at:]
        # The daemon unit's own firewall allows loopback, so only the pinned
        # AgentSH gate can refuse 127.0.0.1:8099 (EPERM).
        assert after and all(l.endswith("REFUSED 127.0.0.1:8099 1") and "REFUSED 192.168.1.2:80 " in l
                             for l in after), after
        agent.succeed(f"kill -0 {spid} && test -d {CG2}")
        C_PINS = agent.succeed(f"find {C['pin_lease_dir']} -type d -name 'cgroup-*'").split()
        print("pins of the killed lease:", C_PINS)
        assert any(p.endswith(f"cgroup-{CGID2:x}") for p in C_PINS), C_PINS

    with subtest("the next lease stops the gated leftover before it reaps its pins"):
        # Still inside the 10s stop window: the leftover cgroup is populated.
        agent.succeed(f"kill -0 {spid} && test -d {CG2}")
        D = bootstrap()
        assert "stopped 1 stale session nix daemons" in D["output"], D["output"]
        agent.fail(f"kill -0 {spid}")
        agent.fail(f"kill -0 {DPID2}")
        agent.succeed(f"test ! -e {CG2} && test ! -e {SOCK2}")
        assert "CONNECTED" not in agent.succeed("cat /tmp/survivor.log")
        assert active_daemon_units() == [], active_daemon_units()
        # The gate went only after its cgroup was gone.
        assert cgroup_pins(CGID2) == [], cgroup_pins(CGID2)
        agent.succeed(f"test ! -e /run/agentsh/nethelper/1000/{C['id']}")
        # Pins of the session's other cgroups stay while those cgroups exist
        # and the session's supervisor lives. Nothing of a removed cgroup is left.
        left = agent.succeed(f"find {C['pin_lease_dir']} -type d -name 'cgroup-*' 2>/dev/null || true").split()
        print("pins left of the killed lease:", left)
        for pin in left:
            cgid = int(pin.rsplit("cgroup-", 1)[1], 16)
            assert agent.succeed(f"find /sys/fs/cgroup -type d -inum {cgid}").strip() != "", pin
        stop_session(s2)

    with subtest("session end stops the leased daemon"):
        s3 = start_session(D)
        SOCK3 = session_socket(s3)
        UNIT3 = active_daemon_units()[0]
        DPID3, CG3 = unit_info(UNIT3)
        CGID3 = assert_gated(CG3, D)
        stop_session(s3)
        assert_daemon_gone(UNIT3, DPID3, SOCK3)
        assert cgroup_pins(CGID3) == [], cgroup_pins(CGID3)
        release(D)

    with subtest("lease expiry stops the daemon"):
        E = bootstrap(runtime="150s")
        # With its supervisor gone, nothing of the killed lease is left.
        agent.succeed(f"test ! -e {C['pin_lease_dir']}")
        s4 = start_session(E)
        SOCK4 = session_socket(s4)
        UNIT4 = active_daemon_units()[0]
        DPID4, CG4 = unit_info(UNIT4)
        assert_gated(CG4, E)
        agent.wait_until_fails(f"systemctl is-active {E['unit']}", timeout=240)
        assert_daemon_gone(UNIT4, DPID4, SOCK4)
        assert active_daemon_units() == [], active_daemon_units()
        stop_session(s4)
  '';
}
