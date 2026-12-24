{
  pkgs,
  nixpkgs,
  self,
  helpers,
}:
let
  inherit (pkgs) lib;

  # Evaluates the NixOS module with the given services.agentsh settings
  # and returns the system config.
  evalModule =
    settings:
    (nixpkgs.lib.nixosSystem {
      inherit (pkgs.stdenv.hostPlatform) system;
      modules = [
        self.nixosModules.default
        {
          system.stateVersion = "25.11";
          services.agentsh = {
            enable = true;
            package = helpers.modulePackage;
            policies.source = helpers.modulePackage;
          };
        }
        { services.agentsh = settings; }
      ];
    }).config;

  default = evalModule {
    extraConfig.sessions.default_idle_timeout = "9h";
  };
  custom = evalModule {
    extraConfig.sessions.default_idle_timeout = "9h";
    sessions = {
      outputArtifacts.maxBytes = 33554432;
      subagents.defaultTimeout = "45m";
    };
  };
  compositionSettings = {
    sandbox = {
      composition.bubblewrap.enable = true;
      seccomp.execve.enable = true;
      network.ebpf.enforce = true;
    };
    extraConfig.landlock.enabled = true;
  };
  composition = evalModule compositionSettings;
  compositionAuto = evalModule (
    lib.recursiveUpdate compositionSettings {
      sandbox.composition.bubblewrap.scratchRoot = "auto";
    }
  );

  # Checks that nixDaemon.extraSandboxPaths reaches the nethelper ExecStart.
  nixDaemon = evalModule {
    nethelper = {
      enable = true;
      instances.agent = {
        user = "agent";
        uid = 1000;
        credentialFile = "/etc/agentsh-nethelper-agent";
      };
    };
    sandbox.nixDaemon = {
      enable = true;
      extraSandboxPaths = [ "/share/xilinx" ];
    };
  };

  configFile = config: config.environment.etc."agentsh/config.yml".source;
in
# The asserts check option values. The script checks the generated config.yml files.
assert default.services.agentsh.sessions.outputArtifacts.maxBytes == 16777216;
assert default.services.agentsh.sessions.subagents.defaultTimeout == "2h";
assert default.services.agentsh.sessions.subagents.maxExecConcurrency == 1;
assert custom.services.agentsh.sessions.outputArtifacts.maxBytes == 33554432;
assert custom.services.agentsh.sessions.subagents.defaultTimeout == "45m";
assert lib.hasInfix " --nix-daemon-extra-sandbox-path /share/xilinx"
  nixDaemon.systemd.services."agentsh-nethelper-agent".serviceConfig.ExecStart;
assert builtins.elem "d /agentsh-composition-scratch 1733 root root -"
  composition.systemd.tmpfiles.rules;
assert
  !(builtins.any (lib.hasInfix "agentsh-composition-scratch") compositionAuto.systemd.tmpfiles.rules);
pkgs.runCommand "agentsh-nixos-output-artifacts-module-test"
  {
    nativeBuildInputs = [ pkgs.yq-go ];
  }
  ''
    bash ${./nixos-output-artifacts-module.sh} \
      ${configFile default} \
      ${configFile composition} \
      ${configFile compositionAuto} \
      ${configFile custom}
    mkdir -p "$out"
    touch "$out/passed"
  ''
