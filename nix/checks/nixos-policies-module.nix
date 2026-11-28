{
  pkgs,
  nixpkgs,
  self,
  package,
}:
let
  # Evaluate the module with a consumer policy directory that only has team.yaml.
  system = nixpkgs.lib.nixosSystem {
    inherit (pkgs.stdenv.hostPlatform) system;
    modules = [
      self.nixosModules.default
      {
        system.stateVersion = "25.11";
        services.agentsh = {
          enable = true;
          inherit package;
          policies.source = ./fixtures/policies;
        };
      }
    ];
  };
  policyDir = system.config.environment.etc."agentsh/policies".source;
in
{
  # The module installs base.yaml next to the consumer's policies.
  nixos-policies-module = pkgs.runCommand "agentsh-nixos-policies-module-test" { } ''
    bash ${./nixos-policies-module.sh} ${policyDir} ${./fixtures/policies} ${../../configs/policies/base.yaml}
    touch "$out"
  '';
}
