{
  description = "AgentSH - policy-enforced execution gateway for AI agents";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    go-vulndb = {
      url = "github:golang/vulndb";
      flake = false;
    };
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      go-vulndb,
      treefmt-nix,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f (import nixpkgs { inherit system; }));

      treefmtEval = pkgs: treefmt-nix.lib.evalModule pkgs ./nix/treefmt.nix;
    in
    {
      # The base policy, for consumers that put it next to their own policies.
      lib.policies.base = ./configs/policies/base.yaml;

      packages = forAllSystems (
        pkgs:
        let
          agentsh = import ./nix/package.nix { inherit pkgs self; };
        in
        {
          default = agentsh;
          inherit agentsh;
        }
      );

      nixosModules = {
        default =
          {
            pkgs,
            ...
          }@args:
          import ./nix/modules/nixos/agentsh.nix (
            args
            // {
              defaultPackage = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
            }
          );
        agentsh = self.nixosModules.default;
      };

      checks = forAllSystems (
        pkgs:
        import ./nix/checks {
          inherit
            pkgs
            nixpkgs
            self
            go-vulndb
            ;
          treefmt = treefmtEval pkgs;
        }
      );

      devShells = forAllSystems (pkgs: {
        default = import ./nix/devshell.nix { inherit pkgs; };
      });

      formatter = forAllSystems (pkgs: (treefmtEval pkgs).config.build.wrapper);
    };
}
