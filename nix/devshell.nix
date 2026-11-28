{ pkgs }:
let
  inherit (pkgs) lib stdenv;
in
pkgs.mkShell {
  packages = [
    (pkgs.go_1_25 or pkgs.go)
    pkgs.gopls
    pkgs.gotools
    pkgs.pre-commit
  ]
  ++ lib.optionals stdenv.hostPlatform.isLinux [
    pkgs.pkg-config
    pkgs.gcc
    pkgs.gnumake
    pkgs.llvm
    pkgs.llvmPackages.clang-unwrapped
    pkgs.fuse
    pkgs.fuse3
    pkgs.libbpf
    pkgs.libseccomp
    pkgs.linuxHeaders
    pkgs.coreutils
    pkgs.diffutils
    pkgs.iproute2
    pkgs.iptables
    pkgs.rsync
    pkgs.util-linux
  ];

  shellHook = ''
    if git rev-parse --git-dir >/dev/null 2>&1; then
      git config --local core.hooksPath .githooks
    fi
  ''
  + lib.optionalString stdenv.hostPlatform.isLinux ''
    export CGO_ENABLED=1
    export CGO_CFLAGS="-I${pkgs.fuse.dev}/include"
    export BPF_CLANG=${pkgs.llvmPackages.clang-unwrapped}/bin/clang
    export BPF_INCLUDE="-I${pkgs.libbpf}/include -I${pkgs.linuxHeaders}/include"
  '';
}
