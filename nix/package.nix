{
  pkgs,
  self,
}:
let
  inherit (pkgs) lib stdenv;
  rev = self.shortRev or self.dirtyShortRev or "unknown";
  version = "unstable-2026-06-17";
  runtimePackages = lib.optionals stdenv.hostPlatform.isLinux [
    pkgs.coreutils
    pkgs.diffutils
    pkgs.fuse3
    pkgs.iproute2
    pkgs.iptables
    pkgs.rsync
    pkgs.util-linux
  ];
  runtimePath = lib.makeBinPath runtimePackages;
  internalRuntimePath = lib.makeBinPath (
    runtimePackages
    ++ lib.optionals stdenv.hostPlatform.isLinux [
      pkgs.git
      pkgs.qemu-utils
    ]
  );
in
pkgs.buildGoModule (finalAttrs: {
  pname = "agentsh";
  inherit version;

  src = self;
  vendorHash = "sha256-qbCd9R5kJksLYQJLPVa28JS8Sr0ZYIAmuqtAdyT66pw=";

  subPackages = [
    "cmd/agentsh"
    "cmd/agentsh-shell-shim"
  ]
  ++ lib.optionals stdenv.hostPlatform.isLinux [
    "cmd/agentsh-stub"
    "cmd/agentsh-unixwrap"
    "cmd/agentsh-bwrap-adapter"
  ];

  nativeBuildInputs = [
    pkgs.makeWrapper
  ]
  ++ lib.optionals stdenv.hostPlatform.isLinux [
    pkgs.gnumake
    pkgs.llvm
    pkgs.llvmPackages.clang-unwrapped
    pkgs.pkg-config
  ];
  buildInputs = lib.optionals stdenv.hostPlatform.isLinux [
    pkgs.fuse3
    pkgs.libbpf
    pkgs.libseccomp
    pkgs.linuxHeaders
  ];

  env.CGO_ENABLED = if stdenv.hostPlatform.isLinux then "1" else "0";

  ldflags = [
    "-s"
    "-w"
    "-X main.version=${version}"
    "-X main.commit=${rev}"
  ]
  ++ lib.optionals stdenv.hostPlatform.isLinux [
    "-X github.com/agentsh/agentsh/internal/workspace/runtimebin.packagedPath=${internalRuntimePath}"
  ];

  preBuild = lib.optionalString stdenv.hostPlatform.isLinux ''
    bash ${./package/build-ebpf.sh} ${pkgs.llvmPackages.clang-unwrapped} ${pkgs.libbpf} ${pkgs.linuxHeaders}
  '';

  postBuild = lib.optionalString stdenv.hostPlatform.isLinux ''
    bash ${./package/build-static.sh} ${pkgs.glibc.static}
  '';

  # Tests exercise kernel features such as FUSE, seccomp, eBPF,
  # ptrace, and network namespaces. Keep package builds pure and
  # leave integration testing to VM/NixOS tests.
  doCheck = false;

  # These are sourced so they can use stdenv helpers like wrapProgram.
  postInstall = ''
    source ${./package/install.sh}
  ''
  + lib.optionalString stdenv.hostPlatform.isLinux ''
    source ${./package/install-linux.sh} ${runtimePath}
  '';

  passthru.policies.base = "${finalAttrs.finalPackage}/share/agentsh/configs/policies/base.yaml";

  meta = {
    description = "Policy-enforced execution gateway for AI agents";
    homepage = "https://github.com/canyonroad/agentsh";
    license = lib.licenses.asl20;
    mainProgram = "agentsh";
    platforms = lib.platforms.linux;
  };
})
