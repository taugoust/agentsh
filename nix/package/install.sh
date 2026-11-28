# shellcheck shell=bash disable=SC2154
# Sourced by postInstall in nix/package.nix. stdenv sets $out.

install -Dm644 nix/package/bash_startup.sh \
  "$out/lib/agentsh/bash_startup.sh"

install -Dm644 config.yml \
  "$out/share/agentsh/config.yml"
cp -r configs "$out/share/agentsh/configs"

substituteInPlace "$out/share/agentsh/config.yml" \
  --replace-fail /usr/lib/agentsh/bash_startup.sh \
  "$out/lib/agentsh/bash_startup.sh"
substituteInPlace "$out/share/agentsh/configs/server-config.yaml" \
  --replace-fail /usr/lib/agentsh/bash_startup.sh \
  "$out/lib/agentsh/bash_startup.sh"
