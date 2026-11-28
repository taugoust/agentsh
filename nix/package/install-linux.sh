# shellcheck shell=bash disable=SC2154
# Sourced by postInstall in nix/package.nix on Linux. stdenv sets $out.
# Usage: install-linux.sh <runtime PATH>

runtime_path=$1

install -Dm755 agentsh-bwrap-adapter-static \
  "$out/bin/agentsh-bwrap-adapter"
install -Dm755 agentsh-composition-mount-helper \
  "$out/bin/agentsh-composition-mount-helper"
install -Dm755 agentsh-composition-ns-launcher \
  "$out/bin/agentsh-composition-ns-launcher"
install -Dm755 agentsh-file-lookup-broker \
  "$out/bin/agentsh-file-lookup-broker"
for trusted_binary in \
  "$out/bin/agentsh-bwrap-adapter" \
  "$out/bin/agentsh-composition-mount-helper" \
  "$out/bin/agentsh-composition-ns-launcher" \
  "$out/bin/agentsh-file-lookup-broker"; do
  if readelf -l "$trusted_binary" | grep -q 'Requesting program interpreter'; then
    echo "trusted native binary is dynamically linked: $trusted_binary" >&2
    exit 1
  fi
done

substituteInPlace "$out/share/agentsh/config.yml" \
  --replace-fail '# wrapper_bin: "agentsh-unixwrap"' \
  'wrapper_bin: "'"$out"'/bin/agentsh-unixwrap"'

wrapProgram "$out/bin/agentsh" \
  --suffix PATH : "$out/bin:$runtime_path"
wrapProgram "$out/bin/agentsh-shell-shim" \
  --suffix PATH : "$out/bin:$runtime_path"
# Do not wrap agentsh-stub: execve interception redirects
# supervised workloads to this exact binary. A makeWrapper shell
# script would exec the hidden .agentsh-stub-wrapped binary,
# which is then seen as a second, untrusted exec and can be
# denied before the approval workflow starts.
wrapProgram "$out/bin/agentsh-unixwrap" \
  --suffix PATH : "$out/bin:$runtime_path"
