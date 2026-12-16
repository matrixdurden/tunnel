#!/bin/sh
# Installs the latest tunnel on Linux, in /usr/local/bin:
#   curl -fsSL https://raw.githubusercontent.com/matrixdurden/tunnel/main/install.sh | sh
# Run again, it installs the latest release over the one there, and starts again what was running.
set -eu
repo=matrixdurden/tunnel
[ "$(uname -s)" = Linux ] || { echo "tunnel: this installs on Linux; on Windows, install.ps1" >&2; exit 1; }
case "$(uname -m)" in
  x86_64 | amd64) asset=tunnel-linux-x86_64 ;;
  aarch64 | arm64) asset=tunnel-linux-aarch64 ;;
  *) echo "tunnel: there is no build for $(uname -m)" >&2; exit 1 ;;
esac
sudo=
[ "$(id -u)" -eq 0 ] || sudo=sudo
base="https://github.com/$repo/releases/latest/download"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
curl -fsSL -o "$dir/$asset" "$base/$asset"
curl -fsSL -o "$dir/checksums.txt" "$base/checksums.txt"
(cd "$dir" && grep " $asset\$" checksums.txt | sha256sum -c --quiet -) || { echo "tunnel: the download does not match its checksum" >&2; exit 1; }
running=
for service in tunnel-client tunnel-server; do
  if systemctl is-active --quiet "$service" 2>/dev/null; then running="$running $service"; fi
done
$sudo install -m 755 "$dir/$asset" /usr/local/bin/tunnel
for service in $running; do $sudo systemctl restart "$service"; done
echo "tunnel $(/usr/local/bin/tunnel version) is installed: tunnel help"
