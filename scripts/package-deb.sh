#!/usr/bin/env bash
# Builds a Debian/Ubuntu .deb package for Porta Linux Desktop + daemon service.
#
# Usage: scripts/package-deb.sh [--client PATH] [--desktop DIR] [--output PATH]
set -euo pipefail

die() {
  echo "package-deb: $*" >&2
  exit 1
}

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
version=$(tr -d '[:space:]' <"$repo_root/VERSION")
client=$repo_root/bin/porta-client
desktop=$repo_root/bin/porta-desktop
output=$repo_root/porta-desktop_${version}_amd64.deb

while [[ $# -gt 0 ]]; do
  case "$1" in
    --client) [[ $# -ge 2 ]] || die "--client requires a path"; client=$2; shift 2 ;;
    --desktop) [[ $# -ge 2 ]] || die "--desktop requires a path"; desktop=$2; shift 2 ;;
    --output) [[ $# -ge 2 ]] || die "--output requires a path"; output=$2; shift 2 ;;
    --help|-h) sed -n '2,5p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb is required to build .deb packages"
[[ -x $client ]] || die "missing client executable: $client"
[[ -d $desktop && -x $desktop/porta-desktop && -d $desktop/lib && -d $desktop/data ]] ||
  die "missing Flutter desktop bundle at $desktop"

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

install -d -m 0755 \
  "$stage/DEBIAN" \
  "$stage/usr/local/bin" \
  "$stage/usr/local/lib/porta-desktop" \
  "$stage/lib/systemd/system" \
  "$stage/usr/share/applications" \
  "$stage/usr/share/icons/hicolor/256x256/apps"

install -m 0755 "$client" "$stage/usr/local/bin/porta-client"
cp -R --no-preserve=ownership "$desktop/." "$stage/usr/local/lib/porta-desktop/"
chmod 0755 "$stage/usr/local/lib/porta-desktop/porta-desktop"
ln -sfn /usr/local/lib/porta-desktop/porta-desktop "$stage/usr/local/bin/porta-desktop"
install -m 0644 "$repo_root/deploy/porta-client.service" "$stage/lib/systemd/system/porta-client.service"
install -m 0644 "$repo_root/deploy/porta-desktop.desktop" "$stage/usr/share/applications/porta-desktop.desktop"
install -m 0644 "$repo_root/deploy/porta.png" "$stage/usr/share/icons/hicolor/256x256/apps/porta.png"

installed_kb=$(du -sk "$stage" | awk '{print $1}')
cat >"$stage/DEBIAN/control" <<EOF
Package: porta-desktop
Version: ${version}
Section: net
Priority: optional
Architecture: amd64
Installed-Size: ${installed_kb}
Depends: libgtk-3-0, nftables, iproute2
Maintainer: Porta Project <ops@porta.invalid>
Description: Porta dual-stack MASQUE VPN desktop client and daemon service
 Unified Flutter desktop application and root systemd tunnel daemon for Porta
 (HTTP/3 MASQUE, multi-lane HTTP/2, and WebSocket rescue).
EOF

cat >"$stage/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if ! getent group porta-client >/dev/null 2>&1; then
  groupadd --system porta-client
fi
if [ -n "${SUDO_USER:-}" ] && id "$SUDO_USER" >/dev/null 2>&1; then
  usermod -aG porta-client "$SUDO_USER" || true
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl enable porta-client.service >/dev/null 2>&1 || true
  systemctl restart porta-client.service || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
EOF
chmod 0755 "$stage/DEBIAN/postinst"

cat >"$stage/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl stop porta-client.service || true
  systemctl disable porta-client.service >/dev/null 2>&1 || true
fi
EOF
chmod 0755 "$stage/DEBIAN/prerm"

dpkg-deb --build --root-owner-group "$stage" "$output" >/dev/null
echo "built $output"
