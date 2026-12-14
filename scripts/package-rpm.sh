#!/usr/bin/env bash
# Generates an RPM .spec and optionally builds porta-desktop-<VERSION>-1.x86_64.rpm.
#
# Usage: scripts/package-rpm.sh [--client PATH] [--desktop DIR] [--output-dir DIR] [--spec-only]
set -euo pipefail

die() {
  echo "package-rpm: $*" >&2
  exit 1
}

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
version=$(tr -d '[:space:]' <"$repo_root/VERSION")
client=$repo_root/bin/porta-client
desktop=$repo_root/bin/porta-desktop
output_dir=$repo_root
spec_only=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --client) [[ $# -ge 2 ]] || die "--client requires a path"; client=$2; shift 2 ;;
    --desktop) [[ $# -ge 2 ]] || die "--desktop requires a path"; desktop=$2; shift 2 ;;
    --output-dir) [[ $# -ge 2 ]] || die "--output-dir requires a path"; output_dir=$2; shift 2 ;;
    --spec-only) spec_only=true; shift ;;
    --help|-h) sed -n '2,5p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

mkdir -p "$output_dir"
spec_path=$output_dir/porta-desktop.spec

cat >"$spec_path" <<EOF
Name:           porta-desktop
Version:        ${version}
Release:        1%{?dist}
Summary:        Porta dual-stack MASQUE VPN desktop client and daemon service
License:        Proprietary
Requires:       gtk3, nftables, iproute

%description
Unified Flutter desktop application and root systemd tunnel daemon for Porta
(HTTP/3 MASQUE, multi-lane HTTP/2, and WebSocket rescue).

%install
rm -rf %{buildroot}
install -d -m 0755 %{buildroot}/usr/local/bin
install -d -m 0755 %{buildroot}/usr/local/lib/porta-desktop
install -d -m 0755 %{buildroot}/usr/lib/systemd/system
install -d -m 0755 %{buildroot}/usr/share/applications
install -d -m 0755 %{buildroot}/usr/share/icons/hicolor/256x256/apps
install -m 0755 "%{client_bin}" %{buildroot}/usr/local/bin/porta-client
cp -a "%{desktop_dir}/." %{buildroot}/usr/local/lib/porta-desktop/
chmod 0755 %{buildroot}/usr/local/lib/porta-desktop/porta-desktop
ln -sfn /usr/local/lib/porta-desktop/porta-desktop %{buildroot}/usr/local/bin/porta-desktop
install -m 0644 "%{repo_root}/deploy/porta-client.service" %{buildroot}/usr/lib/systemd/system/porta-client.service
install -m 0644 "%{repo_root}/deploy/porta-desktop.desktop" %{buildroot}/usr/share/applications/porta-desktop.desktop
install -m 0644 "%{repo_root}/deploy/porta.png" %{buildroot}/usr/share/icons/hicolor/256x256/apps/porta.png

%post
getent group porta-client >/dev/null 2>&1 || groupadd --system porta-client
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl enable porta-client.service >/dev/null 2>&1 || true
  systemctl restart porta-client.service || true
fi

%preun
if [ "\$1" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl stop porta-client.service || true
  systemctl disable porta-client.service >/dev/null 2>&1 || true
fi

%files
/usr/local/bin/porta-client
/usr/local/bin/porta-desktop
/usr/local/lib/porta-desktop
/usr/lib/systemd/system/porta-client.service
/usr/share/applications/porta-desktop.desktop
/usr/share/icons/hicolor/256x256/apps/porta.png
EOF

if $spec_only; then
  echo "wrote $spec_path"
  exit 0
fi

command -v rpmbuild >/dev/null 2>&1 || die "rpmbuild is required (or pass --spec-only)"
[[ -x $client ]] || die "missing client executable: $client"
[[ -d $desktop && -x $desktop/porta-desktop ]] || die "missing Flutter bundle: $desktop"

topdir=$(mktemp -d)
trap 'rm -rf "$topdir"' EXIT
rpmbuild -bb \
  --define "_topdir $topdir" \
  --define "repo_root $repo_root" \
  --define "client_bin $(realpath "$client")" \
  --define "desktop_dir $(realpath "$desktop")" \
  "$spec_path"
find "$topdir/RPMS" -name '*.rpm' -exec cp -f {} "$output_dir/" \;
echo "built RPM in $output_dir"
