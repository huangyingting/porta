#!/usr/bin/env bash
# Backs up and restores a Porta gateway's configuration and state:
# accounts and devices, leases, usage, administrators, the audit log, the
# relay identity, ACME certificates, TLS files, the systemd service unit
# (porta.service), and /etc/porta (including the tokens in porta.env).
# Client downloads are left out; deploy.sh fetches them again.
#
# Usage:
#   sudo porta-backup create [--keep N]   write a new archive (default keep: 14)
#   sudo porta-backup list                show archives, newest first
#   sudo porta-backup verify ARCHIVE      check an archive's checksums
#   sudo porta-backup restore ARCHIVE     stop Porta, restore, start and wait
#                                         until it is ready
#
# Archives are root-only .tar.gz files in /var/backups/porta. They hold every
# secret the gateway has; encrypt them before copying them off the host.
set -euo pipefail

config_directory=${PORTA_CONFIG_DIR:-/etc/porta}
state_directory=${PORTA_STATE_DIR:-/var/lib/porta}
backup_directory=${PORTA_BACKUP_DIR:-/var/backups/porta}
service=porta.service
systemd_unit_path=${PORTA_SYSTEMD_UNIT_PATH:-/etc/systemd/system/$service}
ready_url=${PORTA_READY_URL:-}

cleanup=()
restore_committed=false
restore_mutated=false
restore_aside=
restore_unit_dir=
trap 'rm -rf "${cleanup[@]}"' EXIT
die() { echo "porta-backup: $*" >&2; exit 1; }
usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit "${1:-0}"; }

[[ ${PORTA_BACKUP_ALLOW_NONROOT:-} == 1 || $EUID -eq 0 ]] || die "run with sudo"
require() {
  local command
  for command in "$@"; do
    command -v "$command" >/dev/null || die "missing required command: $command"
  done
}
require tar gzip sha256sum find sort xargs
umask 077

# State that is worth restoring; everything else under the state directory
# (downloads, deploy rollback leftovers) is reproducible.
state_entries() {
  local entry path
  for entry in clients.json clients.json.replica-quota.json \
    leases.json usage.json \
    federation-usage.json federation-usage.json.replica-ack.json \
    mirrored-manifest.json replica.id *.seq \
    admins.json sso-users.json audit.log audit.log.* \
    upstream-identity.json client-identity.json acme tpm-ca; do
    compgen -G "$state_directory/$entry" >/dev/null || continue
    for path in "$state_directory"/$entry; do
      [[ -e $path && ! $path == *.lock ]] && printf '%s\n' "${path#"$state_directory"/}"
    done
  done
}

admin_url() {
  if [[ -n $ready_url ]]; then
    printf '%s' "$ready_url"
    return
  fi
  local port=9090
  if [[ -f $systemd_unit_path ]]; then
    port=$(sed -n 's/.*--admin-listen 127\.0\.0\.1:\([0-9]*\).*/\1/p' "$systemd_unit_path" | head -n 1)
    port=${port:-9090}
  fi
  printf 'http://127.0.0.1:%s/readyz' "$port"
}

prune_archives() {
  local keep=$1 old
  [[ $keep =~ ^[1-9][0-9]*$ ]] || die "--keep must be a positive number"
  while IFS= read -r old; do
    rm -f "$old"
  done < <(list_archives | tail -n "+$((keep + 1))")
}

stage_config_copy() {
  local source_dir=$1 dest_dir=$2 item name
  mkdir -p "$dest_dir"
  shopt -s dotglob nullglob
  for item in "$source_dir"/*; do
    name=$(basename "$item")
    if [[ $name == tls && -d $item ]]; then
      # Dereference sync-cert.sh generation symlinks into plain server.crt /
      # server.key files so backups contain zero symlinks and always verify.
      mkdir -p "$dest_dir/tls"
      chmod --reference="$item" "$dest_dir/tls" 2>/dev/null || chmod 0750 "$dest_dir/tls"
      if [[ -e $item/.sync.lock ]] && command -v flock >/dev/null 2>&1; then
        (
          exec 8<"$item/.sync.lock"
          flock -s 8
          for tls_file in server.crt server.key; do
            if [[ -f $item/$tls_file ]]; then
              cp -pL "$item/$tls_file" "$dest_dir/tls/$tls_file"
            fi
          done
        )
      else
        for tls_file in server.crt server.key; do
          if [[ -f $item/$tls_file ]]; then
            cp -pL "$item/$tls_file" "$dest_dir/tls/$tls_file"
          fi
        done
      fi
    else
      cp -aL "$item" "$dest_dir/$name"
    fi
  done
  shopt -u dotglob nullglob
}

create() {
  local keep=14 prune=true
  while [[ $# -gt 0 ]]; do
    case $1 in
      --keep) keep=${2:-}; shift 2 ;;
      --keep=*) keep=${1#*=}; shift ;;
      --no-prune) prune=false; shift ;;
      *) die "unknown option $1" ;;
    esac
  done
  [[ $keep =~ ^[1-9][0-9]*$ ]] || die "--keep must be a positive number"
  [[ -d $config_directory ]] || die "missing $config_directory"
  [[ -d $state_directory ]] || die "missing $state_directory"
  install -d -m 0700 "$backup_directory"
  if command -v flock >/dev/null 2>&1; then
    exec 9<"$backup_directory"
    flock -x 9
  fi
  local stamp staging archive partial suffix
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  staging=$(mktemp -d "$backup_directory/.staging.XXXXXX")
  cleanup+=("$staging")
  # The gateway replaces its JSON files atomically, so each copy is one
  # complete version of its file.
  mkdir -p "$staging/config" "$staging/state"
  stage_config_copy "$config_directory" "$staging/config"
  local entry
  while IFS= read -r entry; do
    mkdir -p "$staging/state/$(dirname "$entry")"
    # Dereference generation symlinks (such as tpm-ca) so archives contain only
    # regular files and directories.
    cp -aL "$state_directory/$entry" "$staging/state/$entry"
  done < <(state_entries)
  local entries=(MANIFEST SHA256SUMS config state)
  local hash_paths=(config state MANIFEST)
  if [[ -f $systemd_unit_path ]]; then
    mkdir -p "$staging/systemd"
    cp -pL "$systemd_unit_path" "$staging/systemd/$service"
    local unit_dir aux_unit
    unit_dir=$(dirname "$systemd_unit_path")
    for aux_unit in porta-cert-sync.service porta-cert-sync.timer; do
      if [[ -f $unit_dir/$aux_unit ]]; then
        cp -pL "$unit_dir/$aux_unit" "$staging/systemd/$aux_unit"
      fi
    done
    entries+=(systemd)
    hash_paths+=(systemd)
  fi
  {
    echo "format=1"
    echo "created=$stamp"
    echo "host=$(hostname 2>/dev/null || uname -n)"
    if [[ -x /usr/local/bin/porta-server ]]; then
      echo "server=$(/usr/local/bin/porta-server --version 2>/dev/null | head -n 1)"
    fi
  } >"$staging/MANIFEST"
  (cd "$staging" && find "${hash_paths[@]}" -type f -print0 | sort -z | xargs -0 sha256sum) \
    >"$staging/SHA256SUMS"
  archive="$backup_directory/porta-$stamp.tar.gz"
  suffix=1
  while [[ -e $archive ]]; do
    archive="$backup_directory/porta-$stamp-$suffix.tar.gz"
    suffix=$((suffix + 1))
  done
  partial=$(mktemp "$backup_directory/.porta-$stamp.XXXXXX.partial")
  cleanup+=("$partial")
  tar -C "$staging" -czpf "$partial" "${entries[@]}"
  mv "$partial" "$archive"
  chmod 0600 "$archive"
  echo "$archive"
  if $prune; then
    prune_archives "$keep"
  fi
}

prune_command() {
  local keep=14
  while [[ $# -gt 0 ]]; do
    case $1 in
      --keep) keep=${2:-}; shift 2 ;;
      --keep=*) keep=${1#*=}; shift ;;
      *) die "unknown option $1" ;;
    esac
  done
  [[ -d $backup_directory ]] || return 0
  if command -v flock >/dev/null 2>&1; then
    exec 9<"$backup_directory"
    flock -x 9
  fi
  prune_archives "$keep"
}

list_archives() {
  compgen -G "$backup_directory/porta-*.tar.gz" >/dev/null || return 0
  ls -1t "$backup_directory"/porta-*.tar.gz
}

# Extracts and checks ARCHIVE into a new directory, printing its path.
unpack() {
  local archive=$1 preserve_modes=${2:-1} directory listing line mode rest member_path
  [[ -f $archive ]] || die "no archive $archive"
  if ! listing=$(tar -tzvf "$archive" 2>/dev/null); then
    die "cannot read $archive"
  fi
  while IFS= read -r line; do
    [[ -n $line ]] || continue
    mode=${line%% *}
    # Reject symlinks, hardlinks, FIFOs, devices, sockets, and setuid/setgid/sticky bits.
    [[ ${#mode} -eq 10 && $mode =~ ^[-d][-rwx]{9}$ ]] ||
      die "$archive contains unsafe file type or permissions ($mode)"
    # Extract path after the 5th whitespace-separated column (`mode owner size date time path`).
    rest=$line
    for _ in 1 2 3 4 5; do
      rest=${rest#"${rest%%[[:space:]]*}"}
      rest=${rest#"${rest%%[![:space:]]*}"}
    done
    member_path=$rest
    [[ -n $member_path &&
       $member_path != /* &&
       ! $member_path =~ (^|/)\.\.(/|$) ]] ||
      die "$archive contains unsafe member path ($member_path)"
  done <<<"$listing"
  directory=$(mktemp -d "${TMPDIR:-/tmp}/porta-restore.XXXXXX")
  chmod 0700 "$directory"
  local tar_flags=(--no-same-owner)
  if [[ $preserve_modes == 0 ]]; then
    tar_flags+=(--no-same-permissions)
  else
    tar_flags+=(-p)
  fi
  if ! tar -C "$directory" "${tar_flags[@]}" -xzf "$archive" 2>/dev/null; then
    rm -rf "$directory"
    die "cannot read $archive"
  fi
  chmod 0700 "$directory"
  local member
  for member in MANIFEST SHA256SUMS config state; do
    [[ -e $directory/$member ]] || { rm -rf "$directory"; die "$archive is not a Porta backup"; }
  done
  grep -qx 'format=1' "$directory/MANIFEST" || { rm -rf "$directory"; die "unsupported backup format"; }
  if ! (cd "$directory" && sha256sum --quiet --strict -c SHA256SUMS) >&2; then
    rm -rf "$directory"
    die "$archive failed its checksums"
  fi
  printf '%s' "$directory"
}

verify() {
  [[ $# -eq 1 ]] || usage 2
  local directory
  directory=$(unpack "$1" 0)
  cleanup+=("$directory")
  sed 's/^/  /' "$directory/MANIFEST"
  echo "$(grep -c . "$directory/SHA256SUMS") files verified"
}

restore() {
  [[ $# -eq 1 ]] || usage 2
  require systemctl curl
  if [[ -d $backup_directory ]] && command -v flock >/dev/null 2>&1; then
    exec 9<"$backup_directory"
    flock -x 9
  fi
  local directory stamp aux_unit aside_suffix=1
  restore_committed=false
  restore_mutated=false
  directory=$(unpack "$1")
  cleanup+=("$directory")
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  restore_aside="$state_directory/restore-replaced-$stamp"
  while [[ -e $restore_aside ]]; do
    restore_aside="$state_directory/restore-replaced-$stamp-$aside_suffix"
    aside_suffix=$((aside_suffix + 1))
  done
  restore_unit_dir=$(dirname "$systemd_unit_path")

  rollback_restore() {
    local rc=$?
    trap - EXIT
    if ! $restore_committed && $restore_mutated; then
      echo "porta-backup: restore failed; automatically rolling back to previous installation in $restore_aside" >&2
      systemctl stop "$service" 2>/dev/null || true
      systemctl stop porta-cert-sync.timer porta-cert-sync.service 2>/dev/null || true
      if [[ -d $restore_aside/config ]]; then
        find "$config_directory" -mindepth 1 -delete 2>/dev/null || true
        cp -a "$restore_aside/config/." "$config_directory/" 2>/dev/null || true
      fi
      if [[ -d $restore_aside/state ]]; then
        local item
        while IFS= read -r item; do
          rm -rf "${state_directory:?}/${item:?}" 2>/dev/null || true
        done < <(state_entries)
        cp -a "$restore_aside/state/." "$state_directory/" 2>/dev/null || true
      fi
      if [[ -d $restore_aside/systemd ]]; then
        for aux_unit in "$service" porta-cert-sync.service porta-cert-sync.timer; do
          if [[ -f $restore_aside/systemd/$aux_unit ]]; then
            cp -p "$restore_aside/systemd/$aux_unit" "$restore_unit_dir/$aux_unit" 2>/dev/null || true
          else
            rm -f "$restore_unit_dir/$aux_unit" 2>/dev/null || true
          fi
        done
        systemctl daemon-reload 2>/dev/null || true
      fi
      if [[ -f $restore_unit_dir/porta-cert-sync.timer ]]; then
        systemctl start porta-cert-sync.timer 2>/dev/null || true
      fi
      systemctl start "$service" 2>/dev/null || true
    fi
    rm -rf "${cleanup[@]}"
    exit "$rc"
  }
  trap rollback_restore EXIT

  if [[ -f $restore_unit_dir/porta-cert-sync.timer || -f $directory/systemd/porta-cert-sync.timer ]]; then
    systemctl stop porta-cert-sync.timer porta-cert-sync.service 2>/dev/null || true
  fi
  echo "stopping $service"
  systemctl stop "$service"
  # What the restore replaces is kept, so a mistaken or failed restore can roll back.
  mkdir -p "$restore_aside/config" "$restore_aside/state"
  cp -a "$config_directory/." "$restore_aside/config/"
  if [[ -f $directory/systemd/$service ]]; then
    mkdir -p "$restore_aside/systemd"
    if [[ -f $systemd_unit_path ]]; then
      cp -pL "$systemd_unit_path" "$restore_aside/systemd/$service"
    fi
    for aux_unit in porta-cert-sync.service porta-cert-sync.timer; do
      if [[ -f $restore_unit_dir/$aux_unit ]]; then
        cp -pL "$restore_unit_dir/$aux_unit" "$restore_aside/systemd/$aux_unit"
      fi
    done
  fi
  restore_mutated=true
  local entry
  while IFS= read -r entry; do
    mkdir -p "$restore_aside/state/$(dirname "$entry")"
    mv "$state_directory/$entry" "$restore_aside/state/$entry"
  done < <(state_entries)
  # The configuration directory becomes exactly the backed-up one.
  find "$config_directory" -mindepth 1 -delete
  cp -a "$directory/config/." "$config_directory/"
  cp -a "$directory/state/." "$state_directory/"
  if [[ $EUID -eq 0 ]] && id porta >/dev/null 2>&1; then
    while IFS= read -r entry; do
      chown -R porta:porta "$state_directory/$entry"
    done < <(state_entries)
    for key_file in manifest-signing.key manifest-extra-signing.key; do
      if [[ -f $config_directory/$key_file ]]; then
        chmod 0640 "$config_directory/$key_file"
        chgrp porta "$config_directory/$key_file"
      fi
    done
    if [[ -d $config_directory/landing ]]; then
      chgrp -R porta "$config_directory/landing"
      chmod -R g+rX "$config_directory/landing"
    fi
    if [[ -d $config_directory/tls ]]; then
      chgrp porta "$config_directory/tls"
      chmod 0750 "$config_directory/tls"
      if [[ -f $config_directory/tls/server.key ]]; then
        chgrp porta "$config_directory/tls/server.key"
        chmod 0640 "$config_directory/tls/server.key"
      fi
    fi
  fi
  if [[ -f $directory/systemd/$service ]]; then
    for aux_unit in porta-cert-sync.service porta-cert-sync.timer; do
      if [[ -f $restore_unit_dir/$aux_unit ]]; then
        rm -f "$restore_unit_dir/$aux_unit"
      fi
    done
    install -d -m 0755 "$restore_unit_dir"
    cp -p "$directory/systemd/$service" "$systemd_unit_path"
    if [[ $EUID -eq 0 ]]; then
      chown root:root "$systemd_unit_path"
    fi
    for aux_unit in porta-cert-sync.service porta-cert-sync.timer; do
      if [[ -f $directory/systemd/$aux_unit ]]; then
        cp -p "$directory/systemd/$aux_unit" "$restore_unit_dir/$aux_unit"
        if [[ $EUID -eq 0 ]]; then
          chown root:root "$restore_unit_dir/$aux_unit"
        fi
      fi
    done
    systemctl daemon-reload
    if [[ -f $restore_unit_dir/porta-cert-sync.timer ]]; then
      systemctl enable --now porta-cert-sync.timer >/dev/null 2>&1 || true
    fi
  fi
  echo "starting $service"
  systemctl start "$service"
  local url
  url=$(admin_url)
  for _ in $(seq 1 60); do
    if curl -fsS --max-time 2 "$url" >/dev/null 2>&1; then
      restore_committed=true
      echo "restored $(sed -n 's/^created=//p' "$directory/MANIFEST") backup; previous state kept in $restore_aside"
      return 0
    fi
    sleep 1
  done
  die "$service did not become ready after the restore; rolled back to previous state from $restore_aside"
}

case ${1:-} in
  create) shift; create "$@" ;;
  prune) shift; prune_command "$@" ;;
  list) list_archives ;;
  verify) shift; verify "$@" ;;
  restore) shift; restore "$@" ;;
  -h|--help|help) usage ;;
  *) usage 2 ;;
esac
