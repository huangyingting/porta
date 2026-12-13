#!/bin/sh
set -eu

source_certificate=${1:?usage: sync-cert.sh SOURCE_CERTIFICATE SOURCE_KEY DESTINATION_DIRECTORY}
source_key=${2:?usage: sync-cert.sh SOURCE_CERTIFICATE SOURCE_KEY DESTINATION_DIRECTORY}
destination_directory=${3:?usage: sync-cert.sh SOURCE_CERTIFICATE SOURCE_KEY DESTINATION_DIRECTORY}
# Optional group allowed to read the private key, such as the unprivileged
# service user's group.
key_group=${4:-}

if [ -n "$key_group" ]; then
	install -d -m 0750 "$destination_directory"
	chgrp "$key_group" "$destination_directory"
	dir_mode=0750
	key_mode=0640
else
	install -d -m 0700 "$destination_directory"
	dir_mode=0700
	key_mode=0600
fi
# Applies the directory and key's group and mode, also to an unchanged pair after upgrades.
publish_dir_access() {
	if [ -n "$key_group" ]; then
		chgrp "$key_group" "$1"
	fi
	chmod "$dir_mode" "$1"
}
publish_key_access() {
	if [ -n "$key_group" ]; then
		chgrp "$key_group" "$1"
	fi
	chmod "$key_mode" "$1"
}
exec 9>"$destination_directory/.sync.lock"
flock 9
stage=$(mktemp -d "$destination_directory/.sync.XXXXXX")
generation=
old_generation=
link_staging=false
committed=false
cleanup() {
	status=$?
	trap - EXIT
	if [ "$committed" = false ]; then
		rm -f "$destination_directory/.current.new" \
			"$destination_directory/.server.crt.new" \
			"$destination_directory/.server.key.new"
		if [ "$link_staging" = true ]; then
			for name in server.crt server.key; do
				if [ -f "$stage/$name.old" ]; then
					mv -f "$stage/$name.old" "$destination_directory/$name" || {
						echo "certificate rollback failed; recovery files retained in $stage" >&2
						exit 1
					}
				else
					rm -f "$destination_directory/$name"
				fi
			done
			if [ -n "$old_generation" ]; then
				if ln -s "$old_generation" "$destination_directory/.current.rollback"; then
					mv -Tf "$destination_directory/.current.rollback" "$destination_directory/current" || true
				fi
			else
				rm -f "$destination_directory/current"
			fi
		fi
		if [ -n "$generation" ]; then
			live_gen=$(readlink "$destination_directory/current" 2>/dev/null || true)
			if [ "$live_gen" != "$generation" ]; then
				rm -rf "${destination_directory:?}/${generation:?}"
			fi
		fi
	fi
	rm -rf "$stage"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
install -m 0644 "$source_certificate" "$stage/server.crt"
install -m 0600 "$source_key" "$stage/server.key"
publish_key_access "$stage/server.key"

using_generations=false
if [ -L "$destination_directory/current" ] &&
	[ "$(readlink "$destination_directory/server.crt" 2>/dev/null || true)" = "current/server.crt" ] &&
	[ "$(readlink "$destination_directory/server.key" 2>/dev/null || true)" = "current/server.key" ]; then
	using_generations=true
fi

if [ "$using_generations" = true ] &&
	[ -f "$destination_directory/server.crt" ] &&
	[ -f "$destination_directory/server.key" ] &&
	cmp -s "$stage/server.crt" "$destination_directory/server.crt" &&
	cmp -s "$stage/server.key" "$destination_directory/server.key"; then
	active_gen=$(readlink "$destination_directory/current")
	publish_dir_access "$destination_directory/$active_gen"
	publish_key_access "$destination_directory/server.key"
	committed=true
	exit 0
fi

certificate_key=$(openssl x509 -in "$stage/server.crt" -pubkey -noout)
private_key=$(openssl pkey -in "$stage/server.key" -pubout)
if [ "$certificate_key" != "$private_key" ]; then
	echo "certificate and private key do not match" >&2
	exit 1
fi

gen_path=$(mktemp -d "$destination_directory/.gen.XXXXXX")
generation=$(basename "$gen_path")
publish_dir_access "$gen_path"
install -m 0644 "$stage/server.crt" "$gen_path/server.crt"
install -m 0600 "$stage/server.key" "$gen_path/server.key"
publish_key_access "$gen_path/server.key"

if [ -L "$destination_directory/current" ]; then
	old_generation=$(readlink "$destination_directory/current" 2>/dev/null || true)
fi

if [ "$using_generations" = true ]; then
	# Steady-state rotation: a single atomic rename swaps both server.crt and
	# server.key simultaneously, so a crash or SIGKILL can never split the pair.
	ln -s "$generation" "$destination_directory/.current.new"
	mv -Tf "$destination_directory/.current.new" "$destination_directory/current"
else
	for name in server.crt server.key; do
		if [ -f "$destination_directory/$name" ] && [ ! -L "$destination_directory/$name" ]; then
			cp -p "$destination_directory/$name" "$stage/$name.old"
		fi
	done
	link_staging=true
	ln -s "$generation" "$destination_directory/.current.new"
	mv -Tf "$destination_directory/.current.new" "$destination_directory/current"
	ln -s "current/server.crt" "$destination_directory/.server.crt.new"
	ln -s "current/server.key" "$destination_directory/.server.key.new"
	mv -Tf "$destination_directory/.server.crt.new" "$destination_directory/server.crt"
	mv -Tf "$destination_directory/.server.key.new" "$destination_directory/server.key"
fi
committed=true

# Prune superseded generation directories after the atomic pointer swap.
for entry in "$destination_directory"/.gen.*; do
	[ -d "$entry" ] || continue
	[ "$(basename "$entry")" = "$generation" ] && continue
	rm -rf "$entry"
done
