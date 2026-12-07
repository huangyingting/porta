#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/bump-version.sh [--skip-lock] [next|0.1.PATCH]

Updates VERSION and every versioned manifest/fallback across Rust, fuzz,
Flutter, Android, iOS, and macOS, then refreshes rust/Cargo.lock and
rust/fuzz/Cargo.lock (unless --skip-lock is passed).

With no version argument or "next", increments the current 0.1.PATCH by 1.
EOF
}

skip_lock=0
target_arg=""
while (($# > 0)); do
  case "$1" in
    --skip-lock)
      skip_lock=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      if [[ -n $target_arg ]]; then
        echo "unexpected extra argument: $1" >&2
        usage >&2
        exit 1
      fi
      target_arg=$1
      shift
      ;;
  esac
done

version_file=VERSION
if [[ ! -f $version_file ]]; then
  echo "run from the repository root (missing $version_file)" >&2
  exit 1
fi

current_version=$(<"$version_file")
current_version=${current_version//$'\n'/}
if [[ ! $current_version =~ ^0\.1\.(0|[1-9][0-9]{0,2})$ ]]; then
  echo "$version_file contains an invalid version: $current_version" >&2
  exit 1
fi
current_patch=$((10#${BASH_REMATCH[1]}))

if [[ -z $target_arg || $target_arg == "next" ]]; then
  new_patch=$((current_patch + 1))
  if ((new_patch > 999)); then
    echo "next patch exceeds 999: 0.1.$new_patch" >&2
    exit 1
  fi
  new_version="0.1.$new_patch"
else
  if [[ ! $target_arg =~ ^0\.1\.(0|[1-9][0-9]{0,2})$ ]]; then
    echo "target version must be 0.1.PATCH with PATCH between 0 and 999: $target_arg" >&2
    exit 1
  fi
  new_version=$target_arg
  new_patch=$((10#${BASH_REMATCH[1]}))
fi

if [[ $new_version == "$current_version" ]]; then
  echo "version is already $new_version" >&2
  exit 1
fi

python3 - "$current_version" "$current_patch" "$new_version" "$new_patch" <<'PY'
import pathlib
import re
import sys

cur_ver, cur_patch_s, new_ver, new_patch_s = sys.argv[1:5]
cur_patch = int(cur_patch_s)
new_patch = int(new_patch_s)
delta = max(1, new_patch - cur_patch)

def replace_exact(path_str: str, pattern: str, replacement, expected_count: int = 1) -> None:
    path = pathlib.Path(path_str)
    text = path.read_text(encoding="utf-8")
    updated, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
    if count != expected_count:
        raise SystemExit(
            f"{path_str}: expected {expected_count} match(es) for {pattern!r}, found {count}"
        )
    path.write_text(updated, encoding="utf-8")

pathlib.Path("VERSION").write_text(f"{new_ver}\n", encoding="utf-8")

# Workspace Cargo.toml ([workspace.package])
replace_exact(
    "rust/Cargo.toml",
    rf'(?s)(\[workspace\.package\][^\[]*?^version = "){re.escape(cur_ver)}(")',
    rf"\g<1>{new_ver}\2",
)

# Standalone fuzz workspace manifest
replace_exact(
    "rust/fuzz/Cargo.toml",
    rf'(?s)(\[package\][^\[]*?^version = "){re.escape(cur_ver)}(")',
    rf"\g<1>{new_ver}\2",
)

# Flutter pubspec.yaml (0.1.PATCH+BUILD)
def bump_pubspec(match: re.Match[str]) -> str:
    build = int(match.group(2)) + delta
    return f"{match.group(1)}{new_ver}+{build}"

replace_exact(
    "app/pubspec.yaml",
    rf"^(version:\s*){re.escape(cur_ver)}\+([0-9]+)$",
    bump_pubspec,
)

# Dart default/fallback version strings
replace_exact(
    "app/lib/models/porta_models.dart",
    rf"((?:this\.version = |fallback: )'){re.escape(cur_ver)}(')",
    rf"\g<1>{new_ver}\2",
    expected_count=2,
)

# Flutter test fixture version
replace_exact(
    "app/test/porta_app_test.dart",
    rf"(version:\s*'){re.escape(cur_ver)}(')",
    rf"\g<1>{new_ver}\2",
)

# Android fallback versionName
replace_exact(
    "app/android/app/src/main/java/dev/porta/android/MainActivity.kt",
    rf'(catch \(_: Exception\) \{{\n\s*"){re.escape(cur_ver)}(")',
    rf"\g<1>{new_ver}\2",
)

# iOS and macOS CFBundleShortVersionString fallbacks
for swift_file in (
    "app/ios/Runner/AppDelegate.swift",
    "app/macos/Runner/MainFlutterWindow.swift",
):
    replace_exact(
        swift_file,
        rf'(CFBundleShortVersionString"\) as\? String \?\? "){re.escape(cur_ver)}(")',
        rf"\g<1>{new_ver}\2",
    )
PY

if ((skip_lock == 0)); then
  cargo_bin=${CARGO:-cargo}
  if ! command -v "$cargo_bin" >/dev/null 2>&1 && [[ -x "${HOME}/.cargo/bin/cargo" ]]; then
    cargo_bin="${HOME}/.cargo/bin/cargo"
  fi
  "$cargo_bin" update --workspace --manifest-path rust/Cargo.toml
  "$cargo_bin" update --workspace --manifest-path rust/fuzz/Cargo.toml
fi

echo "bumped Porta version: $current_version -> $new_version"
