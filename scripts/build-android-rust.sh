#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output_dir="${1:-$repo_root/app/android/app/build/generated/jniLibs}"
cargo="${CARGO:-$HOME/.cargo/bin/cargo}"
rustup="${RUSTUP:-$HOME/.cargo/bin/rustup}"
cargo_target_dir="${CARGO_TARGET_DIR:-$repo_root/rust/target}"
android_home="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
ndk_root="${ANDROID_NDK_ROOT:-${ANDROID_NDK_HOME:-$android_home/ndk/27.2.12479018}}"
if [[ ! -d "$ndk_root" && -d "$android_home/ndk" ]]; then
    latest_ndk="$(find "$android_home/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
    if [[ -n "$latest_ndk" ]]; then
        ndk_root="$latest_ndk"
    fi
fi

if [[ ! -x "$cargo" ]]; then
    cargo="$(command -v cargo)"
fi
if [[ ! -x "$rustup" ]]; then
    rustup="$(command -v rustup)"
fi
if [[ ! -d "$ndk_root" ]]; then
    printf 'Android NDK not found at %s\n' "$ndk_root" >&2
    exit 1
fi

host_tag="linux-x86_64"
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64|Darwin-x86_64) host_tag="darwin-x86_64" ;;
esac
toolchain="$ndk_root/toolchains/llvm/prebuilt/$host_tag"
if [[ ! -d "$toolchain" ]]; then
    printf 'Android NDK toolchain not found at %s\n' "$toolchain" >&2
    exit 1
fi

targets=(
    "aarch64-linux-android:arm64-v8a:aarch64-linux-android26-clang"
    "armv7-linux-androideabi:armeabi-v7a:armv7a-linux-androideabi26-clang"
    "x86_64-linux-android:x86_64:x86_64-linux-android26-clang"
)

installed="$("$rustup" target list --installed)"
for item in "${targets[@]}"; do
    IFS=: read -r target _abi _linker <<<"$item"
    if ! grep -qx "$target" <<<"$installed"; then
        "$rustup" target add "$target"
    fi
done

mkdir -p "$output_dir"
for item in "${targets[@]}"; do
    IFS=: read -r target abi linker <<<"$item"
    linker_path="$toolchain/bin/$linker"
    if [[ ! -x "$linker_path" ]]; then
        printf 'Android linker not found at %s\n' "$linker_path" >&2
        exit 1
    fi
    linker_var="CARGO_TARGET_$(tr '[:lower:]-' '[:upper:]_' <<<"$target")_LINKER"
    rustflags_var="CARGO_TARGET_$(tr '[:lower:]-' '[:upper:]_' <<<"$target")_RUSTFLAGS"
    target_var="$(tr '-' '_' <<<"$target")"
    env "$linker_var=$linker_path" \
        "$rustflags_var=-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384" \
        "CARGO_TARGET_DIR=$cargo_target_dir" \
        "CC_$target_var=$linker_path" \
        "CXX_$target_var=$toolchain/bin/${linker}++" \
        "AR_$target_var=$toolchain/bin/llvm-ar" \
        "RANLIB_$target_var=$toolchain/bin/llvm-ranlib" \
        "$cargo" build \
        --manifest-path "$repo_root/rust/Cargo.toml" \
        --package porta-android \
        --target "$target" \
        --release \
        --locked
    library="$output_dir/$abi/libporta_android.so"
    mkdir -p "$output_dir/$abi"
    cp "$cargo_target_dir/$target/release/libporta_android.so" "$library"
    if ! load_segments="$("$toolchain/bin/llvm-readelf" -lW "$library" | awk '$1 == "LOAD"')"; then
        printf 'Could not inspect Android library ELF LOAD segments: %s\n' "$library" >&2
        exit 1
    fi
    load_segment_count=0
    while IFS= read -r segment; do
        [[ -n "$segment" ]] || continue
        load_segment_count=$((load_segment_count + 1))
        read -r -a fields <<<"$segment"
        alignment="${fields[${#fields[@]} - 1]}"
        if [[ ! "$alignment" =~ ^0x[0-9a-fA-F]+$ ]] || ((alignment < 0x4000)); then
            printf 'Android library LOAD segment is not 16 KB aligned: %s\n' "$library" >&2
            exit 1
        fi
    done <<<"$load_segments"
    if ((load_segment_count == 0)); then
        printf 'Android library has no ELF LOAD segments: %s\n' "$library" >&2
        exit 1
    fi
done
