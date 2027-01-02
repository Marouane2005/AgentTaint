#!/usr/bin/env bash
# Prepares everything a microVM is made of: Firecracker, a guest kernel, a small
# read-only system, the static guest programs, and the machine file that names
# them. What is downloaded is pinned by its SHA-256. Needs neither root nor KVM.
#
#   scripts/microvm-parts.sh [FOLDER]     # target/microvm unless given
#
# Needs curl, mksquashfs 4.6 or later (squashfs-tools) and Rust with the target
# x86_64-unknown-linux-musl. Run again, it downloads only what is missing or
# changed.
set -euo pipefail
export LC_ALL=C TZ=UTC
unset SOURCE_DATE_EPOCH # mksquashfs refuses it next to -mkfs-time

root=$(realpath "$(dirname "${BASH_SOURCE[0]}")/..")
target_dir=$(realpath -m "${CARGO_TARGET_DIR:-$root/target}")
out=$(realpath -m "${1:-$target_dir/microvm}")
fail() {
  echo "microvm-parts: $*" >&2
  exit 1
}
[[ $(uname -sm) == "Linux x86_64" ]] || fail "microVMs need Linux on x86-64"
for tool in curl mksquashfs cargo readelf; do
  command -v "$tool" >/dev/null || fail "$tool is missing"
done

firecracker='firecracker-v1.19.0-x86_64'
# From Firecracker's own CI. The kernels of its older builds lack Landlock.
kernel=vmlinux-6.18.65
system=ubuntu-base-24.04.5-base-amd64.tar.gz

downloads=$out/downloads
mkdir -p "$downloads" "$out/guest"

# fetch SHA256 URL
fetch() {
  local file=$downloads/${2##*/}
  if ! sha256sum --check --status <<<"$1  $file" 2>/dev/null; then
    curl --fail --silent --show-error --location --retry 3 --output "$file" "$2"
    sha256sum --check --quiet <<<"$1  $file" || {
      rm "$file"
      fail "$2 is not what it was; nothing was made from it"
    }
  fi
  echo "verified ${file##*/}"
}
fetch 400ed33374acad0ab938d0462bfcc4b86a972ea0ae36c8caaab2cf9dc9df5d4a \
  "https://github.com/firecracker-microvm/firecracker/releases/download/v1.19.0/$firecracker.tgz"
fetch bb7efee17a28f5b360fc7e60f25e5cc74b0cf12106e6aee05e9b6193b9028569 \
  "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20261223-b7cee793f541-0/x86_64/$kernel"
fetch e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86 \
  "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/$system"

tar -xzOf "$downloads/$firecracker.tgz" "release-v1.19.0-x86_64/$firecracker" >"$out/firecracker"
chmod 755 "$out/firecracker"
cp "$downloads/$kernel" "$out/vmlinux"

# Straight from the archive, so owners and times are those in it. The root folder
# is not in there.
gzip -dc "$downloads/$system" |
  mksquashfs - "$out/system.squashfs" -tar -noappend -quiet -no-progress \
    -mkfs-time 0 -root-time 0 -root-mode 755 -root-uid 0 -root-gid 0

musl=x86_64-unknown-linux-musl
(cd "$root" && CARGO_TARGET_DIR=$target_dir cargo build --release --locked --target $musl \
  -p agent-os-sandbox-microvm -p agent-os-sandbox-process \
  --bin agenttaint-microvm-guest --bin agenttaint-sandbox)
for program in agenttaint-microvm-guest agenttaint-sandbox; do
  cp "$target_dir/$musl/release/$program" "$out/guest/"
  # A program that asks for a loader cannot be the first one of a machine.
  headers=$(readelf --program-headers "$out/guest/$program")
  if [[ $headers == *INTERP* ]]; then
    fail "$program is not linked statically"
  fi
done

cat >"$out/machine.json" <<'JSON'
{
  "monitor": {"firecracker": "firecracker"},
  "kernel": "vmlinux",
  "system": "system.squashfs",
  "guest": "guest",
  "patience_ms": 60000
}
JSON
(cd "$out" && sha256sum firecracker vmlinux system.squashfs guest/*)
echo "AGENTTAINT_MICROVM=$out/machine.json"
