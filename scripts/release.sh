#!/usr/bin/env bash
# Builds everything a release consists of into a new folder: an archive of the
# programs for each target, the packages of the SDKs, and SHA256SUMS. Publishes
# nothing.
#
#   scripts/release.sh [--out FOLDER] [--sign GPG_KEY] [TARGET...]
#
# Without targets: this machine's own, and x86_64-unknown-linux-musl.
# aarch64-unknown-linux-musl works too. The programs for the musl targets are
# static, and Python wheels are built with them inside.
#
# docs/RELEASING.md says what it needs and which files come out the same twice.
set -euo pipefail
export LC_ALL=C TZ=UTC

rust=1.85.1
cd "$(dirname "${BASH_SOURCE[0]}")/.."
root=$PWD
fail() {
  echo "release: $*" >&2
  exit 1
}

out=$root/dist
key=
targets=()
while (($#)); do
  case $1 in
    --out) out=$(realpath -m "${2:?--out needs a folder}") && shift 2 ;;
    --sign) key=${2:?--sign needs a key} && shift 2 ;;
    -*) fail "unknown option $1" ;;
    *) targets+=("$1") && shift ;;
  esac
done

# Another build of the same version, such as a distribution's, makes other
# programs.
export RUSTUP_TOOLCHAIN=$rust
[[ $(rustc --version) == "rustc $rust (4eb161250 2025-03-15)" ]] ||
  fail "needs Rust $rust from rustup.rs; found $(rustc --version)"
host=$(rustc --print host-tuple)
((${#targets[@]})) || targets=("$host" x86_64-unknown-linux-musl)
[[ -z $(git status --porcelain) ]] || fail "there are uncommitted changes"
[[ ! -e $out ]] || fail "$out exists already"

SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)
target_dir=$(realpath -m "${CARGO_TARGET_DIR:-target}")
export CARGO_TARGET_DIR=$target_dir
mkdir -p "$target_dir"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/out" "$work/stage"

# A C compiler for musl, the same on every machine.
zig() {
  [[ -x $target_dir/zig/ziglang/zig ]] && return
  cat >"$work/zig.txt" <<'EOF'
ziglang==0.14.1 \
  --hash=sha256:6eb9d4d759b292c83810dbee2e9e8e3fbfbf01d864e6e9811bae711fd74e1c2f \
  --hash=sha256:7994b27f3cbfcedea43f9b7552e38b45857bdf0e9a45065474092dd74e7048cf
EOF
  uv pip install --quiet --require-hashes --target "$target_dir/zig" -r "$work/zig.txt"
}

# Folders that differ between machines would end up in the programs.
folders=("$root=/agenttaint" "$target_dir=/target" "${CARGO_HOME:-$HOME/.cargo}=/cargo")

build() {
  local target=$1 name=${1//-/_} folder flags=() cflags=()
  for folder in "${folders[@]}"; do
    flags+=("--remap-path-prefix=$folder")
    cflags+=("-ffile-prefix-map=$folder")
  done
  export "CFLAGS_$name=${cflags[*]}"
  if [[ $target == *-linux-musl ]]; then
    zig
    # Cargo names the target in Rust's way, which zig does not know.
    cat >"$target_dir/zig/$target-cc" <<EOF
#!/bin/sh
for a; do
  shift
  case \$a in --target=*) ;; *) set -- "\$@" "\$a" ;; esac
done
exec "$target_dir/zig/ziglang/zig" cc -target ${target%%-*}-linux-musl "\$@"
EOF
    chmod +x "$target_dir/zig/$target-cc"
    export "CC_$name=$target_dir/zig/$target-cc"
    export "CARGO_TARGET_${name^^}_LINKER=rust-lld"
  fi
  CARGO_ENCODED_RUSTFLAGS=$(IFS=$'\x1f' && echo "${flags[*]}") \
    CARGO_PROFILE_RELEASE_STRIP=symbols \
    cargo build --release --locked --workspace --bins --target "$target"
}

# The same files make the same archive, whoever packs them and when.
pack() {
  tar --sort=name --format=ustar --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 \
    --numeric-owner --mode=u=rwX,go=rX -C "$work/stage" -c "$1" | gzip -9n >"$work/out/$1.tar.gz"
}

wheel() {
  (cd sdks/python && uv build --quiet --out-dir "$work/out" \
    --build-constraints "$work/build.txt" "$@")
  rm -f "$work/out/.gitignore"
}
echo "hatchling==1.27.0" >"$work/build.txt"

mapfile -t programs < <(sed -n 's/^name = "\(agenttaint-.*\)"/\1/p' crates/*/Cargo.toml)
for target in "${targets[@]}"; do
  echo "release: $target"
  build "$target"
  name=agenttaint-$version-$target
  mkdir -p "$work/stage/$name/bin"
  for program in "${programs[@]}"; do
    file=$target_dir/$target/release/$program
    if [[ $target == *-musl ]] && readelf --program-headers "$file" | grep -q INTERP; then
      fail "$program is not static"
    fi
    install -m 755 "$file" "$work/stage/$name/bin/"
  done
  cp LICENSE README.md scripts/quickstart.sh "$work/stage/$name/"
  cp -r policies "$work/stage/$name/"
  scripts/third-party-licenses.sh "$target" >"$work/stage/$name/THIRD-PARTY-LICENSES"
  pack "$name"
  # A static program runs on every distribution, so the wheel may say so.
  case $target in
    x86_64-*-musl) tag=manylinux_2_17_x86_64.manylinux2014_x86_64.musllinux_1_1_x86_64 ;;
    aarch64-*-musl) tag=manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64 ;;
    *) continue ;;
  esac
  AGENTTAINT_PROGRAMS=$work/stage/$name AGENTTAINT_PLATFORM=$tag wheel --wheel
done

echo "release: SDKs"
wheel --sdist --wheel
(cd sdks/typescript && npm ci --silent && npm pack --silent --pack-destination "$work/out" >/dev/null)
mkdir "$work/stage/agenttaint-sdk-go-$version"
git archive HEAD:sdks/go | tar -x -C "$work/stage/agenttaint-sdk-go-$version"
pack "agenttaint-sdk-go-$version"

(cd "$work/out" && sha256sum -- * >"$work/SHA256SUMS")
mv "$work/SHA256SUMS" "$work/out/"
if [[ -n $key ]]; then
  gpg --local-user "$key" --armor --detach-sign "$work/out/SHA256SUMS"
fi
mkdir -p "$(dirname "$out")"
cp -r "$work/out" "$out"
cat "$out/SHA256SUMS"
