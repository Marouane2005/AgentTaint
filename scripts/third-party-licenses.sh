#!/bin/sh
# Prints the notices of everything the programs for TARGET are built from. Run
# it from the repository, after cargo has fetched the crates.
#
#   scripts/third-party-licenses.sh TARGET
set -eu

registry=${CARGO_HOME:-$HOME/.cargo}/registry/src
crates=$(cargo tree --locked --workspace --edges normal --prefix none --target "$1" \
  --format '{p}|{l}')

echo "The AgentTaint programs contain the software below, each under its own licence."

# Crates of this repository are the ones with a path.
printf '%s\n' "$crates" | sed 's/ (\*)$//; s/ (proc-macro)//' | grep -v -e '^|*$' -e '(/' | LC_ALL=C sort -u |
  while IFS='|' read -r package licence; do
    name=${package% v*}
    version=${package##* v}
    printf '\n\n======== %s %s (%s)\n' "$name" "$version" "$licence"
    found=
    for file in "$registry"/*/"$name-$version"/*; do
      [ -f "$file" ] || continue
      case $(basename "$file" | tr '[:upper:]' '[:lower:]') in
        licen[cs]e* | copying* | notice* | copyright* | unlicense*)
          printf '\n---- %s\n\n' "$(basename "$file")"
          cat "$file"
          found=1
          ;;
      esac
    done
    [ -n "$found" ] || printf '\nThe crate has no licence file: https://crates.io/crates/%s/%s\n' \
      "$name" "$version"
  done

rust=$(rustc --print sysroot)/share/doc/rust
printf '\n\n======== Rust standard library (MIT OR Apache-2.0)\n'
for file in "$rust/COPYRIGHT" "$rust/LICENSE-MIT"; do
  printf '\n---- %s\n\n' "$(basename "$file")"
  cat "$file"
done

case $1 in
  *-musl)
    cat <<'EOF'


======== musl libc (MIT)

Copyright © 2005-2020 Rich Felker, et al.

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
EOF
    ;;
esac
