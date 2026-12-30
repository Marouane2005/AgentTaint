# Releasing

`scripts/release.sh` builds a release and publishes nothing. `scripts/test-release.sh` then installs and uses the result.

```sh
rustup toolchain install 1.85.1 --profile minimal \
  --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl
scripts/release.sh --sign release@example.com \
  x86_64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-musl
scripts/test-release.sh
TARGET=aarch64-unknown-linux-musl RUNNER=qemu-aarch64-static scripts/test-release.sh
# Ubuntu 26.04 names the emulator qemu-aarch64.
```

It needs Rust 1.85.1 from [rustup](https://rustup.rs), `clang`, `uv`, `npm`, and for the host's own target a C compiler. For the musl targets it fetches a C compiler itself: zig 0.14.1, by its checksum. There must be no uncommitted changes, and `dist/` must not exist; `--out` names another folder.

| File | Contents |
|---|---|
| `agenttaint-VERSION-TARGET.tar.gz` | All programs in `bin/`, the policy packs, `quickstart.sh`, README, licence and the notices of everything linked in |
| `agenttaint_sdk-VERSION-py3-none-manylinux….whl` | The Python SDK with the static programs it starts, one for each musl target |
| `agenttaint_sdk-VERSION-py3-none-any.whl`, `agenttaint_sdk-VERSION.tar.gz` | The Python SDK alone |
| `agenttaint-sdk-VERSION.tgz` | The TypeScript SDK |
| `agenttaint-sdk-go-VERSION.tar.gz` | The Go module |
| `SHA256SUMS`, `SHA256SUMS.asc` | Checksums of all of them, and their signature with `--sign` |

The programs for `*-linux-musl` are static and run on any distribution. Those for `x86_64-unknown-linux-gnu` need a glibc at least as new as the one they were built with. `agenttaint-sandbox-ebpf` works on x86-64 only; the ARM64 one refuses to run anything.

## Signing

`--sign KEY` signs `SHA256SUMS` with a key in your GnuPG keyring; the checksums cover the rest. Without it the release is not signed, and there is no `SHA256SUMS.asc`. The project has no release key yet: whoever publishes the first release creates one, keeps the private half out of the repository, and publishes the fingerprint somewhere other than next to the files.

To check a download:

```sh
gpg --verify SHA256SUMS.asc SHA256SUMS    # by the key whose fingerprint you know
sha256sum --check --ignore-missing SHA256SUMS
```

## Reproducibility

Checked for 0.1.0 with all three targets: two builds of one commit, in checkouts and target folders with different paths, gave the same `SHA256SUMS`, so every file in the table was the same byte for byte. To repeat it, run the script in two checkouts and compare that file.

Both builds ran on one machine with the same tools. What else has to be the same:

- **Programs:** Rust 1.85.1 from rustup, which the script insists on. For `x86_64-unknown-linux-gnu` also the C compiler, the linker and the glibc of the machine. For `agenttaint-sandbox-ebpf` on x86-64 also `clang`; it was 19.1.7.
- **Python packages:** nothing else. The script pins the build backend.
- **TypeScript package:** `npm`, which writes the archive. `package-lock.json` pins the compiler.
- **All archives:** `gzip`. The times in them are those of the commit.

A build on a second machine has not been compared yet. `SHA256SUMS.asc` differs every time, because a signature contains the time.

## Container image

`docker build -t agenttaint:VERSION .` builds the image; both base images are named by digest. It is not part of `SHA256SUMS`: layers contain times, so two builds differ. To move to newer base images, change the digests in the `Dockerfile` and the Rust version with them.

## A new version

The version is in `Cargo.toml`, `sdks/python/pyproject.toml`, `sdks/typescript/package.json`, and the image's tag in `compose.yaml`.
