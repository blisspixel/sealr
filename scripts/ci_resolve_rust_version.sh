#!/usr/bin/env bash
# Resolve the repository Rust pin from rust-toolchain.toml into GITHUB_ENV.
# Workflows must call this after checkout and must not hard-code RUST_VERSION.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
toolchain_file="${root}/rust-toolchain.toml"

if [[ ! -f "${toolchain_file}" ]]; then
  echo "missing rust-toolchain.toml at ${toolchain_file}" >&2
  exit 1
fi

channel="$(
  sed -n 's/^channel = "\([^"]*\)"/\1/p' "${toolchain_file}" | head -n 1
)"

if [[ -z "${channel}" ]]; then
  echo "rust-toolchain.toml is missing a channel value" >&2
  exit 1
fi

if [[ ! "${channel}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-].*)?$ && ! "${channel}" =~ ^(stable|beta|nightly)(-.*)?$ ]]; then
  echo "unexpected rust-toolchain.toml channel: ${channel}" >&2
  exit 1
fi

if [[ -z "${GITHUB_ENV:-}" ]]; then
  echo "GITHUB_ENV is unset; refusing to resolve outside GitHub Actions" >&2
  exit 1
fi

echo "RUST_VERSION=${channel}" >>"${GITHUB_ENV}"
echo "Resolved RUST_VERSION=${channel} from rust-toolchain.toml"
