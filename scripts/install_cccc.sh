#!/bin/bash
# Installs the pinned cccc release (https://github.com/moznion/cccc) into
# ~/.local/bin. cccc measures the cognitive and cyclomatic complexity of each
# Go and C function; `make complexity`, lefthook and CI run it with the limits
# in cccc.toml.
set -euo pipefail

# Pinned: a new release may score the same code differently, which would fail
# the check on code a change did not touch. Bump the version and the digests
# together, with `cccc .` clean.
CCCC_VERSION="v1.10.3"

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)
        target="x86_64-unknown-linux-musl"
        sha256="97b2ff9b1233639478e839bbb3c6149a0d50b29c4514ee32c4efac8e5073154b"
        ;;
    Linux-aarch64)
        target="aarch64-unknown-linux-musl"
        sha256="cabfcb03e61482312f4d8ab5de553e258ec898ed44efcc121e1b9f6e5514d255"
        ;;
    *)
        echo "install_cccc: no pinned cccc build for $(uname -s) $(uname -m)" >&2
        exit 1
        ;;
esac

archive="cccc-${CCCC_VERSION}-${target}.tar.gz"
url="https://github.com/moznion/cccc/releases/download/${CCCC_VERSION}/${archive}"
dest="${HOME}/.local/bin"

if [ "$("${dest}/cccc" --version 2>/dev/null)" = "cccc ${CCCC_VERSION#v}" ]; then
    echo "cccc ${CCCC_VERSION} is already installed in ${dest}"
    exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

curl -fsSL --retry 3 -o "${tmp}/${archive}" "${url}"
echo "${sha256}  ${tmp}/${archive}" | sha256sum --check --quiet -
tar -xzf "${tmp}/${archive}" -C "${tmp}" cccc
mkdir -p "${dest}"
install -m 0755 "${tmp}/cccc" "${dest}/cccc"
echo "installed cccc ${CCCC_VERSION} in ${dest}"
