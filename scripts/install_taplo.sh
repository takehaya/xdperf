#!/bin/bash
set -euo pipefail

# Keep TOML checks consistent between local hooks and CI. Update both archive
# digests with the version and check the root TOML files before upgrading.
TAPLO_VERSION="0.10.0"

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)
        archive="taplo-linux-x86_64.gz"
        sha256="8fe196b894ccf9072f98d4e1013a180306e17d244830b03986ee5e8eabeb6156"
        ;;
    Linux-aarch64)
        archive="taplo-linux-aarch64.gz"
        sha256="033681d01eec8376c3fd38fa3703c79316f5e14bb013d859943b60a07bccdcc3"
        ;;
    *)
        echo "install_taplo: no pinned taplo build for $(uname -s) $(uname -m)" >&2
        exit 1
        ;;
esac

url="https://github.com/tamasfe/taplo/releases/download/${TAPLO_VERSION}/${archive}"
dest="${HOME}/.local/bin"

if [ "$("${dest}/taplo" --version 2>/dev/null)" = "taplo ${TAPLO_VERSION}" ]; then
    echo "taplo ${TAPLO_VERSION} is already installed in ${dest}"
else
    tmp="$(mktemp -d)"
    trap 'rm -rf "${tmp}"' EXIT

    curl -fsSL --retry 3 -o "${tmp}/${archive}" "${url}"
    echo "${sha256}  ${tmp}/${archive}" | sha256sum --check --quiet -
    gzip -dc "${tmp}/${archive}" > "${tmp}/taplo"
    mkdir -p "${dest}"
    install -m 0755 "${tmp}/taplo" "${dest}/taplo"
    echo "installed taplo ${TAPLO_VERSION} in ${dest}"
fi

# Lefthook runs taplo from PATH, which may select a different installation.
found=$(taplo --version 2>/dev/null) || found=""
if [ "${found}" != "taplo ${TAPLO_VERSION}" ]; then
    binary=$(command -v taplo || true)
    echo "Expected taplo ${TAPLO_VERSION}. Found ${binary:-no taplo on PATH} (${found:-version unknown})." >&2
    echo "Put ${dest} first on PATH." >&2
    exit 1
fi
