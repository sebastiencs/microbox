#!/usr/bin/env bash
set -euo pipefail

# Build virglrenderer 1.3.0 with AMD DRM native-context enabled (-Ddrm-renderers=amdgpu-experimental),
# required for zero-copy AMD GPU passthrough in microbox (--gpu).
# Usage: ./scripts/build-virglrenderer-drm.sh [build-dir]

REPO_URL="${VIRGLRENDERER_REPO:-https://gitlab.freedesktop.org/virgl/virglrenderer.git}"
TAG="${VIRGLRENDERER_TAG:-virglrenderer-1.3.0}"
BUILD_DIR="${1:-${TMPDIR:-/tmp}/virglrenderer-drm}"
PREFIX="${PREFIX:-/usr/local}"

for tool in git meson ninja gcc pkg-config; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "error: missing required build tool '${tool}'" >&2
        echo "hint (Fedora): sudo dnf install git meson ninja-build gcc pkgconf-pkg-config libdrm-devel libepoxy-devel vulkan-headers" >&2
        exit 1
    fi
done

if [[ -d "${BUILD_DIR}/.git" ]]; then
    echo "Using existing clone at ${BUILD_DIR}"
else
    echo "Shallow-cloning ${REPO_URL} (${TAG}) into ${BUILD_DIR}..."
    git clone --depth 1 --branch "${TAG}" "${REPO_URL}" "${BUILD_DIR}"
fi

if [[ -d "${BUILD_DIR}/build" ]]; then
    meson setup --reconfigure "${BUILD_DIR}/build" "${BUILD_DIR}" \
        --prefix="${PREFIX}" \
        -Ddrm-renderers=amdgpu-experimental \
        -Dvenus=true \
        -Dtests=false
else
    meson setup "${BUILD_DIR}/build" "${BUILD_DIR}" \
        --prefix="${PREFIX}" \
        -Ddrm-renderers=amdgpu-experimental \
        -Dvenus=true \
        -Dtests=false
fi

ninja -C "${BUILD_DIR}/build"

cat <<EOF

virglrenderer (${TAG}) with amdgpu-experimental DRM native-context built in:
  ${BUILD_DIR}/build/src

Test without installing:
  LD_LIBRARY_PATH="${BUILD_DIR}/build/src" ./target/release/microbox run gui --wayland --gpu -- vkcube --wsi wayland

Or install into ${PREFIX}:
  sudo ninja -C "${BUILD_DIR}/build" install
  sudo ldconfig
EOF
