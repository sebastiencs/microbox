#!/usr/bin/env bash
set -euo pipefail

# Build libkrunfw ABI 6 (libkrunfw.so.6) required by libkrun 2.0.0.
# Usage: ./scripts/build-libkrunfw6.sh [build-dir]

REPO_URL="${LIBKRUNFW_REPO:-https://github.com/containers/libkrunfw.git}"
BUILD_DIR="${1:-${TMPDIR:-/tmp}/libkrunfw-build}"
PREFIX="${PREFIX:-/usr/local}"
JOBS="${JOBS:-$(nproc)}"

for tool in git make gcc bc flex bison python3; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "error: missing required build tool '${tool}'" >&2
        echo "hint (Fedora): sudo dnf install git make gcc bc flex bison python3 python3-pyelftools elfutils-libelf-devel openssl-devel" >&2
        exit 1
    fi
done

if [[ -d "${BUILD_DIR}/.git" ]]; then
    echo "Using existing clone at ${BUILD_DIR}"
else
    echo "Shallow-cloning ${REPO_URL} into ${BUILD_DIR}..."
    git clone --depth 1 "${REPO_URL}" "${BUILD_DIR}"
fi

if ! grep -Eq 'ABI_VERSION\s*[:?]?=\s*6|LIBKRUNFW_VERSION\s*[:?]?=\s*6' "${BUILD_DIR}/Makefile"; then
    echo "warning: could not confirm ABI 6 in ${BUILD_DIR}/Makefile; verify produced .so version" >&2
fi

echo "Building libkrunfw with ${JOBS} jobs..."
make -C "${BUILD_DIR}" -j"${JOBS}"

if ! find "${BUILD_DIR}" -maxdepth 2 -name 'libkrunfw.so.6*' | grep -q .; then
    echo "error: build finished but libkrunfw.so.6* was not found in ${BUILD_DIR}" >&2
    exit 1
fi

cat <<EOF

libkrunfw ABI 6 built successfully in: ${BUILD_DIR}

Install instructions:
  sudo make -C "${BUILD_DIR}" PREFIX="${PREFIX}" install
  sudo ldconfig

If your distro's dynamic linker does not search ${PREFIX}/lib64 or ${PREFIX}/lib by default:
  echo "${PREFIX}/lib64" | sudo tee /etc/ld.so.conf.d/libkrunfw.conf
  echo "${PREFIX}/lib" | sudo tee -a /etc/ld.so.conf.d/libkrunfw.conf
  sudo ldconfig

Verify:
  ldconfig -p | grep libkrunfw.so.6
EOF
