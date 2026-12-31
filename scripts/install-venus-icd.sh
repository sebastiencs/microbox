#!/usr/bin/env bash
set -euo pipefail

# Install a side-by-side Venus Vulkan ICD bundle into
# ~/.local/share/microbox/venus-icd/ for hosts whose Mesa package omits
# virtio_icd (such as Fedora Aurora's mesa-aurora-vulkan-drivers).
#
# By default on Fedora/Aurora (when dnf, rpm2cpio, cpio, and python3 are
# available), extracts libvulkan_virtio.so and virtio_icd.<arch>.json from
# Fedora's mesa-vulkan-drivers RPM with zero sudo and no compilation.
# Falls back to building Mesa's virtio Vulkan driver from source when
# --from-source is passed or RPM tools are unavailable.
#
# Usage: ./scripts/install-venus-icd.sh [--from-source]

FROM_SOURCE=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --from-source)
            FROM_SOURCE=true
            shift
            ;;
        -h|--help)
            cat <<EOF
Usage: $0 [--from-source]

Install a side-by-side Venus Vulkan ICD bundle into:
  \${INSTALL_DIR:-\${XDG_DATA_HOME:-\$HOME/.local/share}/microbox/venus-icd}

Options:
  --from-source   Build Mesa's virtio Vulkan driver from source instead of
                  extracting from Fedora's mesa-vulkan-drivers RPM
  -h, --help      Show this help message

Environment variables:
  INSTALL_DIR     Destination bundle directory
  MESA_REPO       Mesa git URL (default: https://gitlab.freedesktop.org/mesa/mesa.git)
  MESA_TAG        Mesa git tag/branch (default: mesa-26.3.3)
  BUILD_DIR       Source build directory (default: \${TMPDIR:-/tmp}/microbox-venus-icd-build)
EOF
            exit 0
            ;;
        *)
            echo "error: unknown option '$1'" >&2
            echo "usage: $0 [--from-source]" >&2
            exit 1
            ;;
    esac
done

INSTALL_DIR="${INSTALL_DIR:-${XDG_DATA_HOME:-${HOME}/.local/share}/microbox/venus-icd}"
INSTALL_DIR="${INSTALL_DIR%/}"
if [[ -z "${INSTALL_DIR}" ]]; then
    echo "error: INSTALL_DIR must not be empty or '/'" >&2
    exit 1
fi

MESA_REPO="${MESA_REPO:-https://gitlab.freedesktop.org/mesa/mesa.git}"
MESA_TAG="${MESA_TAG:-mesa-26.3.3}"
BUILD_DIR="${BUILD_DIR:-${TMPDIR:-/tmp}/microbox-venus-icd-build}"

ARCH="$(uname -m)"
ICD_FILE="virtio_icd.${ARCH}.json"

WORK_TMP=""
STAGING="${INSTALL_DIR}.new"
OLD_DIR="${INSTALL_DIR}.old"

cleanup() {
    if [[ -n "${WORK_TMP}" && -e "${WORK_TMP}" ]]; then
        rm -rf "${WORK_TMP}"
    fi
    if [[ -e "${STAGING}" ]]; then
        rm -rf "${STAGING}"
    fi
}
trap cleanup EXIT

mkdir -p "$(dirname "${INSTALL_DIR}")"
rm -rf "${STAGING}" "${OLD_DIR}"
mkdir -p "${STAGING}"

USE_RPM=false
if [[ "${FROM_SOURCE}" == "false" ]] \
    && command -v dnf >/dev/null 2>&1 \
    && command -v rpm2cpio >/dev/null 2>&1 \
    && command -v cpio >/dev/null 2>&1 \
    && command -v python3 >/dev/null 2>&1; then
    USE_RPM=true
fi

WORK_TMP="$(mktemp -d)"

if [[ "${USE_RPM}" == "true" ]]; then
    echo "Downloading mesa-vulkan-drivers.${ARCH} via dnf (no sudo)..."
    (
        cd "${WORK_TMP}"
        dnf download --setopt=skip_if_unavailable=True "mesa-vulkan-drivers.${ARCH}"
    )

    shopt -s nullglob
    rpms=("${WORK_TMP}/mesa-vulkan-drivers-"*".${ARCH}.rpm")
    shopt -u nullglob
    if [[ ${#rpms[@]} -eq 0 ]]; then
        echo "error: no mesa-vulkan-drivers-*.${ARCH}.rpm downloaded in ${WORK_TMP}" >&2
        exit 1
    elif [[ ${#rpms[@]} -ne 1 ]]; then
        echo "error: expected 1 mesa-vulkan-drivers RPM for ${ARCH}, found ${#rpms[@]}" >&2
        exit 1
    fi

    echo "Extracting libvulkan_virtio.so and ${ICD_FILE} from $(basename "${rpms[0]}")..."
    (
        cd "${WORK_TMP}"
        rpm2cpio "${rpms[0]}" | cpio -idm --quiet \
            "./usr/lib64/libvulkan_virtio.so" \
            "./usr/share/vulkan/icd.d/${ICD_FILE}"
    )

    SRC_LIB="${WORK_TMP}/usr/lib64/libvulkan_virtio.so"
    SRC_ICD="${WORK_TMP}/usr/share/vulkan/icd.d/${ICD_FILE}"
else
    for tool in git meson ninja gcc g++ pkg-config python3; do
        if ! command -v "${tool}" >/dev/null 2>&1; then
            echo "error: missing required build tool '${tool}'" >&2
            echo "hint (Fedora): sudo dnf install git meson ninja-build gcc gcc-c++ pkgconf-pkg-config python3 libdrm-devel wayland-devel wayland-protocols-devel vulkan-headers python3-mako python3-pyyaml glslang" >&2
            exit 1
        fi
    done

    mkdir -p "${BUILD_DIR}"
    MESA_SRC="${BUILD_DIR}/mesa"
    if [[ -d "${MESA_SRC}/.git" ]]; then
        echo "Using existing mesa clone at ${MESA_SRC}"
    else
        rm -rf "${MESA_SRC}"
        echo "Shallow-cloning ${MESA_REPO} (${MESA_TAG}) into ${MESA_SRC}..."
        git clone --depth 1 --branch "${MESA_TAG}" "${MESA_REPO}" "${MESA_SRC}"
    fi

    if [[ -f "${MESA_SRC}/build/build.ninja" ]]; then
        meson setup --reconfigure "${MESA_SRC}/build" "${MESA_SRC}" \
            --prefix=/ \
            --libdir=lib64 \
            -Dplatforms=wayland \
            -Dgallium-drivers= \
            -Dvulkan-drivers=virtio \
            -Dglx=disabled \
            -Dglvnd=disabled \
            -Dllvm=disabled \
            -Dbuildtype=release
    else
        rm -rf "${MESA_SRC}/build"
        meson setup "${MESA_SRC}/build" "${MESA_SRC}" \
            --prefix=/ \
            --libdir=lib64 \
            -Dplatforms=wayland \
            -Dgallium-drivers= \
            -Dvulkan-drivers=virtio \
            -Dglx=disabled \
            -Dglvnd=disabled \
            -Dllvm=disabled \
            -Dbuildtype=release
    fi

    MESA_DESTDIR="${WORK_TMP}/mesa-destdir"
    DESTDIR="${MESA_DESTDIR}" ninja -C "${MESA_SRC}/build" install

    SRC_LIB="${MESA_DESTDIR}/lib64/libvulkan_virtio.so"
    SRC_ICD="${MESA_DESTDIR}/share/vulkan/icd.d/${ICD_FILE}"
fi

if [[ ! -f "${SRC_LIB}" ]]; then
    echo "error: libvulkan_virtio.so not found at ${SRC_LIB}" >&2
    exit 1
fi
if [[ ! -f "${SRC_ICD}" ]]; then
    echo "error: ${ICD_FILE} not found at ${SRC_ICD}" >&2
    exit 1
fi

install -m 0755 "${SRC_LIB}" "${STAGING}/libvulkan_virtio.so"

python3 - "${SRC_ICD}" "${STAGING}/virtio_icd.guest.json" <<'PY'
import json
from pathlib import Path
import sys

src_path, dst_path = Path(sys.argv[1]), Path(sys.argv[2])
data = json.loads(src_path.read_text())
if "ICD" not in data or not isinstance(data["ICD"], dict):
    sys.exit(f"error: unexpected Vulkan ICD structure in {src_path}")
data["ICD"]["library_path"] = "/opt/venus-icd/libvulkan_virtio.so"
dst_path.write_text(json.dumps(data, indent=4) + "\n")
PY

if [[ -e "${INSTALL_DIR}" || -L "${INSTALL_DIR}" ]]; then
    mv "${INSTALL_DIR}" "${OLD_DIR}"
fi
mv "${STAGING}" "${INSTALL_DIR}"
rm -rf "${OLD_DIR}"

if command -v ldd >/dev/null 2>&1; then
    ldd_out="$(ldd "${INSTALL_DIR}/libvulkan_virtio.so" 2>&1 || true)"
    if grep -qF "=> not found" <<<"${ldd_out}"; then
        echo "error: ${INSTALL_DIR}/libvulkan_virtio.so has missing shared libraries:" >&2
        grep -F "=> not found" <<<"${ldd_out}" >&2
        exit 1
    fi
fi

cat <<EOF

venus-icd bundle installed into:
  ${INSTALL_DIR}

Next steps:
  1. Verify bundle health:
       microbox doctor
  2. Run a Venus GPU-accelerated app:
       microbox run firefox
EOF
