#!/usr/bin/env bash
set -euo pipefail

# Build a side-by-side amdgpu-virtio bundle (virglrenderer + patched Mesa) into
# ~/.local/share/microbox/amdgpu-virtio/ for zero-copy AMD DRM native-context
# OpenGL (radeonsi), Vulkan (radv), and VA-API hardware video decode/encode.
# Usage: ./scripts/build-amdgpu-virtio.sh [build-dir]

VIRGLRENDERER_REPO="${VIRGLRENDERER_REPO:-https://gitlab.freedesktop.org/virgl/virglrenderer.git}"
VIRGLRENDERER_TAG="${VIRGLRENDERER_TAG:-virglrenderer-1.3.0}"
MESA_REPO="${MESA_REPO:-https://gitlab.freedesktop.org/mesa/mesa.git}"
MESA_TAG="${MESA_TAG:-mesa-26.3.3}"
BUILD_DIR="${1:-${TMPDIR:-/tmp}/microbox-amdgpu-virtio-build}"
INSTALL_DIR="${INSTALL_DIR:-${XDG_DATA_HOME:-${HOME}/.local/share}/microbox/amdgpu-virtio}"
INSTALL_DIR="${INSTALL_DIR%/}"

if [[ -z "${INSTALL_DIR}" ]]; then
    echo "error: INSTALL_DIR must not be empty or '/'" >&2
    exit 1
fi

for tool in git meson ninja gcc g++ pkg-config python3 bison flex; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "error: missing required build tool '${tool}'" >&2
        echo "hint (Fedora): sudo dnf install git meson ninja-build gcc gcc-c++ pkgconf-pkg-config python3 bison flex libglvnd-devel libdrm-devel libepoxy-devel llvm-devel libva-devel wayland-devel wayland-protocols-devel vulkan-headers spirv-tools-devel python3-mako python3-pyyaml glslang" >&2
        exit 1
    fi
done

mkdir -p "${BUILD_DIR}" "$(dirname "${INSTALL_DIR}")"

STAGING="${INSTALL_DIR}.new"
rm -rf "${STAGING}" "${INSTALL_DIR}.old"
mkdir -p "${STAGING}/virglrenderer" "${STAGING}/mesa"

# --- 1. virglrenderer (host) ---
VIRGL_SRC="${BUILD_DIR}/virglrenderer"
if [[ -d "${VIRGL_SRC}/.git" ]]; then
    echo "Using existing virglrenderer clone at ${VIRGL_SRC}"
else
    rm -rf "${VIRGL_SRC}"
    echo "Shallow-cloning ${VIRGLRENDERER_REPO} (${VIRGLRENDERER_TAG}) into ${VIRGL_SRC}..."
    git clone --depth 1 --branch "${VIRGLRENDERER_TAG}" "${VIRGLRENDERER_REPO}" "${VIRGL_SRC}"
fi

if [[ -f "${VIRGL_SRC}/build/build.ninja" ]]; then
    meson setup --reconfigure "${VIRGL_SRC}/build" "${VIRGL_SRC}" \
        --prefix=/ \
        --libdir=lib64 \
        -Ddrm-renderers=amdgpu-experimental \
        -Dvenus=true \
        -Dtests=false
else
    rm -rf "${VIRGL_SRC}/build"
    meson setup "${VIRGL_SRC}/build" "${VIRGL_SRC}" \
        --prefix=/ \
        --libdir=lib64 \
        -Ddrm-renderers=amdgpu-experimental \
        -Dvenus=true \
        -Dtests=false
fi

DESTDIR="${STAGING}/virgl-tmp" ninja -C "${VIRGL_SRC}/build" install
shopt -s nullglob
virgl_libs=("${STAGING}/virgl-tmp/lib64/libvirglrenderer.so"*)
shopt -u nullglob
if [[ ${#virgl_libs[@]} -eq 0 ]]; then
    echo "error: libvirglrenderer.so* not found in ${STAGING}/virgl-tmp/lib64" >&2
    exit 1
fi
cp -a "${virgl_libs[@]}" "${STAGING}/virglrenderer/"
rm -rf "${STAGING}/virgl-tmp"

# --- 2. Mesa (guest) ---
MESA_SRC="${BUILD_DIR}/mesa"
if [[ -d "${MESA_SRC}/.git" ]]; then
    echo "Using existing mesa clone at ${MESA_SRC}"
else
    rm -rf "${MESA_SRC}"
    echo "Shallow-cloning ${MESA_REPO} (${MESA_TAG}) into ${MESA_SRC}..."
    git clone --depth 1 --branch "${MESA_TAG}" "${MESA_REPO}" "${MESA_SRC}"
fi

# Apply upstream Mesa MR !46503 fix idempotently so radeonsi registers modifier
# callbacks even when virtio-gpu reports kernel_has_modifiers == false.
python3 - "${MESA_SRC}/src/gallium/drivers/radeonsi/si_texture.c" <<'PY'
from pathlib import Path
import sys

p = Path(sys.argv[1])
src = p.read_text()
old = """   if (sscreen->info.kernel_has_modifiers) {
      sscreen->b.resource_create_with_modifiers = si_texture_create_with_modifiers;
      sscreen->b.query_dmabuf_modifiers = si_query_dmabuf_modifiers;
      sscreen->b.is_dmabuf_modifier_supported = si_is_dmabuf_modifier_supported;
      sscreen->b.get_dmabuf_modifier_planes = si_get_dmabuf_modifier_planes;
   }"""
new = """   sscreen->b.resource_create_with_modifiers = si_texture_create_with_modifiers;
   sscreen->b.query_dmabuf_modifiers = si_query_dmabuf_modifiers;
   sscreen->b.is_dmabuf_modifier_supported = si_is_dmabuf_modifier_supported;
   sscreen->b.get_dmabuf_modifier_planes = si_get_dmabuf_modifier_planes;"""
if old in src:
    p.write_text(src.replace(old, new, 1))
elif new not in src:
    sys.exit(f"error: expected modifier guard not found in {p}")
PY

MESA_OPTIONS_FILE="${MESA_SRC}/meson.options"
if [[ ! -f "${MESA_OPTIONS_FILE}" ]]; then
    MESA_OPTIONS_FILE="${MESA_SRC}/meson_options.txt"
fi
if [[ ! -f "${MESA_OPTIONS_FILE}" ]]; then
    echo "error: neither meson.options nor meson_options.txt found in ${MESA_SRC}" >&2
    exit 1
fi
if grep -qE "['\"]amd-options['\"]" "${MESA_OPTIONS_FILE}"; then
    MESA_VIRTIO_FLAG="-Damd-options=use-llvm,virtio"
elif grep -qE "['\"]amdgpu-virtio['\"]" "${MESA_OPTIONS_FILE}"; then
    MESA_VIRTIO_FLAG="-Damdgpu-virtio=true"
else
    echo "error: could not detect amd-options or amdgpu-virtio option in ${MESA_OPTIONS_FILE}" >&2
    exit 1
fi

if [[ -f "${MESA_SRC}/build/build.ninja" ]]; then
    meson setup --reconfigure "${MESA_SRC}/build" "${MESA_SRC}" \
        --prefix=/ \
        --libdir=lib64 \
        -Dplatforms=wayland \
        -Dglvnd=enabled \
        -Dgallium-drivers=radeonsi \
        -Dvulkan-drivers=amd \
        "${MESA_VIRTIO_FLAG}" \
        -Dgallium-va=enabled \
        -Dvideo-codecs=all \
        -Dglx=disabled \
        -Dllvm=enabled \
        -Dshared-llvm=enabled \
        -Dbuildtype=release
else
    rm -rf "${MESA_SRC}/build"
    meson setup "${MESA_SRC}/build" "${MESA_SRC}" \
        --prefix=/ \
        --libdir=lib64 \
        -Dplatforms=wayland \
        -Dglvnd=enabled \
        -Dgallium-drivers=radeonsi \
        -Dvulkan-drivers=amd \
        "${MESA_VIRTIO_FLAG}" \
        -Dgallium-va=enabled \
        -Dvideo-codecs=all \
        -Dglx=disabled \
        -Dllvm=enabled \
        -Dshared-llvm=enabled \
        -Dbuildtype=release
fi

DESTDIR="${STAGING}/mesa" ninja -C "${MESA_SRC}/build" install

# Create virtio_gpu_drv_video.so symlink for VA-API over virtio-gpu.
mkdir -p "${STAGING}/mesa/lib64/dri"
shopt -s nullglob
gallium_libs=("${STAGING}/mesa/lib64/libgallium-"*.so)
shopt -u nullglob
if [[ ${#gallium_libs[@]} -eq 0 ]]; then
    echo "error: no libgallium-*.so found in ${STAGING}/mesa/lib64" >&2
    exit 1
fi
gallium_basename="$(basename "${gallium_libs[0]}")"
ln -sf "../${gallium_basename}" "${STAGING}/mesa/lib64/dri/virtio_gpu_drv_video.so"

# Generate guest Vulkan ICD pointing to /opt/mesa-virtio/lib64/libvulkan_radeon.so.
icd_dir="${STAGING}/mesa/share/vulkan/icd.d"
shopt -s nullglob
icd_candidates=()
for f in "${icd_dir}/radeon_icd."*.json; do
    if [[ "$(basename "${f}")" != "radeon_icd.guest.json" ]]; then
        icd_candidates+=("${f}")
    fi
done
shopt -u nullglob
if [[ ${#icd_candidates[@]} -eq 0 ]]; then
    echo "error: no radeon_icd.*.json found in ${icd_dir}" >&2
    exit 1
fi
python3 - "${icd_candidates[0]}" "${icd_dir}/radeon_icd.guest.json" <<'PY'
import json
from pathlib import Path
import sys

src_path, dst_path = Path(sys.argv[1]), Path(sys.argv[2])
data = json.loads(src_path.read_text())
if "ICD" not in data or not isinstance(data["ICD"], dict):
    sys.exit(f"error: unexpected Vulkan ICD structure in {src_path}")
data["ICD"]["library_path"] = "/opt/mesa-virtio/lib64/libvulkan_radeon.so"
dst_path.write_text(json.dumps(data, indent=4) + "\n")
PY

# Atomically swap staging into INSTALL_DIR.
if [[ -e "${INSTALL_DIR}" ]]; then
    mv "${INSTALL_DIR}" "${INSTALL_DIR}.old"
fi
mv "${STAGING}" "${INSTALL_DIR}"
rm -rf "${INSTALL_DIR}.old"

cat <<EOF

amdgpu-virtio bundle installed into:
  ${INSTALL_DIR}

Next steps:
  1. Verify bundle health:
       microbox doctor
  2. Test an app (auto-selects AMD DRM native context when available):
       microbox run firefox
EOF
