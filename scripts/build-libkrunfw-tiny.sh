#!/usr/bin/env bash
set -euo pipefail

# Builds a minimal x86_64 allnoconfig-based libkrunfw.so.6 tailored for microbox
# (virtio-mmio, virtio-fs, virtio-vsock, virtio-net, virtio-console, virtio-rng,
# virtio-gpu Venus/CROSS_DOMAIN, io_uring, inotify, seccomp, user_ns).
#
# Usage:
#   scripts/build-libkrunfw-tiny.sh [BUILD_DIR]
#
# Defaults:
#   BUILD_DIR=/tmp/libkrunfw-tiny-build
#   SRC_DIR=/tmp/libkrunfw-build (reused if already cloned/extracted)

BUILD_DIR="${1:-/tmp/libkrunfw-tiny-build}"
SRC_DIR="${SRC_DIR:-/tmp/libkrunfw-build}"
JOBS="${JOBS:-$(nproc)}"

mkdir -p "$BUILD_DIR"

if [ ! -f "$BUILD_DIR/Makefile" ]; then
    if [ -d "$SRC_DIR/.git" ]; then
        echo "Copying libkrunfw sources from $SRC_DIR to $BUILD_DIR..."
        cp -a "$SRC_DIR/." "$BUILD_DIR/"
        rm -f "$BUILD_DIR/kernel.c" "$BUILD_DIR"/libkrunfw.so*
    else
        echo "Cloning libkrunfw into $BUILD_DIR..."
        git clone --depth 1 https://github.com/containers/libkrunfw.git "$BUILD_DIR"
    fi
fi

cd "$BUILD_DIR"

KERNEL_DIR="$(find . -maxdepth 1 -type d -name 'linux-*' | head -n1)"
if [ -z "$KERNEL_DIR" ]; then
    # Let Makefile fetch & extract the kernel tarball, stopping before full build.
    make -j"$JOBS" kernel_sources || true
    KERNEL_DIR="$(find . -maxdepth 1 -type d -name 'linux-*' | head -n1)"
fi
if [ -z "$KERNEL_DIR" ] || [ ! -d "$KERNEL_DIR" ]; then
    echo "error: could not locate linux-* source directory in $BUILD_DIR" >&2
    exit 1
fi

echo "Generating minimal allnoconfig + microbox whitelist in $KERNEL_DIR..."
make -C "$KERNEL_DIR" ARCH=x86_64 mrproper
make -C "$KERNEL_DIR" ARCH=x86_64 allnoconfig

cat > "$BUILD_DIR/microbox-tiny.fragment" <<'EOF'
# Core x86_64 + SMP + KVM guest
CONFIG_64BIT=y
CONFIG_IA32_EMULATION=y
CONFIG_SMP=y
CONFIG_NR_CPUS=64
CONFIG_HYPERVISOR_GUEST=y
CONFIG_PARAVIRT=y
CONFIG_PARAVIRT_SPINLOCKS=y
CONFIG_PARAVIRT_TIME_ACCOUNTING=y
CONFIG_PARAVIRT_CLOCK=y
CONFIG_KVM_GUEST=y
CONFIG_X86_LOCAL_APIC=y
CONFIG_X86_IO_APIC=y
CONFIG_X86_X2APIC=y
CONFIG_NO_HZ_COMMON=y
CONFIG_NO_HZ_IDLE=y
CONFIG_NO_HZ=y
CONFIG_HIGH_RES_TIMERS=y
CONFIG_PREEMPT_NONE=y
CONFIG_TICK_CPU_ACCOUNTING=y

# Core Linux userspace, glibc, browsers, sandboxes
CONFIG_EXPERT=y
CONFIG_MULTIUSER=y
CONFIG_PRINTK=y
CONFIG_BUG=y
CONFIG_ELF_CORE=y
CONFIG_BINFMT_ELF=y
CONFIG_BINFMT_SCRIPT=y
CONFIG_FUTEX=y
CONFIG_FUTEX_PI=y
CONFIG_EPOLL=y
CONFIG_SIGNALFD=y
CONFIG_TIMERFD=y
CONFIG_EVENTFD=y
CONFIG_AIO=y
CONFIG_IO_URING=y
CONFIG_INOTIFY_USER=y
CONFIG_FANOTIFY=y
CONFIG_ADVISE_SYSCALLS=y
CONFIG_MEMBARRIER=y
CONFIG_RSEQ=y
CONFIG_SHMEM=y
CONFIG_MEMFD_CREATE=y
CONFIG_SYSVIPC=y
CONFIG_POSIX_MQUEUE=y
CONFIG_POSIX_TIMERS=y
CONFIG_SECCOMP=y
CONFIG_SECCOMP_FILTER=y
CONFIG_NAMESPACES=y
CONFIG_UTS_NS=y
CONFIG_IPC_NS=y
CONFIG_USER_NS=y
CONFIG_PID_NS=y
CONFIG_NET_NS=y
CONFIG_CGROUPS=y
CONFIG_CGROUP_FREEZER=y
CONFIG_CGROUP_PIDS=y
CONFIG_CGROUP_CPUACCT=y
CONFIG_MEMCG=y
CONFIG_PROC_FS=y
CONFIG_PROC_SYSCTL=y
CONFIG_SYSFS=y
CONFIG_TMPFS=y
CONFIG_TMPFS_POSIX_ACL=y
CONFIG_TMPFS_XATTR=y
CONFIG_DEVTMPFS=y
CONFIG_DEVTMPFS_MOUNT=y
CONFIG_FILE_LOCKING=y
CONFIG_DNOTIFY=y
CONFIG_FSNOTIFY=y
CONFIG_MISC_FILESYSTEMS=y

# TTY + PTY + virtio-console
CONFIG_TTY=y
CONFIG_UNIX98_PTYS=y
CONFIG_HVC_DRIVER=y
CONFIG_VIRTIO_CONSOLE=y

# Networking (loopback, IPv4/IPv6, Unix, vsock, virtio-net)
CONFIG_NET=y
CONFIG_PACKET=y
CONFIG_UNIX=y
CONFIG_INET=y
CONFIG_IP_MULTICAST=y
CONFIG_TCP_CONG_CUBIC=y
CONFIG_IPV6=y
CONFIG_NETDEVICES=y
CONFIG_NET_CORE=y
CONFIG_VIRTIO_NET=y
CONFIG_VSOCKETS=y
CONFIG_VSOCKETS_LOOPBACK=y
CONFIG_VIRTIO_VSOCKETS=y
CONFIG_VIRTIO_VSOCKETS_COMMON=y

# Virtio bus (MMIO + PCI) + RNG + FS
CONFIG_PCI=y
CONFIG_PCI_MSI=y
CONFIG_VIRTIO_MENU=y
CONFIG_VIRTIO=y
CONFIG_VIRTIO_MMIO=y
CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y
CONFIG_VIRTIO_PCI=y
CONFIG_HW_RANDOM=y
CONFIG_HW_RANDOM_VIRTIO=y
CONFIG_FUSE_FS=y
CONFIG_VIRTIO_FS=y
CONFIG_DAX=y
CONFIG_FUSE_DAX=y
CONFIG_FUSE_PASSTHROUGH=y

# Virtio-GPU (Venus + CROSS_DOMAIN + DMA-BUF)
CONFIG_DRM=y
CONFIG_DRM_KMS_HELPER=y
CONFIG_DRM_GEM_SHMEM_HELPER=y
CONFIG_DRM_VIRTIO_GPU=y
CONFIG_DRM_VIRTIO_GPU_KMS=y
CONFIG_DMA_SHARED_BUFFER=y
CONFIG_SYNC_FILE=y

# Minimal crypto/random required by TLS/userspace/kernel internals
CONFIG_CRYPTO=y
CONFIG_CRYPTO_SHA256=y
CONFIG_CRYPTO_AES=y
EOF

"$KERNEL_DIR/scripts/kconfig/merge_config.sh" -m -O "$KERNEL_DIR" \
    "$KERNEL_DIR/.config" "$BUILD_DIR/microbox-tiny.fragment"
make -C "$KERNEL_DIR" ARCH=x86_64 olddefconfig

# Copy the generated tiny config over config-libkrunfw_x86_64 so libkrunfw's Makefile uses it.
cp "$KERNEL_DIR/.config" "$BUILD_DIR/config-libkrunfw_x86_64"

echo "Enabled =y options: $(grep -c '=y$' "$KERNEL_DIR/.config")"
echo "Building tiny libkrunfw.so.6 with -j$JOBS..."
make -j"$JOBS"

echo ""
echo "Tiny libkrunfw built successfully:"
ls -lh "$KERNEL_DIR/vmlinux" "$BUILD_DIR"/libkrunfw.so.*
echo ""
echo "Test without installing:"
echo "  LD_LIBRARY_PATH=\"$BUILD_DIR\" ./target/release/microbox run test --wayland --gpu -- vkcube --wsi wayland"
echo ""
echo "Install system-wide (replaces stock libkrunfw):"
echo "  sudo make -C \"$BUILD_DIR\" PREFIX=\"/usr/local\" install && sudo ldconfig"
