<p align="center">
  <img src="assets/banner.png" alt="microbox — desktop apps in hardware microVMs" width="100%" />
</p>

# Microbox

**Microbox** is a hardware-isolated KVM microVM sandbox runner for Linux desktop and CLI applications, built on [`libkrun`](https://github.com/containers/libkrun). Each profile runs in its own lightweight KVM microVM with a per-profile persistent home directory, filtered read-only host `/usr`, isolated user-space networking, zero-copy GPU passthrough, sandboxed Wayland forwarding, rootless Xwayland, PipeWire audio/camera/screen-cast bridging, XDG desktop portals, and an encrypted Secret Service store.

## Architecture

`microbox` coordinates a host-side per-profile supervisor and small static musl helper binaries inside the guest:

| Component | Role |
|---|---|
| `microbox` | CLI & per-profile Session VM supervisor (manages lifecycle, sockets, network namespace, Wayland/portal/PipeWire/audio bridges) |
| `microbox-vmm` | `libkrun` VMM launcher configuring vCPUs, memory, virtio-fs shares, virtio-vsock, virtio-net, and virtio-gpu (`gpu-virgl` / `gpu-drm`) |
| `microbox-init` | Static PID 1 guest init: mounts `/usr` (read-only), `/home/sandbox`, virtual filesystems, networking, and spawns/attaches session commands over vsock |
| `microbox-wl-proxy` | Static guest Wayland proxy bridging guest Wayland clients over virtio-gpu cross-domain / security-context forwarding |
| `microbox-xwm` | Static rootless Xwayland window manager for X11 apps inside `--wayland` sessions |
| `microbox-portal` | Static guest D-Bus daemon providing XDG Desktop Portals (`OpenURI`, `Notification`, `FileChooser`, `Camera`, `ScreenCast`, `Settings`), tray bridging, and encrypted `org.freedesktop.secrets` |
| `microbox-pw-proxy` | Static guest PipeWire proxy forwarding sandboxed camera and screen-cast streams across the VM boundary |

## Host Requirements

Run `microbox doctor` after installing to check required and optional prerequisites on your machine.

### Required Runtime Dependencies

- **Linux `x86_64` with KVM:** `/dev/kvm` must exist and be readable/writable by your user (add your user to the `kvm` group if needed).
- **`libkrunfw.so.6`:** Required at runtime by `libkrun` (`microbox-vmm`). Build and install it with one of the provided scripts:
  - `./scripts/build-libkrunfw6.sh` — builds upstream `libkrunfw` ABI 6 (`libkrunfw.so.6`).
  - `./scripts/build-libkrunfw-tiny.sh` — builds a minimal `x86_64` `allnoconfig`-based `libkrunfw.so.6` tailored for `microbox` (virtio-mmio/pci, virtio-fs, virtio-vsock, virtio-net, virtio-console, virtio-rng, virtio-gpu, `io_uring`, `inotify`, `seccomp`, `user_ns`).

### Build Dependencies

- **Rust toolchain** with the **`x86_64-unknown-linux-musl`** target (required by `scripts/install.sh` to compile static guest and proxy binaries):
  ```bash
  rustup target add x86_64-unknown-linux-musl
  ```
- **GPU passthrough build dependencies:** `microbox-vmm` enables `gpu-virgl` (`krun/gpu-virglrenderer`) by default, which requires `virglrenderer` development headers (`virglrenderer-devel` on Fedora, `libvirglrenderer-dev` on Debian/Ubuntu, `virglrenderer` on Arch).
  - For AMD DRM native-context (`--gpu-backend drm`), run `./scripts/build-amdgpu-virtio.sh` to build the side-by-side host `virglrenderer` + patched guest `mesa` bundle (recommended; see [AMD DRM Native Context](#amd-drm-native-context-amdgpu-virtio)), or `./scripts/build-virglrenderer-drm.sh` to build host `virglrenderer` alone.

### Optional Feature Dependencies

Checked by `microbox doctor` (warnings only if absent; needed when using the corresponding features):

- **Networking (`--net internet` / `--net allowlist`):** `pasta`, `passt`, `nft` (checked on `$PATH`, `/usr/sbin`, `/sbin`), `unshare` (`passt` and `nftables` packages on Fedora/Debian/Ubuntu/Arch)
- **Desktop & Wayland (`--desktop` / `--wayland`):** host Wayland compositor (`WAYLAND_DISPLAY` socket supporting `wp_security_context_v1`), `dbus-daemon`, `Xwayland` (for `--xwayland`)
- **Audio (`--audio`, `--microphone`):** PulseAudio / `pipewire-pulse` socket (`$PULSE_SERVER` or `$XDG_RUNTIME_DIR/pulse/native`)
- **Camera & Screen-Cast (`--camera`, `--screen-cast`):** PipeWire socket (`$XDG_RUNTIME_DIR/pipewire-0`)
- **Desktop Portals (`--file-chooser`, `--open-uri`):** `zenity`, `xdg-open`
- **Venus Vulkan GPU (`--gpu-backend venus`):** host `/usr/share/vulkan/icd.d/virtio_icd.<arch>.json` (`mesa-vulkan-drivers` / `vulkan-virtio`), or optional fallback `venus-icd` bundle (`~/.local/share/microbox/venus-icd/`) installed with zero `sudo` via `microbox setup` or `./scripts/install-venus-icd.sh` (checked by `microbox doctor`)
- **AMD DRM Native Context (`--gpu-backend drm`):** optional `amdgpu-virtio` bundle (`~/.local/share/microbox/amdgpu-virtio/`), built via `microbox setup` or `./scripts/build-amdgpu-virtio.sh` (checked on AMD hosts by `microbox doctor`)

## Building & Installing

1. Install the `x86_64-unknown-linux-musl` target:
   ```bash
   rustup target add x86_64-unknown-linux-musl
   ```
2. Build and install `libkrunfw.so.6`:
   ```bash
   ./scripts/build-libkrunfw6.sh
   # or for the minimal kernel:
   ./scripts/build-libkrunfw-tiny.sh
   ```
   Follow the printed `sudo make ... install && sudo ldconfig` instructions (or set `LD_LIBRARY_PATH` when testing).
3. Build and install all `microbox` binaries (`microbox`, `microbox-vmm`, `microbox-init`, `microbox-wl-proxy`, `microbox-portal`, `microbox-xwm`, `microbox-pw-proxy`) into `$PREFIX/bin` (defaults to `~/.local/bin`):
   ```bash
   ./scripts/install.sh
   ```
   Override the installation prefix with `PREFIX=/usr/local ./scripts/install.sh` if desired.
4. Verify your environment and install any optional GPU acceleration bundles if needed:
   ```bash
   microbox doctor
   microbox setup
   ```

### Venus Vulkan ICD Fallback (`venus-icd`)

Custom Mesa distributions such as Fedora Aurora (`mesa-aurora-vulkan-drivers`) omit the `virtio` Vulkan driver (`/usr/share/vulkan/icd.d/virtio_icd.<arch>.json`), causing guest Vulkan/Venus workloads to fall back to software rendering. `microbox` supports a side-by-side `venus-icd` fallback bundle installed with zero `sudo` and zero compilation:

```bash
microbox setup
# Or run the standalone script directly (supports --from-source on non-RPM distros):
./scripts/install-venus-icd.sh
microbox doctor
```

Once installed into `~/.local/share/microbox/venus-icd/` (override with `INSTALL_DIR` at install time or `MICROBOX_VENUS_ICD_DIR` at runtime):

- **Host ICD always wins:** When `/usr/share/vulkan/icd.d/virtio_icd.<arch>.json` exists on the host, `microbox` uses it directly without extra mounts or environment overrides.
- **Automatic fallback wiring:** When the host ICD is absent for a Venus GPU `host-filtered` (non-Flatpak) VM, `microbox` validates `libvulkan_virtio.so` with `ldd`, mounts the bundle read-only at `/opt/venus-icd`, and sets `VK_DRIVER_FILES=/opt/venus-icd/virtio_icd.guest.json` (preserving explicit `-e`/`--env` overrides).
- **Pre-flight warning:** If neither a host Venus ICD nor a healthy fallback bundle is present, `microbox` prints a 1-line warning at VM boot and `microbox doctor` reports `venus-icd` as a warning with remediation instructions.

### AMD DRM Native Context (`amdgpu-virtio`)

On AMD GPUs, `microbox` supports zero-copy DRM native-context passthrough (`--gpu-backend drm`) using a side-by-side `amdgpu-virtio` bundle (`virglrenderer` with `amdgpu-experimental` + patched guest `mesa`):

```bash
./scripts/build-amdgpu-virtio.sh
microbox doctor
```

Once installed into `~/.local/share/microbox/amdgpu-virtio/` (override location with `INSTALL_DIR` at build time or `MICROBOX_AMDGPU_VIRTIO_DIR` at runtime):

- **Automatic `--gpu-backend drm`:** For GPU-enabled, non-Flatpak `host-filtered` profiles that do not explicitly set `--gpu-backend` / `gpu-backend`, `microbox` detects the host `amdgpu` render node and healthy bundle and automatically selects `drm`.
- **Automatic host & guest wiring:** `microbox` prepends the bundle's `virglrenderer` to `microbox-vmm`'s `LD_LIBRARY_PATH`, mounts the guest Mesa directory read-only at `/opt/mesa-virtio`, and configures `LD_LIBRARY_PATH`, `LIBGL_DRIVERS_PATH`, `LIBVA_DRIVERS_PATH`, `GBM_BACKENDS_PATH`, `__EGL_VENDOR_LIBRARY_DIRS`, and `VK_DRIVER_FILES` (preserving explicit `-e`/`--env` overrides).
- **Capabilities:** Non-Flatpak apps (such as `microbox run firefox`) automatically receive native `radeonsi` OpenGL, `radv` Vulkan, and full VA-API H.264/HEVC/VP9/AV1 hardware video decode and encode with zero extra flags.
- **Flatpak & custom rootfs profiles:** Stay on `venus` under auto-default (because Flatpak runtimes ship their own `glibc`/`libLLVM`). Pass `--gpu-backend venus` anytime to force Venus.
- **Safe fallback on distro upgrades:** Before booting, `microbox` checks bundle files and `ldd` linkage; if shared libraries are missing (e.g. after an LLVM upgrade), it prints a warning, skips the stale bundle, and falls back to `venus` under auto-default. Re-run `./scripts/build-amdgpu-virtio.sh` to refresh it.

## Quick Start

### Run a Sandboxed Browser or Desktop App

```bash
microbox run firefox
```

When no `~/.config/microbox/profiles/<profile>.kdl` exists, `microbox run` automatically enables the full desktop stack (Wayland forwarding, GPU acceleration, audio, XDG portals, host user fonts/themes, rootless Xwayland, and host CPU/RAM defaults) and defaults the command to `<profile>`. Desktop (`wayland`) launches automatically disable host TTY raw mode and close stdin (`StdinEof`) so GUI apps never stall or corrupt your terminal (pass `-i`/`--interactive` to force interactive TTY/stdin forwarding).

### Run an Installed Flatpak App

```bash
microbox run com.spotify.Client
# Detach immediately once the app spawns (VM stays alive until the app exits):
microbox run -d com.spotify.Client
# Or use a custom profile name:
microbox run spotify --flatpak com.spotify.Client
```

`microbox run` auto-detects installed Flatpak app IDs and launches the `command=` declared in the Flatpak's metadata.

### Run a Minimal Headless CLI Sandbox

```bash
microbox run dev --cli -- bash
```

`--cli` (alias `--headless`) disables the ad-hoc desktop preset so you get a lightweight headless microVM with full interactive TTY support.

### Run an AppImage

```bash
microbox run ./MyApp.AppImage
# Pass arguments to the AppImage or customize the sandbox:
microbox run ./MyApp.AppImage -- --no-sandbox
# Override the auto-derived profile name (e.g. for separate profiles):
microbox run --profile work ./Obsidian-1.8.0.AppImage
microbox run app --env FOO=bar --no-gpu -- ./app.AppImage
```

Passing a `.AppImage` path directly derives a stable profile name from its filename (stripping trailing version, pre-release, OS, and architecture suffixes so upgrades share one profile, and printing the chosen name to stderr) and mounts **only** that single AppImage read-only at `/opt/microbox-appimage/<file>`. Use `--profile <name>` to override the auto-derived profile name.

### Manage Running Session VMs

Re-running `microbox run <profile>` attaches to an already-running Session VM for that profile. You can also manage sessions explicitly:

```bash
# Execute another command inside an already-running Session VM
microbox exec browser --workdir /home/sandbox -e DEBUG=1 -- /bin/sh

# List active Session VMs
microbox ps

# Inspect or follow guest VM logs (or host supervisor logs with --supervisor)
microbox logs browser
microbox logs browser --follow
microbox logs browser --supervisor --follow

# Stop a running Session VM gracefully (or --force for SIGKILL)
microbox stop browser
microbox stop browser --force

# Generate an XDG .desktop launcher in $XDG_DATA_HOME/applications/microbox-<profile>.desktop
microbox desktop browser --from firefox.desktop --name "Firefox (Microbox)"

# Check host prerequisites and helper binaries
microbox doctor

# Auto-detect and install missing GPU acceleration bundles (zero sudo for Venus ICD)
microbox setup
```

## CLI Reference

### Subcommands

| Command | Description |
|---|---|
| `microbox run [OPTIONS] <PROFILE> [-- <CMD>...]` | Run a command inside a microVM profile (auto-attaches if already running) |
| `microbox exec [OPTIONS] <PROFILE> -- <CMD>...` | Execute a command inside an already-running Session VM |
| `microbox ps` | List active Session VMs |
| `microbox stop [--force] <PROFILE>` | Stop a running Session VM |
| `microbox logs [--supervisor] [-f\|--follow] <PROFILE>` | Show or follow the VM or supervisor log for a profile |
| `microbox desktop [OPTIONS] <PROFILE>` | Generate an XDG `.desktop` launcher for a profile |
| `microbox setup [gpu\|venus-icd\|amdgpu-virtio]` | Auto-detect and install optional GPU acceleration bundles (`--dry-run`, `--force`) |
| `microbox doctor` | Check host prerequisites and helper binaries |

### `microbox run` Options

| Flag | Description |
|---|---|
| `--profile <NAME>` | Override the auto-derived profile name when launching a direct `.AppImage` path |
| `--flatpak <APP_ID>` | Run an installed Flatpak app (e.g. `com.spotify.Client`) inside the sandbox |
| `--mount <HOST:GUEST[:ro\|:rw]>` | Mount a host directory into the guest (repeatable; default `:rw`) |
| `--workdir <PATH>` | Guest working directory inside the sandbox |
| `--vcpus <N>` | Number of vCPUs (`1..=255`) |
| `--memory <MIB>` | Guest memory in MiB (`>= 128`) |
| `--net <MODE>` | Network mode: `none`, `internet`, or `allowlist` |
| `--allow-host <PATTERN>` | Allowlisted host or `*.domain` pattern for `--net allowlist` (repeatable) |
| `--allow-lan` | Allow egress to LAN/Tailscale private IP ranges (RFC1918, CGNAT, ULA) in `--net internet` mode |
| `-e, --env <KEY=VAL>` | Set an environment variable inside the guest (repeatable) |
| `--desktop` | Enable the full desktop stack (Wayland, GPU, audio, portals, user fonts/themes, Xwayland) with host CPU/RAM defaults (enabled automatically for ad-hoc runs without `--cli`) |
| `--cli` (`--headless`) | Disable the default desktop preset for ad-hoc runs and boot a minimal headless CLI sandbox (conflicts with `--desktop`) |
| `--wayland` | Enable sandboxed Wayland display forwarding (`wp_security_context_v1` + virtio-gpu) |
| `--gpu` | Enable GPU acceleration (see `--gpu-backend` for default backend selection) |
| `--gpu-backend <BACKEND>` | GPU acceleration backend: `venus` or `drm` (auto-defaults to `drm` for non-Flatpak `host-filtered` runs when an AMD GPU and healthy `amdgpu-virtio` bundle are present; otherwise `venus`) |
| `--clipboard <MODE>` | Clipboard and drag-and-drop policy: `focused-paste`, `bidirectional`, or `disabled` |
| `--audio` | Enable sandboxed PulseAudio/PipeWire audio output forwarding over vsock |
| `--microphone` | Allow microphone capture inside the sandbox (requires `--audio`) |
| `--open-uri` | Allow guest apps to request opening `http(s)` URLs on the host via `xdg-open` |
| `--notifications` | Forward guest desktop notifications to the host session bus |
| `--file-chooser` | Enable host file chooser grants for opening and saving files |
| `--user-fonts` | Mount host user fonts (`~/.local/share/fonts`) read-only into the sandbox |
| `--user-themes` | Mount host user themes/icons (`~/.local/share/{themes,icons}`) read-only into the sandbox |
| `--xwayland` | Enable rootless Xwayland inside the guest (requires `--wayland`) |
| `--camera` | Allow sandboxed camera access via PipeWire portal and cross-domain bridge (requires `--wayland`) |
| `--screen-cast` | Allow sandboxed screen-cast access via PipeWire portal and cross-domain bridge (requires `--wayland`) |
| `--no-wayland`, `--no-gpu`, `--no-audio`, `--no-microphone`, `--no-open-uri`, `--no-notifications`, `--no-file-chooser`, `--no-user-fonts`, `--no-user-themes`, `--no-xwayland`, `--no-camera`, `--no-screen-cast`, `--no-allow-lan` | Explicitly disable the corresponding feature (overrides `--desktop` and profile settings) |
| `--grant <HOST_FILE>` | Stage a host file into `/run/microbox-grants` and append its guest path to the command (repeatable) |
| `--stage-files` | Treat trailing arguments (after `--`) as host files to stage into `/run/microbox-grants` |
| `-d, --detach` | Detach once the guest process starts, keeping the VM alive until it exits (conflicts with `-i, --interactive`) |
| `-i, --interactive` | Force interactive TTY and stdin forwarding even for desktop (Wayland) launches (conflicts with `-d, --detach`) |
| `--wl-proxy`, `--portal`, `--xwm`, `--pw-proxy`, `--init`, `--vmm <PATH>` | Override path to helper binary (also configurable via `MICROBOX_WL_PROXY`, `MICROBOX_PORTAL`, `MICROBOX_XWM`, `MICROBOX_PW_PROXY`, `MICROBOX_INIT`, `MICROBOX_VMM`) |

### `microbox exec` Options

- `--workdir <PATH>` — Guest working directory inside the sandbox
- `-e, --env <KEY=VAL>` — Set an environment variable inside the guest (repeatable)

### `microbox desktop` Options

- `--from <PATH_OR_NAME>` — Import metadata (`Name`, `Icon`, `Comment`, `Categories`, `StartupWMClass`, `MimeType`) from an existing `.desktop` file
- `--name <NAME>` — Override the desktop entry `Name`
- `--icon <ICON>` — Override the desktop entry `Icon`
- `--out <PATH>` — Output `.desktop` file path (defaults to `$XDG_DATA_HOME/applications/microbox-<profile>.desktop`)

### `microbox setup` Options

- `[TARGET]` — Component to set up: `gpu` (auto-detect, default), `venus-icd`, or `amdgpu-virtio`
- `--dry-run` — Show what would be installed without modifying disk
- `--force` — Reinstall even if the component is already healthy

## KDL Profile Configuration

Profiles are stored in `~/.config/microbox/profiles/<name>.kdl` (or `$XDG_CONFIG_HOME/microbox/profiles/<name>.kdl`) using KDL v2 syntax (`#true` / `#false` for booleans).

### Example Profile (`~/.config/microbox/profiles/browser.kdl`)

```kdl
command "firefox"
workdir "/home/sandbox"
vcpus 4
memory-mib 4096
desktop #true
gpu-backend "venus"
clipboard "focused-paste"
network "internet"
allow-lan #false
microphone #false
camera #false
screen-cast #false

mount "/home/user/Downloads" "/home/sandbox/Downloads" access="rw"

env {
    MOZ_ENABLE_WAYLAND "1"
}
```

### Supported KDL Directives

| Directive | Type / Format | Default | Notes |
|---|---|---|---|
| `command` | One or more strings | `[]` | Command and arguments to run if omitted on CLI |
| `workdir` | String (abs path) | `"/home/sandbox"` | Guest working directory |
| `vcpus` | Integer (`1..=255`) | `2` | Defaults to host CPU count when `desktop #true` |
| `memory-mib` | Integer (`>= 128`) | `2048` | Defaults to host RAM (MiB) when `desktop #true` |
| `rootfs` | `"host-filtered"` or abs path | `"host-filtered"` | Custom rootfs cannot be combined with `flatpak` or `appimage` |
| `flatpak` | String (`APP_ID`) | None | Reverse-DNS Flatpak app ID (e.g. `"com.spotify.Client"`) |
| `appimage` | string (abs host path) | none | Launch a host `.AppImage` mounted read-only at `/opt/microbox-appimage/<file>`; mutually exclusive with `flatpak` and custom `rootfs`; defaults `command` when omitted |
| `home` | String (abs path) | `~/.local/share/microbox/homes/<name>` | Host path mounted as `/home/sandbox` |
| `network` | `"none"`, `"internet"`, `"allowlist"` | `"internet"` | Guest network mode |
| `allow-hosts` | One or more strings (repeatable) | `[]` | Host or `*.domain` patterns; required when `network "allowlist"` |
| `allow-lan` | Boolean (`#true` / `#false`) | `#false` | Requires `network "internet"` |
| `desktop` | Boolean | `#false` | Enables Wayland, GPU, audio, portals, user fonts/themes, Xwayland, and host CPU/RAM defaults |
| `wayland` | Boolean | `#false` | Wayland display forwarding |
| `gpu` | Boolean | `#false` | GPU acceleration |
| `gpu-backend` | `"venus"` or `"drm"` | Auto (`"drm"` on AMD with `amdgpu-virtio` bundle; else `"venus"`) | Virtio-GPU backend; Flatpak and custom rootfs profiles stay on `"venus"` by default |
| `clipboard` | `"focused-paste"`, `"bidirectional"`, `"disabled"` | `"focused-paste"` | Clipboard and DnD policy |
| `audio` | Boolean | `#false` | PulseAudio/PipeWire output forwarding |
| `microphone` | Boolean | `#false` | Requires `audio #true` |
| `open-uri` | Boolean | `#false` | Host `xdg-open` for `http(s)` / `mailto` URIs |
| `notifications` | Boolean | `#false` | Desktop notification forwarding |
| `file-chooser` | Boolean | `#false` | Host file chooser portal grants |
| `user-fonts` | Boolean | `#false` | Read-only `~/.local/share/fonts` mount |
| `user-themes` | Boolean | `#false` | Read-only `~/.local/share/{themes,icons}` mounts |
| `xwayland` | Boolean | `#false` | Rootless Xwayland (requires `wayland #true`) |
| `camera` | Boolean | `#false` | Camera portal (requires `wayland #true`) |
| `screen-cast` | Boolean | `#false` | Screen-cast portal (requires `wayland #true`) |
| `mount` | `"<host>" "<guest>" access="ro"\|"rw"` | `access="rw"` | Repeatable; reserved guest prefixes (`/usr`, `/etc`, `/proc`, etc.) are rejected |
| `env` | Child block `{ KEY "VAL" }` | `{}` | Guest environment variables |

## Security Model

- **Hardware Isolation (KVM):** Each profile runs inside its own `libkrun` KVM microVM with a dedicated kernel (`libkrunfw`). Guest processes run as the unprivileged `sandbox` user (`1000:1000`).
- **Filesystem Isolation:**
  - Each profile receives an isolated, persistent `$HOME` (`~/.local/share/microbox/homes/<profile>`) mounted at `/home/sandbox`.
  - In `host-filtered` mode, host `/usr` is shared read-only with `nosuid`; host `$HOME`, `/etc` secrets, and arbitrary host paths are not exposed unless explicitly mounted (`--mount`) or granted (`--grant`, `--stage-files`, `--file-chooser` into `/run/microbox-grants`).
- **Network Isolation:**
  - `--net none` disables networking completely.
  - `--net internet` (default) runs `pasta`/`passt` inside an isolated user and network namespace with `nftables` egress rules blocking RFC1918, CGNAT (`100.64.0.0/10`), ULA, and host-local addresses by default. LAN/Tailscale private ranges can be opted into with `--allow-lan`.
  - `--net allowlist` restricts HTTP/HTTPS egress to explicit `--allow-host` hostnames or `*.domain` patterns through a host-side proxy over vsock.
- **Encrypted Secret Service:** When portals are enabled, `microbox` generates a host-held 32-byte key (`~/.local/share/microbox/state/<profile>/secrets.key`, mode `0600`) used by `microbox-portal` to encrypt the profile's `org.freedesktop.secrets` store at rest with `AES-256-GCM`.
- **Wayland, Clipboard & DnD Isolation:** Wayland clients connect through a host `wp_security_context_v1` socket so the compositor treats the VM as a sandboxed client. Drag-and-drop and file grants are mediated by a host staging proxy (`--clipboard` defaults to `focused-paste`).

## License

Microbox is dual-licensed under either:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
