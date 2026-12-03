//! # Windows Native Display & Virtual Display Driver Subsystem
//!
//! ## 1. Module Purpose & Scope
//! This module owns the Windows 11-specific implementation of the **Display Subsystem** (`display` feature).
//! It provides:
//! 1. Dynamic discovery and PnP control of Windows Virtual Display Driver (VDD) adapters
//!    (IddSampleDriver, Apollo, MTT VDD, Parsec, Amyuni, Spacedesk).
//! 2. Complete virtual display slot attachment (`VddCtl.exe join`) and idle teardown
//!    (`VddCtl.exe detach-all` + PnP `/disable-device`) so idle virtual monitors never
//!    interfere with physical external monitor hotplugging.
//! 3. Windows Service and Scheduled Task supervision for the Sunshine streaming host
//!    (`SunshineService`, `SunshineSecondary`).
//! 4. Non-destructive resolution and IP updating of existing Moonlight host pairing slots in
//!    `HKCU\Software\Moonlight Game Streaming Project\Moonlight\hosts`.
//! 5. Windows DirectX GPU routing via `HKCU\Software\Microsoft\DirectX\UserGpuPreferences`, directing
//!    discrete GPUs for hardware video encoding (NVENC / AMF) and decoding (D3D11 / NVDEC).
//!
//! ## 2. Architectural Linkages & Cross-Platform Pipelines
//! - **Upstream Callers**:
//!   - [`super::controller::DisplayController`]: Drives `enable_vdd_device`, `disable_vdd_device`,
//!     `is_vdd_active`, `call_sunshine_api`, `start_moonlight_client`, and `stop_moonlight_client`.
//!   - [`crate::core::IntegratorCore`]: Calls [`WinDisplayManager::get_gpu_preferences`] and
//!     [`WinDisplayManager::set_gpu_preferences`] for native UI Settings cards.
//! - **Downstream Callees**:
//!   - [`crate::system_info`]: Hardware GPU enumeration (`enumerate_gpus`), binary/config discovery,
//!     System32 executable path resolution (`system32_exe`), and atomic private writes.
//!   - Windows utilities & drivers: `VddCtl.exe`, `Enable-PnpDevice` / `Get-PnpDevice` (`powershell.exe`),
//!     `reg.exe`, `sc.exe`, `schtasks.exe`, `tasklist.exe`, `curl.exe`, `Moonlight.exe`, `sunshine.exe`.
//!
//! ### Windows-as-Host Extended Desktop
//! - **VDD PnP Activation**: Discovers the display adapter under `ROOT\DISPLAY` and enables it via
//!   `Enable-PnpDevice`. Attaches display slot 1 via `VddCtl.exe join 1` (verified in `Program Files` to
//!   prevent privilege escalation).
//! - **Sunshine Desktop Duplication**: Sunshine captures the newly attached virtual screen via DXGI
//!   Desktop Duplication API, encodes video with discrete GPU hardware (NVIDIA NVENC, AMD AMF, or
//!   Intel QuickSync), and listens on port 47989 (or secondary 48989).
//! - **Moonlight Streaming**: The macOS client receives the stream and renders with VideoToolbox hardware decoding.
//!
//! ### Windows-as-Client Extended Desktop
//! - Receives a stream from a macOS host (which encodes via Apple Silicon VideoToolbox).
//! - Queries `HKCU\Software\Moonlight Game Streaming Project\Moonlight\hosts` via `reg.exe query /s`,
//!   locates the matched slot non-destructively, updates its `localaddress` / `manualaddress` without
//!   wiping existing paired games or settings, and launches `Moonlight.exe` in fullscreen.
//!
//! ### Shared Camera Coexistence
//! While Windows display streaming captures the desktop imagery with high frame rates (60 to 240 Hz),
//! the Shared Camera subsystem operates simultaneously over port 58287:
//! - macOS captures FaceTime HD camera at 720p30 NV12 (`camera_macos.swift`).
//! - Frames stream directly across `TransportSessionV2` into `camera_windows.cpp` and `vcam_windows.cpp`.
//! - Windows 11 Media Foundation FrameServer (`integrator_vcam.dll`) exposes `"Integrator Mac Camera"`
//!   system-wide to Teams, Zoom, OBS, and browsers without requiring third-party drivers or physical camera
//!   source wrapper attributes (`MF_VIRTUALCAMERA_PROVIDE_ASSOCIATED_CAMERA_SOURCES`).
//! The display and camera subsystems run concurrently without port conflicts or GPU encoder resource starvation.
//!
//! ## 3. Threading & Process Management Model
//! - **Hidden Process Spawning**: All Windows process executions (`reg.exe`, `sc.exe`, `schtasks.exe`,
//!   `powershell.exe`, `tasklist.exe`, `curl.exe`) use `CREATE_NO_WINDOW` (`0x08000000`) via `hidden_cmd`
//!   to avoid flashing console windows and are awaited synchronously inside `tokio::task::spawn_blocking`.
//! - **Owned Process Tracking (SEC-1D-16)**: [`OWNED_MOONLIGHT_PROCESS`] retains the spawned `Child`
//!   handle for `Moonlight.exe` so teardown kills and waits on only the Integrator-owned PID, sparing
//!   any unrelated user-launched gaming sessions.
//! - **Registry Synchronization**: Registry updates are executed before launching `Moonlight.exe` to
//!   prevent races with Qt `QSettings` flushes.
//!
//! ## 4. Security & Safety Invariants
//! - **Driver Security**: `find_vdd_ctl` restricts binary discovery to authenticated system root and Program Files locations
//!   (`%SystemDrive%\VirtualDisplayDriver`, `Program Files`, `ProgramW6432`), rejecting user-writable directories to prevent local privilege escalation.
//! - **UAC-Safe Elevation**: Runs System32 device/service operations (`pnputil.exe`, `sc.exe`)
//!   directly first, falling back to `ShellExecuteExW` (`runas`) when running under an unelevated
//!   WinUI 3 desktop token (`asInvoker`).
//! - **Non-Destructive Registry Updates**: Existing user preferences (`AutoHDREnable`, `SwapEffectUpgradeEnable`)
//!   in `UserGpuPreferences` are preserved during GPU routing updates.
//! - **Credential Hygiene**: Sunshine REST API credentials are piped to `curl.exe -K -` over `stdin`
//!   rather than passed via command-line arguments.

use crate::{config, system_info};
use anyhow::{Context, Result};
#[cfg(target_os = "windows")]
use std::io::Write;
#[cfg(target_os = "windows")]
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
#[cfg(target_os = "windows")]
use std::time::{Duration, Instant};
#[allow(unused_imports)]
use tracing::{debug, info, warn};

/// Retained handle to the Integrator-owned Moonlight child process on Windows (SEC-1D-16).
static OWNED_MOONLIGHT_PROCESS: Mutex<Option<Child>> = Mutex::new(None);

/// Cached managed VDD PnP instance IDs discovered at startup/toggle for lock-free fast polling.
#[cfg(target_os = "windows")]
static MANAGED_VDD_INSTANCE_CACHE: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Retained handle to the Integrator-owned fallback Sunshine child process when spawned directly (not via SCM/Task).
#[cfg(target_os = "windows")]
#[allow(dead_code)]
static OWNED_SUNSHINE_PROCESS: Mutex<Option<Child>> = Mutex::new(None);

/// Sets the mock/test child handle for owned Moonlight process testing on Windows.
#[cfg(all(test, target_os = "windows"))]
pub fn set_owned_moonlight_child(child: Child) {
    *OWNED_MOONLIGHT_PROCESS.lock().unwrap() = Some(child);
}

/// Returns whether an owned Moonlight process handle is currently retained on Windows.
#[cfg(all(test, target_os = "windows"))]
pub fn has_owned_moonlight_child() -> bool {
    OWNED_MOONLIGHT_PROCESS.lock().unwrap().is_some()
}

/// Windows process creation flag suppressing visible console window creation.
#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

/// Maximum curl execution timeout in seconds for local Sunshine REST API control requests.
#[cfg(target_os = "windows")]
const SUNSHINE_API_TIMEOUT_SECS: &str = "2";

/// Canonical Windows image filename for the Sunshine host process.
#[cfg(target_os = "windows")]
const SUNSHINE_WINDOWS_IMAGE_NAME: &str = "sunshine.exe";

/// Environment variables searched when locating legacy Windows Moonlight installations.
#[cfg(target_os = "windows")]
const WINDOWS_MOONLIGHT_LEGACY_ENV_KEYS: [&str; 4] = [
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "LOCALAPPDATA",
];

/// Relative paths checked under standard installation roots for legacy Moonlight binaries.
#[cfg(target_os = "windows")]
const WINDOWS_MOONLIGHT_LEGACY_REL_PATHS: [&str; 2] = [
    r"Moonlight Game Streaming\Moonlight.exe",
    r"Programs\Moonlight Game Streaming\Moonlight.exe",
];

/// Protected Program Files environment variables searched for `VddCtl.exe`.
#[cfg(target_os = "windows")]
const WINDOWS_PROGRAM_FILES_ENV_KEYS: [&str; 3] =
    ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"];

/// Windows Registry path for Moonlight host pairing slots.
#[cfg(any(target_os = "windows", test))]
const MOONLIGHT_HOSTS_REG_KEY: &str =
    r"HKCU\Software\Moonlight Game Streaming Project\Moonlight\hosts";

/// Windows Registry path for per-application DirectX GPU preferences.
#[cfg(target_os = "windows")]
const DIRECTX_GPU_PREFS_KEY: &str = r"HKCU\Software\Microsoft\DirectX\UserGpuPreferences";

/// DirectX `UserGpuPreferences` token key prefix.
#[cfg(any(target_os = "windows", test))]
const DIRECTX_GPU_PREF_PREFIX: &str = "GpuPreference=";

/// DirectX `UserGpuPreferences` token selecting OS automatic GPU assignment.
#[cfg(any(target_os = "windows", test))]
const DIRECTX_GPU_PREF_AUTO: &str = "GpuPreference=0;";

/// DirectX `UserGpuPreferences` token forcing integrated / power-saving GPU execution.
#[cfg(any(target_os = "windows", test))]
const DIRECTX_GPU_PREF_POWER_SAVING: &str = "GpuPreference=1;";

/// DirectX `UserGpuPreferences` token forcing discrete / high-performance GPU execution.
#[cfg(any(target_os = "windows", test))]
const DIRECTX_GPU_PREF_HIGH_PERF: &str = "GpuPreference=2;";

/// Numeric DirectX preference code representing integrated / power-saving GPU selection.
#[cfg(any(target_os = "windows", test))]
const DIRECTX_GPU_CODE_INTEGRATED: u8 = 1;

/// Numeric DirectX preference code representing discrete / high-performance GPU selection.
#[cfg(any(target_os = "windows", test))]
const DIRECTX_GPU_CODE_DISCRETE: u8 = 2;

/// Numeric DirectX preference code representing specific high-performance GPU selection on Windows 11.
#[cfg(any(target_os = "windows", test))]
const DIRECTX_GPU_CODE_SPECIFIC_HIGH_PERF: u8 = 4;

/// Vendor marker associated with synthetic [`config::DEFAULT_SYSTEM_GPU_NAME`] placeholder entries.
#[cfg(any(target_os = "windows", test))]
const DEFAULT_SYSTEM_GPU_VENDOR: &str = "System";

/// Lowest unprivileged TCP port permitted for Sunshine streaming port overrides.
#[cfg(target_os = "windows")]
const MIN_UNPRIVILEGED_PORT: u16 = 1024;

/// Sanitizes an optional configuration identifier (service name, scheduled task name, or VDD slot),
/// falling back to `default` if unset or containing unsafe characters.
#[cfg(target_os = "windows")]
fn resolve_windows_identifier(custom: Option<&str>, default: &'static str) -> String {
    if let Some(raw) = custom {
        if !raw.chars().any(|c| c.is_control()) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('-') && !trimmed.starts_with('/') {
                return trimmed.to_string();
            }
        }
    }
    default.to_string()
}

/// Resolves the primary and secondary Sunshine HTTPS administration web ports from
/// `sunshine.conf` and user preferences.
#[cfg(target_os = "windows")]
fn resolve_windows_sunshine_web_ports(prefs: &system_info::AppPathPreferences) -> (u16, u16) {
    let (_, primary_base_port, _) = system_info::read_sunshine_config_info();
    let primary_web = primary_base_port.saturating_add(config::SUNSHINE_WEB_PORT_OFFSET);
    let secondary_base = prefs
        .sunshine_secondary_port
        .filter(|&p| p >= MIN_UNPRIVILEGED_PORT)
        .unwrap_or(config::SUNSHINE_SECONDARY_PORT);
    let secondary_web = secondary_base.saturating_add(config::SUNSHINE_WEB_PORT_OFFSET);
    (primary_web, secondary_web)
}

/// Manager providing Windows native display creation, VDD PnP control, and Moonlight client execution.
pub struct WinDisplayManager;

impl WinDisplayManager {
    /// Discovers the Moonlight executable via `system_info::find_moonlight_binary()` or standard installation directories.
    pub fn find_moonlight_exe() -> Option<PathBuf> {
        system_info::find_moonlight_binary().or_else(|| {
            #[cfg(target_os = "windows")]
            {
                find_moonlight_legacy_dir_windows()
            }
            #[cfg(not(target_os = "windows"))]
            {
                None
            }
        })
    }

    /// Resolves an existing Moonlight host slot non-destructively and launches `Moonlight.exe`.
    ///
    /// # Arguments
    /// - `mac_ip`: Target host IPv4 address.
    /// - `port`: Sunshine web/RTSP port.
    /// - `host_name`: Target host display name.
    /// - `width`: Stream width in pixels.
    /// - `height`: Stream height in pixels.
    /// - `fps`: Refresh rate in Hertz.
    /// - `bitrate_kbps`: Maximum bitrate in kilobits per second.
    /// - `audio_on_host`: Whether audio is retained on host.
    pub fn start_moonlight_client(
        mac_ip: &str,
        port: u16,
        host_name: &str,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_kbps: u32,
        audio_on_host: bool,
        hdr: bool,
    ) -> Result<()> {
        if !system_info::is_valid_ipv4(mac_ip) {
            anyhow::bail!("Invalid host IPv4 address for Moonlight: {}", mac_ip);
        }

        let exe = Self::find_moonlight_exe().context("Moonlight.exe not found on Windows")?;

        // 1. Stop existing Moonlight cleanly before refreshing registry so QSettings does not race
        let _ = Self::stop_moonlight_client();

        // 2. Resolve existing paired slot non-destructively and refresh IP only if changed
        let target = resolve_or_refresh_win_moonlight_slot(mac_ip, port, host_name)
            .trim()
            .to_string();
        if target.is_empty() || target.starts_with('-') || target.chars().any(|c| c.is_control()) {
            anyhow::bail!("Invalid Moonlight host target '{}'", target);
        }

        // 3. Build CLI arguments (mask & !1 forces even pixel dimensions required by H.264/HEVC)
        let app_name = system_info::resolve_moonlight_app_name();
        let w = width.clamp(config::MIN_DISPLAY_WIDTH, config::MAX_DISPLAY_WIDTH) & !1;
        let h = height.clamp(config::MIN_DISPLAY_HEIGHT, config::MAX_DISPLAY_HEIGHT) & !1;
        let res_arg = format!("{}x{}", w, h);
        let fps_arg = fps
            .clamp(config::MIN_DISPLAY_FPS, config::MAX_DISPLAY_FPS)
            .to_string();
        let bitrate_arg = bitrate_kbps
            .clamp(config::MIN_BITRATE_KBPS, config::MAX_BITRATE_KBPS)
            .to_string();

        let mut cmd = Command::new(&exe);
        cmd.args([
            "stream",
            &target,
            &app_name,
            "--resolution",
            &res_arg,
            "--fps",
            &fps_arg,
            "--bitrate",
            &bitrate_arg,
            "--display-mode",
            "fullscreen",
            "--no-vsync",
            "--no-frame-pacing",
            // Exit Moonlight cleanly once the remote Sunshine session terminates.
            "--quit-after",
        ]);
        if audio_on_host {
            cmd.arg("--audio-on-host");
        }
        if hdr {
            cmd.arg("--hdr");
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let child = cmd
            .spawn()
            .with_context(|| format!("Failed to spawn {}", exe.display()))?;
        let pid = child.id();
        *OWNED_MOONLIGHT_PROCESS.lock().unwrap_or_else(|e| e.into_inner()) = Some(child);
        info!(
            "Launched Moonlight on Windows (PID {}) -> '{}' ({}:{}) at {} @ {}Hz",
            pid, target, mac_ip, port, res_arg, fps_arg
        );
        Ok(())
    }

    /// Stops the Integrator-owned Moonlight client process on Windows without killing external processes (SEC-1D-16).
    pub fn stop_moonlight_client() -> Result<()> {
        let mut lock = OWNED_MOONLIGHT_PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut child) = lock.take() {
            let pid = child.id();
            info!("Stopping Integrator-owned Moonlight client process (PID {})", pid);
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
                let _ = child.wait();
            }
            info!("Stopped Integrator-owned Moonlight client on Windows (PID {})", pid);
        }
        Ok(())
    }

    /// Discovers and enables any Virtual Display Driver PnP adapters and ensures Sunshine is running.
    pub fn enable_vdd_device() -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            let prefs = system_info::load_path_preferences();
            let schtasks = system_info::system32_exe("schtasks.exe");

            // 1. Discover virtual display PnP devices dynamically, clamp VDD XML to 1 monitor, and enable
            ensure_single_monitor_vdd_config();
            let all_vdd_devices = discover_vdd_pnp_devices();
            let vdd_devices = select_managed_vdd_devices(&all_vdd_devices);
            cache_managed_vdd_instances(&vdd_devices);
            if vdd_devices.is_empty() {
                info!("No standalone virtual display PnP adapter found (Apollo/native Sunshine mode)");
            } else {
                for dev in &vdd_devices {
                    if !dev.status.eq_ignore_ascii_case("OK") {
                        set_pnp_device_enabled(&dev.instance_id, true)?;
                        wait_for_pnp_device_status(&dev.instance_id, true, Duration::from_millis(2000));
                    }
                    info!(
                        "Virtual display adapter ready: {} ({})",
                        dev.instance_id, dev.friendly_name
                    );
                }
            }

            // 2. Ensure Sunshine host service, secondary task, or binary is running
            ensure_sunshine_running(&prefs)?;

            // Clear any lingering stream sessions on Sunshine web APIs to guarantee clean connection state
            let (primary_web_port, secondary_web_port) = resolve_windows_sunshine_web_ports(&prefs);
            Self::call_sunshine_api(secondary_web_port, config::SUNSHINE_API_CLOSE_PATH);
            if primary_web_port != secondary_web_port {
                Self::call_sunshine_api(primary_web_port, config::SUNSHINE_API_CLOSE_PATH);
            }

            // 3. Attach configured virtual display slot via VddCtl.exe if present, else optional marker
            let vdd_slot =
                resolve_windows_identifier(prefs.vdd_slot.as_deref(), config::VDD_DEFAULT_SLOT);
            if let Some(vdd_ctl) = find_vdd_ctl() {
                let status = hidden_cmd(&vdd_ctl)
                    .args(["join", &vdd_slot])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .with_context(|| format!("Failed to invoke {}", vdd_ctl.display()))?;
                if !status.success() {
                    anyhow::bail!(
                        "{} join {} exited with status {}",
                        vdd_ctl.display(),
                        vdd_slot,
                        status
                    );
                }
                info!(
                    "Attached virtual display slot {} via {}",
                    vdd_slot,
                    vdd_ctl.display()
                );
            } else if !vdd_devices.is_empty() {
                system_info::atomic_write_private(
                    &system_info::app_data_dir().join(config::WIN_VDD_ACTIVE_MARKER),
                    vdd_slot.as_bytes(),
                )?;
            }

            // 4. Start dynamic watcher only if that scheduled task exists
            let watcher_task = resolve_windows_identifier(
                prefs.vdd_watcher_task_name.as_deref(),
                config::VDD_DYNAMIC_WATCHER_TASK,
            );
            if scheduled_task_exists(&watcher_task) {
                let status = hidden_cmd(&schtasks)
                    .args(["/Run", "/TN", &watcher_task])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                if let Ok(s) = status {
                    if !s.success() {
                        warn!("Scheduled task {} exited with {}", watcher_task, s);
                    }
                }
            }
        }
        info!("Enabled Virtual Display Driver on Windows");
        Ok(())
    }

    /// Dispatches an administrative POST request to the local Sunshine REST API.
    ///
    /// Resolves credentials dynamically via [`system_info::resolve_sunshine_api_credentials`]
    /// and pipes them to `curl.exe -K -` over `stdin` so secrets never appear on process `argv`.
    /// Skips execution cleanly if no credentials are configured.
    ///
    /// # Arguments
    /// - `web_port`: Sunshine web administration port (e.g. [`config::SUNSHINE_DEFAULT_WEB_PORT`]).
    /// - `path`: API endpoint path (e.g. [`config::SUNSHINE_API_CLOSE_PATH`]).
    pub fn call_sunshine_api(web_port: u16, path: &str) {
        #[cfg(target_os = "windows")]
        {
            let Some((user, pass)) = system_info::resolve_sunshine_api_credentials() else {
                debug!(
                    "Skipping Windows Sunshine API POST to {}:{} (no Sunshine API credentials configured)",
                    web_port, path
                );
                return;
            };
            let curl_exe = system_info::system32_exe("curl.exe");
            let url = format!("https://{}:{}{}", Ipv4Addr::LOCALHOST, web_port, path);
            let auth_cfg = system_info::format_curl_basic_auth_config(&user, &pass);
            if let Ok(mut child) = hidden_cmd(&curl_exe)
                .args([
                    "-s",
                    "-k",
                    "-m",
                    SUNSHINE_API_TIMEOUT_SECS,
                    "-K",
                    "-",
                    "-X",
                    "POST",
                    &url,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(auth_cfg.as_bytes());
                }
                let _ = child.wait();
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (web_port, path);
        }
    }

    /// Gracefully detaches all Virtual Display Driver slots, stops background watchers, and
    /// disables managed standalone VDD PnP adapters so physical external displays are unaffected.
    pub fn disable_vdd_device() -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            let prefs = system_info::load_path_preferences();
            let _ = std::fs::remove_file(
                system_info::app_data_dir().join(config::WIN_VDD_ACTIVE_MARKER),
            );

            // Stop VddDynamicWatcher first so it cannot re-attach or reapply stale display topologies.
            let watcher_task = resolve_windows_identifier(
                prefs.vdd_watcher_task_name.as_deref(),
                config::VDD_DYNAMIC_WATCHER_TASK,
            );
            if scheduled_task_exists(&watcher_task) {
                let schtasks = system_info::system32_exe("schtasks.exe");
                let _ = hidden_cmd(&schtasks)
                    .args(["/End", "/TN", &watcher_task])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }

            // Terminate any active streaming sessions and clear Sunshine display persistence if listening.
            let (primary_web_port, secondary_web_port) = resolve_windows_sunshine_web_ports(&prefs);
            if is_local_port_listening(secondary_web_port) {
                Self::call_sunshine_api(secondary_web_port, config::SUNSHINE_API_CLOSE_PATH);
                Self::call_sunshine_api(
                    secondary_web_port,
                    config::SUNSHINE_API_RESET_PERSISTENCE_PATH,
                );
            }
            if primary_web_port != secondary_web_port && is_local_port_listening(primary_web_port) {
                Self::call_sunshine_api(primary_web_port, config::SUNSHINE_API_CLOSE_PATH);
                Self::call_sunshine_api(
                    primary_web_port,
                    config::SUNSHINE_API_RESET_PERSISTENCE_PATH,
                );
            }

            let managed_devices = select_managed_vdd_devices(&discover_vdd_pnp_devices());
            cache_managed_vdd_instances(&managed_devices);
            let any_pnp_active = managed_devices
                .iter()
                .any(|d| d.status.eq_ignore_ascii_case("OK"));

            let vdd_slot =
                resolve_windows_identifier(prefs.vdd_slot.as_deref(), config::VDD_DEFAULT_SLOT);
            let mut first_err: Option<anyhow::Error> = None;
            if let Some(vdd_ctl) = find_vdd_ctl() {
                let slot0_marker = vdd_ctl.parent().map(|d| d.join("slot0.active"));
                let slot1_marker = vdd_ctl
                    .parent()
                    .map(|d| d.join(config::VDD_SLOT1_ACTIVE_MARKER));
                let has_slot_markers = slot0_marker.as_ref().is_some_and(|p| p.exists())
                    || slot1_marker.as_ref().is_some_and(|p| p.exists());

                if any_pnp_active || has_slot_markers {
                    // Prefer `detach-all` so both slot 0 (iPad) and slot 1 (Mac) release before PnP disable.
                    let detached = match hidden_cmd(&vdd_ctl)
                        .args(["detach-all"])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                    {
                        Ok(s) if s.success() => true,
                        _ => false,
                    };

                    if !detached {
                        match hidden_cmd(&vdd_ctl)
                            .args(["leave", &vdd_slot])
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status()
                        {
                            Ok(s) if s.success() => {
                                info!(
                                    "Detached virtual display slot {} via {}",
                                    vdd_slot,
                                    vdd_ctl.display()
                                );
                            }
                            Ok(s) => {
                                first_err.get_or_insert_with(|| {
                                    anyhow::anyhow!(
                                        "{} leave {} exited with {}",
                                        vdd_ctl.display(),
                                        vdd_slot,
                                        s
                                    )
                                });
                            }
                            Err(e) => {
                                first_err.get_or_insert_with(|| e.into());
                            }
                        }
                    } else {
                        info!("Detached all virtual display slots via {}", vdd_ctl.display());
                    }
                }

                for marker in [slot0_marker, slot1_marker].into_iter().flatten() {
                    if marker.exists() {
                        if let Err(e) = std::fs::remove_file(&marker) {
                            warn!("Could not remove {}: {}", marker.display(), e);
                        }
                    }
                }
            }

            // Disable active managed standalone VDD PnP adapters so idle virtual monitors disappear
            // from Windows display topology and cannot mirror or evict real external monitors.
            for dev in &managed_devices {
                if dev.status.eq_ignore_ascii_case("OK") {
                    match set_pnp_device_enabled(&dev.instance_id, false) {
                        Ok(()) => {
                            info!(
                                "Disabled virtual display PnP adapter: {} ({})",
                                dev.instance_id, dev.friendly_name
                            );
                        }
                        Err(e) => {
                            warn!(
                                "Could not disable virtual display PnP adapter {}: {}",
                                dev.instance_id, e
                            );
                            first_err.get_or_insert(e);
                        }
                    }
                }
            }

            if let Some(err) = first_err {
                return Err(err);
            }
            if any_pnp_active {
                info!("Disabled virtual display adapter and slot {} on Windows", vdd_slot);
            }
            Ok(())
        }
        #[cfg(not(target_os = "windows"))]
        {
            Ok(())
        }
    }

    /// Checks if a Virtual Display Driver session/slot is currently active on Windows.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub fn is_vdd_active() -> bool {
        #[cfg(target_os = "windows")]
        {
            if let Some(vdd_ctl) = find_vdd_ctl() {
                if let Some(dir) = vdd_ctl.parent() {
                    if dir.join(config::VDD_SLOT1_ACTIVE_MARKER).exists()
                        || dir.join("slot0.active").exists()
                    {
                        return true;
                    }
                }
            }
            if system_info::app_data_dir()
                .join(config::WIN_VDD_ACTIVE_MARKER)
                .exists()
            {
                return true;
            }
            let managed = select_managed_vdd_devices(&discover_vdd_pnp_devices());
            if managed.iter().any(|d| d.status.eq_ignore_ascii_case("OK")) {
                return true;
            }
        }
        false
    }

    /// Fast, zero-subprocess Win32 `cfgmgr32.dll` check returning whether any managed virtual
    /// display PnP adapter (`ROOT\DISPLAY\...`) is currently started (`DN_STARTED`).
    pub fn is_managed_vdd_started_fast() -> bool {
        #[cfg(target_os = "windows")]
        {
            let cached = MANAGED_VDD_INSTANCE_CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if cached.is_empty() {
                // Default MttVDD PnP IDs checked cleanly if cache hasn't been populated yet.
                return is_pnp_devnode_started(r"ROOT\DISPLAY\0001")
                    || is_pnp_devnode_started(r"ROOT\DISPLAY\0002");
            }
            return cached.iter().any(|id| is_pnp_devnode_started(id));
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }

    /// Reads current GPU preferences for encode and decode dynamically from Sunshine config,
    /// enumerated GPUs, and Windows `UserGpuPreferences`.
    #[cfg(target_os = "windows")]
    pub fn get_gpu_preferences() -> (String, String) {
        let gpus = system_info::enumerate_gpus();
        let (_, _, adapter_name) = system_info::read_sunshine_config_info();

        let encode_gpu = if let Some(ref adapter) = adapter_name {
            resolve_label_from_adapter(adapter, &gpus)
        } else if let Some(conf_path) = system_info::find_sunshine_conf() {
            std::fs::read_to_string(&conf_path)
                .ok()
                .and_then(|c| parse_sunshine_encoder(&c))
                .map(|enc| match enc.as_str() {
                    "nvenc" => "nvidia".to_string(),
                    "amdvce" | "amf" | "amd" => "amd".to_string(),
                    "quicksync" => "intel".to_string(),
                    "auto" => "auto".to_string(),
                    other => other.to_string(),
                })
                .unwrap_or_else(|| {
                    system_info::find_sunshine_binary()
                        .and_then(|bin| query_user_gpu_preference(&bin))
                        .map(|pref| gpu_label_for_preference(pref, &gpus))
                        .unwrap_or_else(|| "auto".to_string())
                })
        } else {
            system_info::find_sunshine_binary()
                .and_then(|bin| query_user_gpu_preference(&bin))
                .map(|pref| gpu_label_for_preference(pref, &gpus))
                .unwrap_or_else(|| "auto".to_string())
        };

        let moonlight_exe =
            system_info::find_moonlight_binary().or_else(find_moonlight_legacy_dir_windows);
        let decode_gpu = moonlight_exe
            .and_then(|bin| query_user_gpu_preference(&bin))
            .map(|pref| gpu_label_for_preference(pref, &gpus))
            .unwrap_or_else(|| "auto".to_string());

        (encode_gpu, decode_gpu)
    }

    /// Sets GPU preferences on Windows for Sunshine encoder and Moonlight decoder using
    /// live GPU enumeration and dynamic binary/config discovery.
    #[cfg(target_os = "windows")]
    pub fn set_gpu_preferences(encode_gpu: &str, decode_gpu: &str) -> Result<()> {
        let gpus = system_info::enumerate_gpus();

        // 1. Resolve & apply Sunshine encode GPU
        let enc_target = resolve_gpu_target(encode_gpu, &gpus);
        if enc_target.is_auto {
            if let Some(conf_path) = system_info::find_sunshine_conf() {
                update_sunshine_conf_encoder(&conf_path, None, true).with_context(|| {
                    format!("Failed to reset GPU keys in {}", conf_path.display())
                })?;
            }
        } else {
            if let Some(ref adapter_name) = enc_target.adapter_name {
                system_info::write_sunshine_adapter_name(adapter_name)
                    .context("Could not update Sunshine adapter_name")?;
            }
            if let Some(conf_path) = system_info::find_sunshine_conf() {
                update_sunshine_conf_encoder(&conf_path, enc_target.encoder, false)
                    .with_context(|| {
                        format!("Failed to update encoder in {}", conf_path.display())
                    })?;
            }
        }

        if let Some(sunshine_exe) = system_info::find_sunshine_binary() {
            set_user_gpu_preference(&sunshine_exe, enc_target.reg_pref)?;
        }

        // 2. Resolve & apply Moonlight decode GPU
        let dec_target = resolve_gpu_target(decode_gpu, &gpus);
        let moonlight_exe =
            system_info::find_moonlight_binary().or_else(find_moonlight_legacy_dir_windows);
        if let Some(moonlight_path) = moonlight_exe {
            set_user_gpu_preference(&moonlight_path, dec_target.reg_pref)?;
        }

        info!(
            "Updated Windows GPU routing: Encode GPU [{}] (adapter={:?}, {}), Decode GPU [{}] ({})",
            encode_gpu,
            enc_target.adapter_name,
            enc_target.reg_pref,
            decode_gpu,
            dec_target.reg_pref
        );
        Ok(())
    }
}

/// Helper function creating a `Command` configured with `CREATE_NO_WINDOW` on Windows.
#[cfg(target_os = "windows")]
fn hidden_cmd(program: impl AsRef<std::ffi::OsStr>) -> Command {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// Scans standard Program Files and Local AppData paths for legacy Moonlight installations.
#[cfg(target_os = "windows")]
fn find_moonlight_legacy_dir_windows() -> Option<PathBuf> {
    for env_key in WINDOWS_MOONLIGHT_LEGACY_ENV_KEYS {
        if let Ok(base) = std::env::var(env_key) {
            let base_path = PathBuf::from(base);
            for rel in WINDOWS_MOONLIGHT_LEGACY_REL_PATHS {
                let candidate = base_path.join(rel);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

/// Discovers `VddCtl.exe` strictly inside authenticated system root and Program Files locations.
#[cfg(target_os = "windows")]
fn find_vdd_ctl() -> Option<PathBuf> {
    // 1. Dedicated VirtualDisplayDriver root installation directory
    let sys_drive = system_info::windows_system_drive();
    let primary = PathBuf::from(&sys_drive).join(config::VDD_CTL_REL_PATH);
    if primary.is_file() {
        return Some(primary);
    }

    // 2. Protected Program Files locations
    for env_key in WINDOWS_PROGRAM_FILES_ENV_KEYS {
        if let Ok(base) = std::env::var(env_key) {
            let trimmed = base.trim();
            if trimmed.is_empty() {
                continue;
            }
            let candidate = PathBuf::from(trimmed).join(config::VDD_CTL_REL_PATH);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Verifies whether a named Windows Scheduled Task is registered.
#[cfg(target_os = "windows")]
fn scheduled_task_exists(task_name: &str) -> bool {
    hidden_cmd(&system_info::system32_exe("schtasks.exe"))
        .args(["/Query", "/TN", task_name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Checks whether the configured Sunshine Windows Service is running via `sc.exe query`.
#[cfg(target_os = "windows")]
fn is_sunshine_service_active(service_name: &str) -> bool {
    if let Ok(out) = hidden_cmd(&system_info::system32_exe("sc.exe"))
        .args(["query", service_name])
        .output()
    {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout).to_ascii_uppercase();
            return txt.contains("RUNNING") || txt.contains("START_PENDING");
        }
    }
    false
}

/// Checks whether a process with `image_name` is running via `tasklist.exe`.
#[cfg(target_os = "windows")]
fn is_image_running(image_name: &str) -> bool {
    let filter = format!("IMAGENAME eq {}", image_name);
    if let Ok(out) = hidden_cmd(&system_info::system32_exe("tasklist.exe"))
        .args(["/FI", &filter, "/NH"])
        .output()
    {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            return txt.contains(&image_name.to_ascii_lowercase());
        }
    }
    false
}

/// Checks whether `sunshine.exe` process is active.
#[cfg(target_os = "windows")]
fn is_sunshine_process_running() -> bool {
    is_image_running(SUNSHINE_WINDOWS_IMAGE_NAME)
}

/// Ensures that Sunshine is active by checking service status, scheduled task, or starting the binary.
#[cfg(target_os = "windows")]
fn ensure_sunshine_running(prefs: &system_info::AppPathPreferences) -> Result<()> {
    let sc_exe = system_info::system32_exe("sc.exe");
    let schtasks = system_info::system32_exe("schtasks.exe");
    let service_name = resolve_windows_identifier(
        prefs.sunshine_service_name.as_deref(),
        config::SUNSHINE_SERVICE_NAME,
    );
    let secondary_task = resolve_windows_identifier(
        prefs.sunshine_secondary_task_name.as_deref(),
        config::SUNSHINE_SECONDARY_TASK_NAME,
    );

    let mut svc_started = hidden_cmd(&sc_exe)
        .args(["start", &service_name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if scheduled_task_exists(&secondary_task) {
        let status = hidden_cmd(&schtasks)
            .args(["/Run", "/TN", &secondary_task])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .with_context(|| format!("Failed to launch {} scheduled task", secondary_task))?;
        if !status.success() {
            anyhow::bail!("Scheduled task {} exited with {}", secondary_task, status);
        }
        return Ok(());
    }

    if !svc_started && !is_sunshine_service_active(&service_name) && !is_sunshine_process_running() {
        let safe_svc = service_name.replace('"', "");
        if run_elevated_command(&sc_exe, &format!("start \"{}\"", safe_svc), 8_000).is_ok() {
            svc_started = true;
        }
    }

    if svc_started || is_sunshine_service_active(&service_name) || is_sunshine_process_running() {
        return Ok(());
    }

    if let Some(bin) = system_info::find_sunshine_binary() {
        let mut cmd = hidden_cmd(&bin);
        if let Some(dir) = bin.parent() {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = cmd
            .spawn()
            .with_context(|| format!("Failed to spawn Sunshine {}", bin.display()))?;
        let pid = child.id();
        *OWNED_SUNSHINE_PROCESS.lock().unwrap_or_else(|e| e.into_inner()) = Some(child);
        info!("Started Sunshine binary ({}) with owned PID {}", bin.display(), pid);
        return Ok(());
    }

    anyhow::bail!(
        "Neither {} task, {}, nor {} binary found",
        secondary_task,
        service_name,
        SUNSHINE_WINDOWS_IMAGE_NAME
    )
}

/// Filters discovered virtual display adapters down to those owned/managed by Integrator,
/// avoiding disabling background third-party Parsec adapters when a standalone VDD is present.
#[cfg(any(target_os = "windows", test))]
fn select_managed_vdd_devices(devices: &[VddPnpDevice]) -> Vec<VddPnpDevice> {
    let non_parsec: Vec<VddPnpDevice> = devices
        .iter()
        .filter(|d| !d.friendly_name.to_ascii_lowercase().contains("parsec"))
        .cloned()
        .collect();
    if !non_parsec.is_empty() {
        non_parsec
    } else {
        devices.to_vec()
    }
}

/// Validates `pnputil.exe` execution results (checking output text because `pnputil.exe`
/// can return exit code `0` even when reporting `Access is denied` or `Failed to ...`).
#[cfg(any(target_os = "windows", test))]
fn pnputil_output_succeeded(exit_success: bool, stdout: &str, stderr: &str) -> bool {
    if !exit_success {
        return false;
    }
    let combined = format!("{}\n{}", stdout, stderr).to_ascii_lowercase();
    !combined.contains("access is denied")
        && !combined.contains("failed to ")
        && !combined.contains("administrator")
}

/// Records managed VDD instance IDs for fast zero-subprocess `cfgmgr32.dll` status polling.
#[cfg(target_os = "windows")]
fn cache_managed_vdd_instances(devices: &[VddPnpDevice]) {
    let mut guard = MANAGED_VDD_INSTANCE_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if !devices.is_empty() {
        *guard = devices.iter().map(|d| d.instance_id.clone()).collect();
    }
}

/// Queries `cfgmgr32.dll` (`CM_Locate_DevNodeW` + `CM_Get_DevNode_Status`) to determine whether a
/// PnP device instance is actively started (`DN_STARTED = 0x08`) without spawning PowerShell.
#[cfg(target_os = "windows")]
fn is_pnp_devnode_started(instance_id: &str) -> bool {
    const CR_SUCCESS: u32 = 0;
    const DN_STARTED: u32 = 0x0000_0008;

    #[link(name = "cfgmgr32")]
    extern "system" {
        fn CM_Locate_DevNodeW(
            pdn_dev_inst: *mut u32,
            p_device_id: *const u16,
            ul_flags: u32,
        ) -> u32;
        fn CM_Get_DevNode_Status(
            pul_status: *mut u32,
            pul_problem_number: *mut u32,
            dn_dev_inst: u32,
            ul_flags: u32,
        ) -> u32;
    }

    let id_w = to_wide_z(instance_id);
    let mut dev_inst: u32 = 0;
    let mut status: u32 = 0;
    let mut problem: u32 = 0;
    // SAFETY: `id_w` is NUL-terminated UTF-16 and output pointers reference stack `u32` locals.
    unsafe {
        if CM_Locate_DevNodeW(&mut dev_inst, id_w.as_ptr(), 0) != CR_SUCCESS {
            return false;
        }
        if CM_Get_DevNode_Status(&mut status, &mut problem, dev_inst, 0) != CR_SUCCESS {
            return false;
        }
    }
    (status & DN_STARTED) != 0
}

/// Rewrites MttVDD `<count>N</count>` XML (`N > 1`) down to `<count>1</count>` so enabling VDD
/// exposes at most one virtual display instead of colliding two virtual monitors with external displays.
#[cfg(any(target_os = "windows", test))]
fn normalize_vdd_settings_single_monitor(xml: &str) -> Option<String> {
    let start_tag = "<count>";
    let end_tag = "</count>";
    let start = xml.find(start_tag)?;
    let val_start = start + start_tag.len();
    let rel_end = xml[val_start..].find(end_tag)?;
    let count_val: u32 = xml[val_start..val_start + rel_end].trim().parse().ok()?;
    if count_val <= 1 {
        return None;
    }
    let mut updated = String::with_capacity(xml.len());
    updated.push_str(&xml[..val_start]);
    updated.push('1');
    updated.push_str(&xml[val_start + rel_end..]);
    Some(updated)
}

/// Ensures `vdd_settings.xml` configures at most one virtual display monitor before enabling VDD.
#[cfg(target_os = "windows")]
fn ensure_single_monitor_vdd_config() {
    let Some(vdd_ctl) = find_vdd_ctl() else {
        return;
    };
    let Some(dir) = vdd_ctl.parent() else {
        return;
    };
    let xml_path = dir.join("vdd_settings.xml");
    let Ok(raw) = std::fs::read_to_string(&xml_path) else {
        return;
    };
    if let Some(updated) = normalize_vdd_settings_single_monitor(&raw) {
        if let Err(e) = system_info::atomic_write_private(&xml_path, updated.as_bytes()) {
            warn!("Could not clamp {} to single monitor count: {}", xml_path.display(), e);
        } else {
            info!("Clamped {} virtual monitor count to 1", xml_path.display());
        }
    }
}

/// Checks whether a local TCP port on `127.0.0.1` is currently accepting connections.
#[cfg(target_os = "windows")]
fn is_local_port_listening(port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(40)).is_ok()
}

/// Win32 `SHELLEXECUTEINFOW` structure (`112` bytes on x64) for `ShellExecuteExW` UAC fallback.
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
struct ShellExecuteInfoW {
    cb_size: u32,
    f_mask: u32,
    hwnd: *mut std::ffi::c_void,
    lp_verb: *const u16,
    lp_file: *const u16,
    lp_parameters: *const u16,
    lp_directory: *const u16,
    n_show: i32,
    h_inst_app: *mut std::ffi::c_void,
    lp_id_list: *mut std::ffi::c_void,
    lp_class: *const u16,
    hkey_class: *mut std::ffi::c_void,
    dw_hot_key: u32,
    h_icon_or_monitor: *mut std::ffi::c_void,
    h_process: *mut std::ffi::c_void,
}

/// Converts a Rust string to a NUL-terminated UTF-16 buffer for Win32 `W` APIs.
#[cfg(target_os = "windows")]
fn to_wide_z(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Runs a privileged Windows executable hidden via `ShellExecuteExW` (`"runas"`) and waits for completion.
#[cfg(target_os = "windows")]
fn run_elevated_command(program: &std::path::Path, params: &str, timeout_ms: u32) -> Result<()> {
    use std::ffi::c_void;
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SEE_MASK_FLAG_NO_UI: u32 = 0x0000_0400;
    const SW_HIDE: i32 = 0;

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    let verb_w = to_wide_z("runas");
    let file_w = to_wide_z(&program.to_string_lossy());
    let params_w = to_wide_z(params);

    let mut sei: ShellExecuteInfoW = unsafe { std::mem::zeroed() };
    sei.cb_size = std::mem::size_of::<ShellExecuteInfoW>() as u32;
    sei.f_mask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    sei.lp_verb = verb_w.as_ptr();
    sei.lp_file = file_w.as_ptr();
    sei.lp_parameters = params_w.as_ptr();
    sei.n_show = SW_HIDE;

    if unsafe { ShellExecuteExW(&mut sei) } == 0 {
        anyhow::bail!(
            "Elevated execution of {} {} failed (Administrator privileges required)",
            program.display(),
            params
        );
    }

    let mut exit_code: u32 = 1;
    if !sei.h_process.is_null() {
        unsafe {
            WaitForSingleObject(sei.h_process, timeout_ms);
            GetExitCodeProcess(sei.h_process, &mut exit_code);
            CloseHandle(sei.h_process);
        }
    }
    if exit_code != 0 {
        anyhow::bail!(
            "Elevated {} {} exited with code {}",
            program.display(),
            params,
            exit_code
        );
    }
    Ok(())
}

/// Enables or disables a Windows PnP display adapter using `pnputil.exe`, falling back to
/// [`run_elevated_command`] when `Integrator.exe` runs unelevated (`asInvoker`).
#[cfg(target_os = "windows")]
fn set_pnp_device_enabled(instance_id: &str, enable: bool) -> Result<()> {
    let pnputil = system_info::system32_exe("pnputil.exe");
    let verb_flag = if enable { "/enable-device" } else { "/disable-device" };

    if let Ok(out) = hidden_cmd(&pnputil)
        .args([verb_flag, instance_id])
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if pnputil_output_succeeded(out.status.success(), &stdout, &stderr) {
            return Ok(());
        }
    }

    let safe_id = instance_id.replace('"', "");
    run_elevated_command(&pnputil, &format!("{} \"{}\"", verb_flag, safe_id), 10_000)?;

    if wait_for_pnp_device_status(instance_id, enable, Duration::from_millis(2000)) {
        Ok(())
    } else {
        anyhow::bail!(
            "Virtual display adapter {} did not reach expected PnP state (enable={})",
            instance_id,
            enable
        )
    }
}

/// Polls `Get-PnpDevice` briefly until the adapter reflects `expect_ok`.
#[cfg(target_os = "windows")]
fn wait_for_pnp_device_status(instance_id: &str, expect_ok: bool, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let devs = discover_vdd_pnp_devices();
        if let Some(dev) = devs
            .iter()
            .find(|d| d.instance_id.eq_ignore_ascii_case(instance_id))
        {
            let is_ok = dev.status.eq_ignore_ascii_case("OK");
            if is_ok == expect_ok {
                return true;
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

/// Enumerates display adapters using PowerShell `Get-PnpDevice -Class Display` and parses virtual adapters.
#[cfg(target_os = "windows")]
fn discover_vdd_pnp_devices() -> Vec<VddPnpDevice> {
    let ps_exe = system_info::system32_exe(config::POWERSHELL_SYSTEM32_REL_PATH);
    let ps_script = "Get-PnpDevice -Class Display -ErrorAction SilentlyContinue | ForEach-Object { \"$($_.InstanceId -replace '[\\r\\n\\|]',' ')|$(($_.FriendlyName) -replace '[\\r\\n\\|]',' ')|$(($_.Name) -replace '[\\r\\n\\|]',' ')|$($_.Status -replace '[\\r\\n\\|]',' ')\" }";
    let Ok(out) = hidden_cmd(&ps_exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ps_script,
        ])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_vdd_pnp_devices(&String::from_utf8_lossy(&out.stdout))
}

/// Non-destructively locates or updates the Moonlight host registry entry on Windows.
#[cfg(target_os = "windows")]
fn resolve_or_refresh_win_moonlight_slot(mac_ip: &str, port: u16, host_name: &str) -> String {
    let reg_exe = system_info::system32_exe("reg.exe");
    let Ok(out) = hidden_cmd(&reg_exe)
        .args(["query", MOONLIGHT_HOSTS_REG_KEY, "/s"])
        .output()
    else {
        return mac_ip.to_string();
    };
    if !out.status.success() {
        return mac_ip.to_string();
    }

    // Lossy UTF-8 conversion safely handles non-UTF8 Windows ANSI/OEM codepage hostnames without failing.
    let text = String::from_utf8_lossy(&out.stdout);
    let slots = parse_moonlight_hosts_reg(&text);
    let Some(slot) = select_moonlight_host_slot(&slots, mac_ip, port, host_name) else {
        return mac_ip.to_string();
    };

    let clean_ip = mac_ip.trim();
    if !clean_ip.is_empty() && system_info::is_valid_ipv4(clean_ip) {
        let local_changed = slot.localaddress != clean_ip;
        let manual_changed = (!slot.manualaddress.is_empty() && slot.manualaddress != clean_ip)
            || (local_changed && slot.manualaddress != clean_ip);
        let hname_trimmed = slot.hostname.trim();
        let hname_is_stale_ip = !hname_trimmed.is_empty()
            && system_info::is_valid_ipv4(hname_trimmed)
            && hname_trimmed != clean_ip;

        if local_changed {
            let _ = hidden_cmd(&reg_exe)
                .args([
                    "add",
                    &slot.reg_key,
                    "/v",
                    "localaddress",
                    "/t",
                    "REG_SZ",
                    "/d",
                    clean_ip,
                    "/f",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        if manual_changed {
            let _ = hidden_cmd(&reg_exe)
                .args([
                    "add",
                    &slot.reg_key,
                    "/v",
                    "manualaddress",
                    "/t",
                    "REG_SZ",
                    "/d",
                    clean_ip,
                    "/f",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        if hname_is_stale_ip {
            let _ = hidden_cmd(&reg_exe)
                .args([
                    "add",
                    &slot.reg_key,
                    "/v",
                    "hostname",
                    "/t",
                    "REG_SZ",
                    "/d",
                    clean_ip,
                    "/f",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        if local_changed || manual_changed || hname_is_stale_ip {
            info!(
                "Refreshed Moonlight registry slot '{}' ({}) IP -> {}",
                slot.reg_key,
                if slot.hostname.is_empty() {
                    clean_ip
                } else {
                    &slot.hostname
                },
                clean_ip
            );
        }
    }

    resolve_win_moonlight_launch_target(slot, clean_ip)
}

#[cfg(not(target_os = "windows"))]
fn resolve_or_refresh_win_moonlight_slot(mac_ip: &str, _port: u16, _host_name: &str) -> String {
    mac_ip.to_string()
}

/// Reads the raw `REG_SZ` preference string for an executable path from `UserGpuPreferences`.
#[cfg(target_os = "windows")]
fn query_user_gpu_preference_raw(exe_path: &std::path::Path) -> Option<String> {
    let exe_str = exe_path.to_string_lossy();
    let reg_exe = system_info::system32_exe("reg.exe");
    let output = hidden_cmd(&reg_exe)
        .args(["query", DIRECTX_GPU_PREFS_KEY, "/v", exe_str.as_ref()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    extract_reg_sz_value_data(&text)
}

/// Extracts the numeric GPU preference code (1: Integrated, 2/4: Discrete) from a raw preference string.
#[cfg(target_os = "windows")]
fn query_user_gpu_preference(exe_path: &std::path::Path) -> Option<u8> {
    let text = query_user_gpu_preference_raw(exe_path)?;
    parse_user_gpu_preference_value(&text)
}

/// Sets or updates the GPU preference token in `UserGpuPreferences`, preserving other existing settings.
#[cfg(target_os = "windows")]
fn set_user_gpu_preference(exe_path: &std::path::Path, pref_val: &str) -> Result<()> {
    let existing = query_user_gpu_preference_raw(exe_path);
    let merged = merge_user_gpu_preference_value(existing.as_deref(), pref_val);
    let exe_str = exe_path.to_string_lossy();
    let reg_exe = system_info::system32_exe("reg.exe");
    let status = hidden_cmd(&reg_exe)
        .args([
            "add",
            DIRECTX_GPU_PREFS_KEY,
            "/v",
            exe_str.as_ref(),
            "/t",
            "REG_SZ",
            "/d",
            &merged,
            "/f",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("Failed to update UserGpuPreferences for {}", exe_str))?;
    if !status.success() {
        anyhow::bail!("reg.exe add UserGpuPreferences exited with {}", status);
    }
    Ok(())
}

/// Updates the `encoder` setting and optionally removes `adapter_name` in `sunshine.conf`.
#[cfg(target_os = "windows")]
fn update_sunshine_conf_encoder(
    conf_path: &std::path::Path,
    encoder: Option<&str>,
    remove_adapter: bool,
) -> Result<()> {
    let content = std::fs::read_to_string(conf_path)?;
    if let Some(updated) = update_sunshine_encoder_content(&content, encoder, remove_adapter) {
        system_info::atomic_write_private(conf_path, updated.as_bytes())?;
    }
    Ok(())
}

// ============================================================================
// Pure cross-platform parsing & resolution helpers (unit-tested on all OSes)
// ============================================================================

/// Parsed representation of an existing Moonlight host pairing slot in Windows Registry.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct MoonlightHostSlot {
    /// Full registry key path (e.g. `HKCU\Software\...\hosts\10`).
    reg_key: String,
    /// Configured hostname.
    hostname: String,
    /// Host unique identifier UUID.
    uuid: String,
    /// Local network IP address.
    localaddress: String,
    /// Manual override IP address.
    manualaddress: String,
    /// Remote external IP address.
    remoteaddress: String,
    /// List of configured TCP/UDP ports associated with this host.
    ports: Vec<u16>,
}

/// Splits a single line of `reg.exe query` output into value name and value data.
#[cfg(any(target_os = "windows", test))]
fn split_reg_query_value_line(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    for reg_type in [
        "REG_EXPAND_SZ",
        "REG_MULTI_SZ",
        "REG_DWORD",
        "REG_QWORD",
        "REG_BINARY",
        "REG_SZ",
    ] {
        if let Some(pos) = trimmed.find(reg_type) {
            if pos > 0 && trimmed.as_bytes()[pos - 1].is_ascii_whitespace() {
                let after = &trimmed[pos + reg_type.len()..];
                if after.is_empty() || after.as_bytes()[0].is_ascii_whitespace() {
                    return Some((trimmed[..pos].trim(), after.trim()));
                }
            }
        }
    }
    None
}

/// Extracts the data string from a single-line `REG_SZ` registry query output.
#[cfg(any(target_os = "windows", test))]
fn extract_reg_sz_value_data(reg_output: &str) -> Option<String> {
    for line in reg_output.lines() {
        if let Some((_, val_data)) = split_reg_query_value_line(line) {
            return Some(val_data.to_string());
        }
    }
    None
}

/// Parses the numeric preference code from `GpuPreference=<n>;` in a semicolon-delimited string.
#[cfg(any(target_os = "windows", test))]
fn parse_user_gpu_preference_value(raw: &str) -> Option<u8> {
    for part in raw.split([';', ' ', '\t', '\r', '\n']) {
        let token = part.trim();
        if let Some(val) = token.strip_prefix(DIRECTX_GPU_PREF_PREFIX) {
            if let Ok(code) = val.trim().parse::<u8>() {
                return Some(code);
            }
        }
    }
    None
}

/// Merges a new `GpuPreference=<n>;` token into an existing semicolon-delimited DirectX preference string.
#[cfg(any(target_os = "windows", test))]
fn merge_user_gpu_preference_value(existing_raw: Option<&str>, new_pref: &str) -> String {
    let new_token = new_pref.trim().trim_end_matches(';');
    let mut parts: Vec<String> = Vec::new();
    let mut replaced = false;

    if let Some(existing) = existing_raw {
        for raw_part in existing.split(';') {
            let part = raw_part.trim();
            if part.is_empty() {
                continue;
            }
            if part.starts_with(DIRECTX_GPU_PREF_PREFIX) {
                if !replaced {
                    parts.push(new_token.to_string());
                    replaced = true;
                }
            } else {
                parts.push(part.to_string());
            }
        }
    }

    if !replaced {
        parts.insert(0, new_token.to_string());
    }

    parts.join(";") + ";"
}

/// Parses a 16-bit integer from a decimal or hex (`0x...`) string representation.
#[cfg(any(target_os = "windows", test))]
fn parse_reg_u16(raw: &str) -> Option<u16> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u16>().ok()
    }
}

/// Parses the multi-key output of `reg query ...\Moonlight\hosts /s` into a list of [`MoonlightHostSlot`] structs.
#[cfg(any(target_os = "windows", test))]
fn parse_moonlight_hosts_reg(output: &str) -> Vec<MoonlightHostSlot> {
    let mut slots: Vec<MoonlightHostSlot> = Vec::new();
    let mut current_slot_idx: Option<usize> = None;

    for line in output.lines() {
        let trimmed_end = line.trim_end();
        if trimmed_end.is_empty() {
            continue;
        }

        let lower = trimmed_end.to_ascii_lowercase();
        if trimmed_end.starts_with("HKEY_") || lower.starts_with("hkcu\\") {
            if let Some(pos) = lower.find(r"\moonlight\hosts") {
                let after = &trimmed_end[pos + r"\moonlight\hosts".len()..];
                if let Some(sub) = after.strip_prefix('\\') {
                    if !sub.is_empty() && !sub.contains('\\') {
                        let reg_key = format!(r"{}\{}", MOONLIGHT_HOSTS_REG_KEY, sub);
                        if let Some(idx) = slots.iter().position(|s| s.reg_key == reg_key) {
                            current_slot_idx = Some(idx);
                        } else {
                            slots.push(MoonlightHostSlot {
                                reg_key,
                                ..Default::default()
                            });
                            current_slot_idx = Some(slots.len() - 1);
                        }
                        continue;
                    }
                }
            }
            current_slot_idx = None;
            continue;
        }

        let Some(slot_idx) = current_slot_idx else {
            continue;
        };
        let Some((val_name_raw, val_data)) = split_reg_query_value_line(trimmed_end) else {
            continue;
        };
        let val_name = val_name_raw.to_ascii_lowercase();

        let slot = &mut slots[slot_idx];
        match val_name.as_str() {
            "hostname" => slot.hostname = val_data.to_string(),
            "uuid" => slot.uuid = val_data.to_string(),
            "localaddress" => slot.localaddress = val_data.to_string(),
            "manualaddress" => slot.manualaddress = val_data.to_string(),
            "remoteaddress" => slot.remoteaddress = val_data.to_string(),
            "localport" | "manualport" | "httpport" | "port" => {
                if let Some(p) = parse_reg_u16(val_data) {
                    if p > 0 && !slot.ports.contains(&p) {
                        slot.ports.push(p);
                    }
                }
            }
            _ => {}
        }
    }

    slots
}

/// Normalizes a Moonlight/Sunshine hostname by stripping whitespace, trailing dots, and `.local` mDNS suffixes.
#[cfg(any(target_os = "windows", test))]
fn normalize_moonlight_hostname(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    let lower = trimmed.to_ascii_lowercase();
    if let Some(stripped) = lower.strip_suffix(".local") {
        stripped.trim().to_string()
    } else {
        lower
    }
}

/// Resolves the CLI target identifier to pass to `Moonlight.exe stream <target> <app>` for a matched slot,
/// avoiding stale IPv4 strings stored in `slot.hostname` from a previous topology and avoiding slow UUID WoL timeouts.
#[cfg(any(target_os = "windows", test))]
fn resolve_win_moonlight_launch_target(slot: &MoonlightHostSlot, mac_ip: &str) -> String {
    let clean_ip = mac_ip.trim();
    let hname = slot.hostname.trim();
    let hname_is_stale_ip =
        !hname.is_empty() && system_info::is_valid_ipv4(hname) && hname != clean_ip;
    if !hname.is_empty()
        && !hname_is_stale_ip
        && !hname.starts_with('-')
        && !hname.chars().any(|c| c.is_control())
    {
        hname.to_string()
    } else if !clean_ip.is_empty() && system_info::is_valid_ipv4(clean_ip) {
        clean_ip.to_string()
    } else {
        let uuid = slot.uuid.trim();
        if !uuid.is_empty() && !uuid.starts_with('-') && !uuid.chars().any(|c| c.is_control()) {
            uuid.to_string()
        } else {
            clean_ip.to_string()
        }
    }
}

/// Non-destructively selects the best matching Moonlight host slot based on IP, port, and hostname scoring.
#[cfg(any(target_os = "windows", test))]
fn select_moonlight_host_slot<'a>(
    slots: &'a [MoonlightHostSlot],
    mac_ip: &str,
    port: u16,
    host_name: &str,
) -> Option<&'a MoonlightHostSlot> {
    let clean_ip = mac_ip.trim();
    let wanted_host_norm = normalize_moonlight_hostname(host_name);
    let mut best: Option<&'a MoonlightHostSlot> = None;
    let mut best_score: u8 = 0;
    let mut raw_ip_port_candidates: Vec<&'a MoonlightHostSlot> = Vec::new();

    for slot in slots {
        let ip_match = !clean_ip.is_empty()
            && (slot.localaddress == clean_ip
                || slot.manualaddress == clean_ip
                || slot.remoteaddress == clean_ip);
        let slot_host_norm = normalize_moonlight_hostname(&slot.hostname);
        let name_match = !wanted_host_norm.is_empty()
            && !slot_host_norm.is_empty()
            && slot_host_norm == wanted_host_norm;

        let port_ok_or_empty = port == 0 || slot.ports.is_empty() || slot.ports.contains(&port);
        if port_ok_or_empty
            && (slot.hostname.trim().is_empty()
                || system_info::is_valid_ipv4(slot.hostname.trim()))
        {
            raw_ip_port_candidates.push(slot);
        }

        if !ip_match && !name_match {
            continue;
        }

        // Rank matching slots: 5 = port + hostname, 4 = port + IP, 3 = empty port + hostname,
        // 2 = empty port + IP (or port-unset IP match), 1 = different-port hostname fallback.
        let score = if port > 0 {
            if slot.ports.contains(&port) {
                if name_match {
                    5
                } else {
                    4
                }
            } else if slot.ports.is_empty() {
                if name_match {
                    3
                } else {
                    2
                }
            } else if name_match {
                // Slot specifies a different port; only match as last resort by hostname
                1
            } else {
                0
            }
        } else if name_match {
            3
        } else {
            2
        };

        if score > best_score {
            best_score = score;
            best = Some(slot);
        }
    }

    // Reuse an unlabeled/raw-IP slot only when uniquely present for this port,
    // avoiding cross-routing between distinct servers sharing primary/secondary ports.
    if best.is_none() && raw_ip_port_candidates.len() == 1 {
        return Some(raw_ip_port_candidates[0]);
    }

    best
}

/// Escapes a string for safe inclusion inside PowerShell single-quoted string literals.
#[cfg(test)]
fn ps_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Parsed PnP device descriptor for a Virtual Display Driver adapter.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct VddPnpDevice {
    /// Device instance ID (e.g. `ROOT\DISPLAY\0002`).
    instance_id: String,
    /// Friendly device name (e.g. `Virtual Display Driver`).
    friendly_name: String,
    /// Current PnP operational status (`OK`, `Disabled`, etc.).
    status: String,
}

/// Determines whether a PnP display device matches known virtual display driver signatures.
#[cfg(any(target_os = "windows", test))]
fn is_virtual_display_adapter(instance_id: &str, friendly_name: &str, name: &str) -> bool {
    let combined = format!("{} {}", friendly_name, name).to_ascii_lowercase();
    if combined.contains("basic display") {
        return false;
    }
    let has_vdd_keyword = [
        "virtual display",
        "iddsampledriver",
        "mttvdd",
        "parsec",
        "sudovda",
        "apollo",
        "amyuni",
        "usbmmidd",
        "spacedesk",
        "indirectdisplay",
    ]
    .iter()
    .any(|pat| combined.contains(pat));

    if has_vdd_keyword {
        return true;
    }
    instance_id.to_ascii_uppercase().starts_with(r"ROOT\DISPLAY")
        && (combined.contains("virtual") || combined.contains("vdd") || combined.trim().is_empty())
}

/// Parses the output of `Get-PnpDevice -Class Display` into a list of matching virtual display adapters.
#[cfg(any(target_os = "windows", test))]
fn parse_vdd_pnp_devices(output: &str) -> Vec<VddPnpDevice> {
    let mut devices = Vec::new();
    for line in output.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let parts: Vec<&str> = t.split('|').collect();
        let instance_id = parts.first().map(|s| s.trim()).unwrap_or("");
        if instance_id.is_empty() {
            continue;
        }
        let friendly_name = parts.get(1).map(|s| s.trim()).unwrap_or("");
        let name = parts.get(2).map(|s| s.trim()).unwrap_or("");
        let status = parts.get(3).map(|s| s.trim()).unwrap_or("");

        if is_virtual_display_adapter(instance_id, friendly_name, name) {
            let label = if !friendly_name.is_empty() {
                friendly_name
            } else {
                name
            };
            devices.push(VddPnpDevice {
                instance_id: instance_id.to_string(),
                friendly_name: label.to_string(),
                status: status.to_string(),
            });
        }
    }
    devices
}

/// Target GPU parameters resolved for video encoding or decoding.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedGpuTarget {
    /// Whether automatic selection is enabled.
    is_auto: bool,
    /// Adapter name matching Sunshine's `adapter_name` config parameter.
    adapter_name: Option<String>,
    /// Encoder keyword (e.g. `"nvenc"`, `"amdvce"`, `"quicksync"`).
    encoder: Option<&'static str>,
    /// DirectX registry preference string (e.g. `"GpuPreference=2;"`).
    reg_pref: &'static str,
}

/// Identifies GPU vendor ("nvidia", "amd", "intel", "qualcomm") from vendor and device name strings.
#[cfg(any(target_os = "windows", test))]
fn vendor_key(vendor: &str, name: &str) -> Option<String> {
    let combined = format!("{} {}", vendor, name).to_ascii_lowercase();
    if combined.contains("nvidia")
        || combined.contains("geforce")
        || combined.contains("rtx")
        || combined.contains("gtx")
        || combined.contains("quadro")
    {
        Some("nvidia".to_string())
    } else if combined.contains("amd") || combined.contains("radeon") || combined.contains("firepro") {
        Some("amd".to_string())
    } else if combined.contains("intel")
        || combined.contains("arc")
        || combined.contains("iris")
        || combined.contains("uhd")
    {
        Some("intel".to_string())
    } else if combined.contains("qualcomm")
        || combined.contains("adreno")
        || combined.contains("snapdragon")
    {
        Some("qualcomm".to_string())
    } else {
        None
    }
}

/// Resolves the hardware encoder identifier for a given GPU vendor/name.
#[cfg(any(target_os = "windows", test))]
fn encoder_for_gpu(vendor: &str, name: &str) -> Option<&'static str> {
    match vendor_key(vendor, name).as_deref() {
        Some("nvidia") => Some("nvenc"),
        Some("amd") => Some("amdvce"),
        Some("intel") => Some("quicksync"),
        _ => None,
    }
}

/// Returns the vendor or discrete/integrated label matching a numeric DirectX preference code.
#[cfg(any(target_os = "windows", test))]
fn gpu_label_for_preference(pref_code: u8, gpus: &[system_info::GpuDeviceInfo]) -> String {
    let real_gpus: Vec<&system_info::GpuDeviceInfo> = gpus
        .iter()
        .filter(|g| !(g.vendor == DEFAULT_SYSTEM_GPU_VENDOR && g.name == config::DEFAULT_SYSTEM_GPU_NAME))
        .collect();
    match pref_code {
        DIRECTX_GPU_CODE_DISCRETE | DIRECTX_GPU_CODE_SPECIFIC_HIGH_PERF => real_gpus
            .iter()
            .copied()
            .filter(|g| g.is_discrete)
            .max_by_key(|g| g.vram_mb.unwrap_or(0))
            .and_then(|g| vendor_key(&g.vendor, &g.name))
            .unwrap_or_else(|| "discrete".to_string()),
        DIRECTX_GPU_CODE_INTEGRATED => real_gpus
            .iter()
            .copied()
            .find(|g| !g.is_discrete)
            .and_then(|g| vendor_key(&g.vendor, &g.name))
            .unwrap_or_else(|| "integrated".to_string()),
        _ => "auto".to_string(),
    }
}

/// Resolves a vendor label from an adapter name string and GPU device list.
#[cfg(any(target_os = "windows", test))]
fn resolve_label_from_adapter(adapter: &str, gpus: &[system_info::GpuDeviceInfo]) -> String {
    let adapter_lower = adapter.to_ascii_lowercase();
    if let Some(matched) = gpus.iter().find(|g| {
        !(g.vendor == DEFAULT_SYSTEM_GPU_VENDOR && g.name == config::DEFAULT_SYSTEM_GPU_NAME)
            && (g.name.eq_ignore_ascii_case(adapter)
                || g.name.to_ascii_lowercase().contains(&adapter_lower)
                || adapter_lower.contains(&g.name.to_ascii_lowercase()))
    }) {
        return vendor_key(&matched.vendor, &matched.name).unwrap_or_else(|| {
            if matched.is_discrete {
                "discrete".to_string()
            } else {
                "integrated".to_string()
            }
        });
    }
    vendor_key("", adapter).unwrap_or_else(|| adapter.to_string())
}

/// Resolves target encoder, adapter name, and registry preference from a user selection string.
#[cfg(any(target_os = "windows", test))]
fn resolve_gpu_target(selection: &str, gpus: &[system_info::GpuDeviceInfo]) -> ResolvedGpuTarget {
    let trimmed = selection.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.is_empty() || lower == "auto" || lower == "default" {
        return ResolvedGpuTarget {
            is_auto: true,
            adapter_name: None,
            encoder: None,
            reg_pref: DIRECTX_GPU_PREF_AUTO,
        };
    }

    let real_gpus: Vec<&system_info::GpuDeviceInfo> = gpus
        .iter()
        .filter(|g| !(g.vendor == DEFAULT_SYSTEM_GPU_VENDOR && g.name == config::DEFAULT_SYSTEM_GPU_NAME))
        .collect();

    match lower.as_str() {
        "discrete" | "dgpu" | "high-performance" | "high_performance" => {
            if let Some(gpu) = real_gpus
                .iter()
                .copied()
                .filter(|g| g.is_discrete)
                .max_by_key(|g| g.vram_mb.unwrap_or(0))
            {
                ResolvedGpuTarget {
                    is_auto: false,
                    adapter_name: Some(gpu.name.clone()),
                    encoder: encoder_for_gpu(&gpu.vendor, &gpu.name),
                    reg_pref: DIRECTX_GPU_PREF_HIGH_PERF,
                }
            } else {
                ResolvedGpuTarget {
                    is_auto: false,
                    adapter_name: None,
                    encoder: None,
                    reg_pref: DIRECTX_GPU_PREF_HIGH_PERF,
                }
            }
        }
        "integrated" | "igpu" | "power-saving" | "power_saving" => {
            if let Some(gpu) = real_gpus.iter().copied().find(|g| !g.is_discrete) {
                ResolvedGpuTarget {
                    is_auto: false,
                    adapter_name: Some(gpu.name.clone()),
                    encoder: encoder_for_gpu(&gpu.vendor, &gpu.name),
                    reg_pref: DIRECTX_GPU_PREF_POWER_SAVING,
                }
            } else {
                ResolvedGpuTarget {
                    is_auto: false,
                    adapter_name: None,
                    encoder: None,
                    reg_pref: DIRECTX_GPU_PREF_POWER_SAVING,
                }
            }
        }
        "nvidia" | "amd" | "intel" | "qualcomm" | "adreno" => {
            let target_vendor = if lower == "adreno" { "qualcomm" } else { lower.as_str() };
            let matched = real_gpus
                .iter()
                .copied()
                .filter(|g| vendor_key(&g.vendor, &g.name).as_deref() == Some(target_vendor))
                .max_by_key(|g| (g.is_discrete, g.vram_mb.unwrap_or(0)));

            if let Some(gpu) = matched {
                ResolvedGpuTarget {
                    is_auto: false,
                    adapter_name: Some(gpu.name.clone()),
                    encoder: encoder_for_gpu(&gpu.vendor, &gpu.name),
                    reg_pref: if gpu.is_discrete {
                        DIRECTX_GPU_PREF_HIGH_PERF
                    } else {
                        DIRECTX_GPU_PREF_POWER_SAVING
                    },
                }
            } else {
                ResolvedGpuTarget {
                    is_auto: false,
                    adapter_name: None,
                    encoder: encoder_for_gpu(target_vendor, target_vendor),
                    reg_pref: if target_vendor == "intel" || target_vendor == "qualcomm" {
                        DIRECTX_GPU_PREF_POWER_SAVING
                    } else {
                        DIRECTX_GPU_PREF_HIGH_PERF
                    },
                }
            }
        }
        _ => {
            let matched = real_gpus
                .iter()
                .copied()
                .find(|g| g.name.eq_ignore_ascii_case(trimmed))
                .or_else(|| {
                    real_gpus
                        .iter()
                        .copied()
                        .find(|g| g.name.to_ascii_lowercase().contains(&lower))
                })
                .or_else(|| {
                    real_gpus
                        .iter()
                        .copied()
                        .find(|g| lower.contains(&g.name.to_ascii_lowercase()))
                });

            if let Some(gpu) = matched {
                ResolvedGpuTarget {
                    is_auto: false,
                    adapter_name: Some(gpu.name.clone()),
                    encoder: encoder_for_gpu(&gpu.vendor, &gpu.name),
                    reg_pref: if gpu.is_discrete {
                        DIRECTX_GPU_PREF_HIGH_PERF
                    } else {
                        DIRECTX_GPU_PREF_POWER_SAVING
                    },
                }
            } else {
                let enc = encoder_for_gpu("", &lower);
                let looks_integrated = lower.contains("uhd")
                    || lower.contains("iris")
                    || lower.contains("integrated")
                    || lower.contains("adreno")
                    || lower.contains("qualcomm")
                    || lower.contains("radeon(tm) graphics")
                    || (lower.contains("intel")
                        && !lower.contains("arc a")
                        && !lower.contains("arc b")
                        && !lower.contains("arc pro"));
                ResolvedGpuTarget {
                    is_auto: false,
                    adapter_name: Some(trimmed.to_string()),
                    encoder: enc,
                    reg_pref: if looks_integrated {
                        DIRECTX_GPU_PREF_POWER_SAVING
                    } else {
                        DIRECTX_GPU_PREF_HIGH_PERF
                    },
                }
            }
        }
    }
}

/// Parses the `encoder` setting from `sunshine.conf` contents.
#[cfg(any(target_os = "windows", test))]
fn parse_sunshine_encoder(content: &str) -> Option<String> {
    for raw in content.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == "encoder" {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

/// Pure string transformation helper updating or inserting the `encoder` setting in `sunshine.conf`.
#[cfg(any(target_os = "windows", test))]
fn update_sunshine_encoder_content(
    content: &str,
    encoder: Option<&str>,
    remove_adapter: bool,
) -> Option<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut found_encoder = false;
    let mut changed = false;

    for raw in content.lines() {
        let trimmed = raw.trim();
        if !trimmed.starts_with('#') {
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                if remove_adapter && key == "adapter_name" {
                    changed = true;
                    continue;
                }
                if key == "encoder" {
                    found_encoder = true;
                    if let Some(enc) = encoder {
                        if v.trim() != enc {
                            changed = true;
                        }
                        lines.push(format!("encoder = {}", enc));
                    } else {
                        changed = true;
                    }
                    continue;
                }
            }
        }
        lines.push(raw.to_string());
    }

    if !found_encoder {
        if let Some(enc) = encoder {
            lines.push(format!("encoder = {}", enc));
            changed = true;
        }
    }

    if !changed {
        return None;
    }

    let line_ending = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    Some(lines.join(line_ending) + line_ending)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_moonlight_registry_slot_resolution() {
        let reg_output = r#"
HKEY_CURRENT_USER\Software\Moonlight Game Streaming Project\Moonlight\hosts
    size    REG_SZ    2

HKEY_CURRENT_USER\Software\Moonlight Game Streaming Project\Moonlight\hosts\10
    hostname    REG_SZ    Workstation-A
    localaddress    REG_SZ    192.168.1.10
    manualaddress    REG_SZ    
    localport    REG_DWORD    0xbb75
    uuid    REG_SZ    uuid-slot-10

HKEY_CURRENT_USER\Software\Moonlight Game Streaming Project\Moonlight\hosts\10\apps\1
    name    REG_SZ    Desktop

HKEY_CURRENT_USER\Software\Moonlight Game Streaming Project\Moonlight\hosts\12
    hostname    REG_SZ    Studio-Host
    localaddress    REG_SZ    192.168.1.25
    manualaddress    REG_SZ    10.0.0.2
    httpport    REG_DWORD    0xbf5d
    uuid    REG_SZ    uuid-slot-12
"#;
        let slots = parse_moonlight_hosts_reg(reg_output);
        assert_eq!(slots.len(), 2);
        assert_eq!(slots[0].ports, vec![47989]);
        assert_eq!(slots[1].ports, vec![48989]);

        let s1 = select_moonlight_host_slot(&slots, "10.0.0.5", 47989, "Workstation-A").unwrap();
        assert_eq!(s1.uuid, "uuid-slot-10");

        // Matches across .local mDNS suffix and topology transitions (USB-C, TB, PC Hotspot, Phone Hotspot, LAN)
        for topo_ip in ["10.99.99.2", "169.254.10.2", "192.168.137.2", "172.20.10.2", "192.168.1.10"] {
            let matched = select_moonlight_host_slot(&slots, topo_ip, 47989, "Workstation-A.local").unwrap();
            assert_eq!(matched.uuid, "uuid-slot-10");
            assert_eq!(resolve_win_moonlight_launch_target(matched, topo_ip), "Workstation-A");
        }

        let s2 = select_moonlight_host_slot(&slots, "192.168.1.25", 48989, "").unwrap();
        assert_eq!(s2.uuid, "uuid-slot-12");

        // Slot originally paired with raw IPv4 in hostname ("10.99.99.2") never returns stale IP after switching to Phone Hotspot ("172.20.10.2")
        let raw_ip_slot = MoonlightHostSlot {
            reg_key: r"HKCU\Software\Moonlight\hosts\1".into(),
            hostname: "10.99.99.2".into(),
            uuid: "uuid-raw".into(),
            localaddress: "10.99.99.2".into(),
            manualaddress: "10.99.99.2".into(),
            remoteaddress: String::new(),
            ports: vec![47989],
        };
        let single_slots = vec![raw_ip_slot];
        let matched_raw = select_moonlight_host_slot(&single_slots, "172.20.10.2", 47989, "MacBook-Pro").unwrap();
        assert_eq!(resolve_win_moonlight_launch_target(matched_raw, "172.20.10.2"), "172.20.10.2");

        // Unmatched host should return None (non-destructive)
        assert!(select_moonlight_host_slot(&slots, "172.16.0.99", 47989, "Unknown").is_none());
    }

    #[test]
    fn test_vdd_pnp_adapter_discovery() {
        let ps_out = "\
PCI\\VEN_10DE&DEV_28E0\\4&1234|NVIDIA GeForce RTX Laptop GPU|NVIDIA GeForce RTX Laptop GPU|OK\n\
ROOT\\DISPLAY\\0002|Virtual Display Driver|Virtual Display Driver|Disabled\n\
SWD\\DRIVERENUM\\MttVDD&0000|MttVDD Virtual Display|MttVDD|OK\n\
ROOT\\BASICDISPLAY\\0000|Microsoft Basic Display Adapter|Microsoft Basic Display Adapter|OK\n";

        let devs = parse_vdd_pnp_devices(ps_out);
        assert_eq!(devs.len(), 2);
        assert_eq!(devs[0].instance_id, r"ROOT\DISPLAY\0002");
        assert_eq!(devs[0].status, "Disabled");
        assert_eq!(devs[1].instance_id, r"SWD\DRIVERENUM\MttVDD&0000");
        assert_eq!(ps_single_quote("ROOT\\DISPLAY'02"), "'ROOT\\DISPLAY''02'");
    }

    #[test]
    fn test_managed_vdd_selection_prefers_non_parsec_and_pnputil_output_check() {
        let mixed = vec![
            VddPnpDevice {
                instance_id: r"ROOT\DISPLAY\0000".into(),
                friendly_name: "Parsec Virtual Display Adapter".into(),
                status: "OK".into(),
            },
            VddPnpDevice {
                instance_id: r"ROOT\DISPLAY\0001".into(),
                friendly_name: "Virtual Display Driver".into(),
                status: "OK".into(),
            },
        ];
        let managed = select_managed_vdd_devices(&mixed);
        assert_eq!(managed.len(), 1);
        assert_eq!(managed[0].instance_id, r"ROOT\DISPLAY\0001");

        let only_parsec = vec![mixed[0].clone()];
        assert_eq!(select_managed_vdd_devices(&only_parsec).len(), 1);

        assert!(!pnputil_output_succeeded(
            true,
            "Failed to disable device: ROOT\\DISPLAY\\0001\r\nAccess is denied.",
            ""
        ));
        assert!(pnputil_output_succeeded(
            true,
            "Disabling device: ROOT\\DISPLAY\\0001\r\nDevice disabled successfully.",
            ""
        ));
        assert_eq!(std::mem::size_of::<ShellExecuteInfoW>(), 112);

        let dual_xml = "<IddSampleDriverConfig><monitors><count>2</count></monitors></IddSampleDriverConfig>";
        assert_eq!(
            normalize_vdd_settings_single_monitor(dual_xml).as_deref(),
            Some("<IddSampleDriverConfig><monitors><count>1</count></monitors></IddSampleDriverConfig>")
        );
        assert!(normalize_vdd_settings_single_monitor(
            "<IddSampleDriverConfig><monitors><count>1</count></monitors></IddSampleDriverConfig>"
        )
        .is_none());
    }

    #[test]
    fn test_gpu_resolution_for_any_vendor_or_substring() {
        let gpus = vec![
            system_info::GpuDeviceInfo {
                index: 0,
                name: "AMD Radeon RX 7900 XTX".into(),
                vendor: "AMD".into(),
                is_discrete: true,
                vram_mb: Some(24576),
            },
            system_info::GpuDeviceInfo {
                index: 1,
                name: "Intel(R) UHD Graphics 770".into(),
                vendor: "Intel".into(),
                is_discrete: false,
                vram_mb: None,
            },
        ];

        let disc = resolve_gpu_target("discrete", &gpus);
        assert_eq!(disc.adapter_name.as_deref(), Some("AMD Radeon RX 7900 XTX"));
        assert_eq!(disc.encoder, Some("amdvce"));
        assert_eq!(disc.reg_pref, "GpuPreference=2;");

        let igpu = resolve_gpu_target("integrated", &gpus);
        assert_eq!(
            igpu.adapter_name.as_deref(),
            Some("Intel(R) UHD Graphics 770")
        );
        assert_eq!(igpu.encoder, Some("quicksync"));
        assert_eq!(igpu.reg_pref, "GpuPreference=1;");

        let sub = resolve_gpu_target("7900", &gpus);
        assert_eq!(sub.adapter_name.as_deref(), Some("AMD Radeon RX 7900 XTX"));
        assert_eq!(sub.reg_pref, "GpuPreference=2;");

        let auto = resolve_gpu_target("auto", &gpus);
        assert!(auto.is_auto);
        assert_eq!(auto.reg_pref, "GpuPreference=0;");

        assert_eq!(gpu_label_for_preference(2, &gpus), "amd");
        assert_eq!(gpu_label_for_preference(1, &gpus), "intel");
        assert_eq!(gpu_label_for_preference(0, &gpus), "auto");
        assert_eq!(
            resolve_label_from_adapter("AMD Radeon RX 7900 XTX", &gpus),
            "amd"
        );
    }

    #[test]
    fn test_sunshine_conf_encoder_update() {
        let initial = "# adapter_name = old\nport = 47989\nencoder = nvenc\n";
        assert_eq!(parse_sunshine_encoder(initial).as_deref(), Some("nvenc"));

        let updated = update_sunshine_encoder_content(initial, Some("amdvce"), false).unwrap();
        assert_eq!(updated, "# adapter_name = old\nport = 47989\nencoder = amdvce\n");

        let cleared = update_sunshine_encoder_content(
            "adapter_name = AMD Radeon\nport = 47989\nencoder = amdvce\n",
            None,
            true,
        )
        .unwrap();
        assert_eq!(cleared, "port = 47989\n");
    }

    #[test]
    fn test_user_gpu_preferences_parse_and_preserve() {
        let reg_out = "\nHKEY_CURRENT_USER\\Software\\Microsoft\\DirectX\\UserGpuPreferences\n    C:\\Moonlight.exe    REG_SZ    AutoHDREnable=1;GpuPreference=4;SwapEffectUpgradeEnable=1;\n";
        let raw = extract_reg_sz_value_data(reg_out).unwrap();
        assert_eq!(parse_user_gpu_preference_value(&raw), Some(4));

        let merged = merge_user_gpu_preference_value(Some(&raw), "GpuPreference=2;");
        assert_eq!(
            merged,
            "AutoHDREnable=1;GpuPreference=2;SwapEffectUpgradeEnable=1;"
        );

        let inserted = merge_user_gpu_preference_value(Some("AutoHDREnable=1;"), "GpuPreference=1;");
        assert_eq!(inserted, "GpuPreference=1;AutoHDREnable=1;");
    }

    #[cfg(windows)]
    #[test]
    fn test_win_display_owned_process_termination_spares_external_process() {
        let ping_exe = system_info::system32_exe("PING.EXE");
        let mut external_child = hidden_cmd(&ping_exe)
            .args(["-n", "15", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn external mock process on Windows");

        let owned_child = hidden_cmd(&ping_exe)
            .args(["-n", "15", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn owned mock process on Windows");
        let owned_pid = owned_child.id();

        set_owned_moonlight_child(owned_child);
        assert!(has_owned_moonlight_child(), "Owned child handle must be retained");

        let res = WinDisplayManager::stop_moonlight_client();
        assert!(res.is_ok(), "WinDisplayManager::stop_moonlight_client must succeed");
        assert!(
            !has_owned_moonlight_child(),
            "Owned child handle must be cleared after stop"
        );

        // Verify the owned child PID is actually terminated
        let tasklist_exe = system_info::system32_exe("tasklist.exe");
        let tl_out = hidden_cmd(&tasklist_exe)
            .args(["/FI", &format!("PID eq {}", owned_pid), "/FO", "CSV", "/NH"])
            .output()
            .expect("query Windows tasklist for owned PID");
        let tl_stdout = String::from_utf8_lossy(&tl_out.stdout);
        assert!(
            !tl_stdout.contains(&format!(",\"{}\",", owned_pid)),
            "Owned process (PID {}) must be terminated, tasklist output: {}",
            owned_pid,
            tl_stdout
        );

        // External process MUST remain alive (unaffected by WinDisplayManager::stop_moonlight_client)
        assert!(
            external_child
                .try_wait()
                .expect("query external child status")
                .is_none(),
            "External process must NOT be terminated by WinDisplayManager::stop_moonlight_client"
        );

        let _ = external_child.kill();
        let _ = external_child.wait();
    }
}
