//! # Cross-Platform Hardware GPU Telemetry Engine (`telemetry.rs`)
//!
//! ## 1. Module Purpose & Scope
//! `telemetry.rs` implements hardware-agnostic GPU metrics collection across NVIDIA, AMD, Intel,
//! and Apple Silicon graphics architectures.
//!
//! Rather than hardcoding assumptions such as GPU index 0 or assuming an NVIDIA discrete card exists,
//! this module dynamically discovers all system graphics adapters. On Windows systems equipped with
//! NVIDIA hardware, it queries `nvml.dll` in-process first (zero subprocess spawning) and falls back
//! to `nvidia-smi.exe` only if NVML cannot be loaded, capturing core clock speeds, GPU/memory
//! utilization percentages, power draw (in Watts), and core thermals (in degrees Celsius). For
//! non-NVIDIA or integrated systems (Intel Iris Xe, AMD Radeon, Apple M1/M2/M3/M4 unified memory
//! architectures), it falls back to operating system hardware enumeration (`system_info::enumerate_gpus`)
//! via DXGI or IOKit/Metal.
//!
//! ## 2. Architectural Linkages & Dependencies
//! ### Upstream Callers:
//! - `core.rs`: Periodically polls GPU telemetry and embeds the statistics into outbound peer telemetry
//!   datagrams (streamed over `TELEMETRY_PORT` 58285) or dispatches them to native UI views via FFI.
//! - UI Status Widgets: Consumed by macOS SwiftUI and Windows WinUI 3 overlays to display real-time
//!   encoder/decoder utilization and thermal health bars.
//!
//! ### Downstream Callees:
//! - `system_info::enumerate_gpus`: Provides baseline adapter model names and VRAM capacity via OS APIs.
//! - `system_info::read_sunshine_config_info`: Discovers whether an external streamer (Sunshine/Moonlight)
//!   has bound to a specific GPU adapter index, matching Integrator's telemetry to the active render device.
//! - `nvml.dll` / `nvidia-smi.exe` (Windows): Loaded from verified System32/ProgramFiles paths.
//!
//! ### Cross-Platform / Cross-Device Flow:
//! Remote machines exchange GPU telemetry so the encoding host knows if the decoding client is dropping
//! frames due to GPU saturation, and vice versa. Telemetry is serialized as JSON and transported over
//! encrypted ChaCha20-Poly1305 transport channels.
//!
//! ## 3. Threading & Concurrency Model
//! - **In-Process NVML (`nvml.dll`)**: Loaded once via `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`
//!   and queried in-process under a serialized mutex, avoiding periodic `nvidia-smi.exe` / `conhost.exe`
//!   child process creation on 1 Hz Touch Bar HUD polls.
//! - **Fallback Subprocess Execution**: If NVML is unavailable, `run_nvidia_smi_with_timeout` executes on
//!   asynchronous blocking threads (`spawn_blocking`) against a 1500ms deadline with a 15s fallback cache.
//! - **Static Cache (`NVIDIA_CACHE`)**: Protected by `OnceLock<Mutex<...>>` with a 1200ms TTL.
//!
//! ## 4. Security & Safety Invariants
//! - **Executable Path Verification**: `find_trusted_nvidia_smi` only searches explicit, hardened system paths
//!   (`%SystemRoot%\System32` and `%ProgramFiles%\NVIDIA Corporation\NVSMI`). It never searches the working
//!   directory (`PATH`), mitigating DLL/binary hijacking risks.
//! - **Windowless Subprocess**: Processes are spawned with `CREATE_NO_WINDOW (0x08000000)` to prevent UI flashing.
//! - **Resilient Parsing**: CSV split handling uses reverse parsing (`rsplitn`) to safely handle commercial GPU
//!   names containing embedded commas (e.g., `"NVIDIA GeForce RTX, Studio Edition"`). Non-finite floats (`NaN`, `inf`)
//!   and negative numbers are rejected and sanitized to zero.

use crate::system_info;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "windows")]
use std::path::PathBuf;
#[cfg(target_os = "windows")]
use std::process::{Command, Stdio};
#[cfg(target_os = "windows")]
use std::sync::{Mutex, OnceLock};
#[cfg(target_os = "windows")]
use std::time::{Duration, Instant};

/// Maximum duration permitted for `nvidia-smi.exe` execution before hard termination.
#[cfg(target_os = "windows")]
const NVIDIA_SMI_TIMEOUT: Duration = Duration::from_millis(1500);

/// In-memory cache lifetime for GPU metrics. Prevents redundant NVML queries within 1.2 seconds.
#[cfg(target_os = "windows")]
const NVIDIA_CACHE_TTL: Duration = Duration::from_millis(1200);

/// Longer cache lifetime used only when falling back to spawning `nvidia-smi.exe` (no `nvml.dll`).
#[cfg(target_os = "windows")]
const NVIDIA_SMI_FALLBACK_CACHE_TTL: Duration = Duration::from_secs(15);

/// NVML C ABI utilization rates struct (`nvmlUtilization_t`).
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct NvmlUtilization {
    gpu: u32,
    memory: u32,
}

/// NVML C ABI memory info struct (`nvmlMemory_t`), fields in bytes.
#[cfg(any(target_os = "windows", test))]
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct NvmlMemory {
    total: u64,
    free: u64,
    used: u64,
}

/// Snapshot of graphics processing unit performance, memory, and thermal state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuTelemetry {
    /// Human-readable brand and model name of the graphics adapter (e.g. `"NVIDIA GeForce RTX 4090"` or `"Apple M3 Max"`).
    pub gpu_name: String,
    /// Core die temperature in degrees Celsius (°C). Range: 0–120. (0 if unsupported by hardware/driver).
    pub temperature_c: u32,
    /// Real-time graphics card power draw in Watts (W). Range: 0.0–600.0.
    pub power_usage_watts: f32,
    /// Core compute engine load percentage. Range: 0–100%.
    pub gpu_utilization_percent: u32,
    /// Onboard VRAM memory controller load percentage. Range: 0–100%.
    pub memory_utilization_percent: u32,
    /// Currently allocated dedicated video memory in Megabytes (MB).
    pub memory_used_mb: u64,
    /// Total installed dedicated video memory in Megabytes (MB).
    pub memory_total_mb: u64,
    /// Current graphics core clock frequency in Megahertz (MHz). Range: 0–3500.
    pub core_clock_mhz: u32,
    /// List of all detected physical graphics adapters installed in the system.
    #[serde(default)]
    pub all_gpus: Vec<String>,
}

/// Parses an unsigned 32-bit integer from a raw string, handling floating-point strings and invalid values.
///
/// Rejects `NaN`, infinite values, and negative numbers, returning `0` on error or clamping to `u32::MAX`.
#[cfg(any(target_os = "windows", test))]
fn parse_optional_u32(raw: &str) -> u32 {
    parse_optional_f32(raw).clamp(0.0, u32::MAX as f32).round() as u32
}

/// Parses an unsigned 64-bit integer from a raw string, handling scientific notation and non-numeric placeholders.
///
/// Returns `0` if parsing fails, string represents `[N/A]`, or value is negative.
#[cfg(any(target_os = "windows", test))]
fn parse_optional_u64(raw: &str) -> u64 {
    let clean = raw.trim();
    clean
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v.clamp(0.0, (u64::MAX / 2) as f64).round() as u64)
        .unwrap_or(0)
}

/// Parses a 32-bit floating point value from a raw string, verifying finite bounds and non-negativity.
///
/// Returns `0.0` if value is `NaN`, infinite, or negative.
#[cfg(any(target_os = "windows", test))]
fn parse_optional_f32(raw: &str) -> f32 {
    raw.trim()
        .parse::<f32>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0)
}

/// Parses a single CSV line output by `nvidia-smi --format=csv,noheader,nounits`.
///
/// # Field Layout (Reverse Split)
/// Uses `rsplitn(8, ',')` to read columns from right-to-left. This allows the GPU product name
/// (which is the first column in the query) to contain internal commas without breaking column alignment.
///
/// # Arguments
/// * `line` - A single CSV string line from `nvidia-smi`.
///
/// # Return Value
/// Returns `Some(GpuTelemetry)` if line had at least 8 comma-separated fields, or `None` on format mismatch.
#[cfg(any(target_os = "windows", test))]
fn parse_nvidia_smi_csv_line(line: &str) -> Option<GpuTelemetry> {
    // Split into at most 8 slices starting from the end of the line
    let rev_parts: Vec<&str> = line.rsplitn(8, ',').map(|s| s.trim()).collect();
    if rev_parts.len() != 8 {
        return None;
    }

    // Because rsplitn was used, index 7 contains the remainder (the GPU name at the start of the line)
    let gpu_name = rev_parts[7];
    if gpu_name.is_empty() {
        return None;
    }

    Some(GpuTelemetry {
        gpu_name: gpu_name.to_string(),
        temperature_c: parse_optional_u32(rev_parts[6]),
        power_usage_watts: parse_optional_f32(rev_parts[5]),
        gpu_utilization_percent: parse_optional_u32(rev_parts[4]),
        memory_utilization_percent: parse_optional_u32(rev_parts[3]),
        memory_used_mb: parse_optional_u64(rev_parts[2]),
        memory_total_mb: parse_optional_u64(rev_parts[1]),
        core_clock_mhz: parse_optional_u32(rev_parts[0]),
        all_gpus: Vec::new(),
    })
}

/// Public cross-platform entry point to query real-time GPU telemetry.
///
/// Discovers and enumerates all physical GPUs (Intel, AMD, NVIDIA, Apple Silicon)
/// and pairs them with real-time discrete telemetry metrics when available.
///
/// # Return Value
/// Returns `Some(GpuTelemetry)` with populated metrics and `all_gpus` listing, or `None` if no GPU was found.
pub fn query_gpu_telemetry() -> Option<GpuTelemetry> {
    let enumerated = system_info::enumerate_gpus();
    let mut all_gpu_names: Vec<String> = Vec::new();
    for g in &enumerated {
        if !g.name.is_empty() && !all_gpu_names.iter().any(|n| n.eq_ignore_ascii_case(&g.name)) {
            all_gpu_names.push(g.name.clone());
        }
    }

    #[cfg(target_os = "windows")]
    let mut result = {
        if let Some(nvidia) = query_nvidia_telemetry() {
            Some(nvidia)
        } else {
            query_generic_windows_gpu()
        }
    };

    #[cfg(not(target_os = "windows"))]
    let mut result = query_generic_unix_gpu();

    if let Some(ref mut t) = result {
        if !all_gpu_names.iter().any(|n| n.eq_ignore_ascii_case(&t.gpu_name)) {
            all_gpu_names.insert(0, t.gpu_name.clone());
        }
        t.all_gpus = all_gpu_names;
    } else if !all_gpu_names.is_empty() {
        result = Some(GpuTelemetry {
            gpu_name: all_gpu_names[0].clone(),
            temperature_c: 0,
            power_usage_watts: 0.0,
            gpu_utilization_percent: 0,
            memory_utilization_percent: 0,
            memory_used_mb: 0,
            memory_total_mb: 0,
            core_clock_mhz: 0,
            all_gpus: all_gpu_names,
        });
    }

    result
}

/// Locates the `nvidia-smi.exe` binary in trusted system directories.
///
/// Explicitly avoids searching the current working directory or relative paths.
#[cfg(target_os = "windows")]
fn find_trusted_nvidia_smi() -> Option<PathBuf> {
    let mut candidates = Vec::new();

    // Check %SystemRoot%\System32\nvidia-smi.exe
    if let Ok(sys_root) = std::env::var("SystemRoot") {
        candidates.push(PathBuf::from(sys_root).join("System32").join("nvidia-smi.exe"));
    }
    // Check dynamically resolved Windows System32 directory via GetSystemDirectoryW / %SystemRoot%
    candidates.push(crate::system_info::system32_exe("nvidia-smi.exe"));

    // Check %ProgramFiles%\NVIDIA Corporation\NVSMI\nvidia-smi.exe
    if let Ok(pf) = std::env::var("ProgramFiles") {
        candidates.push(
            PathBuf::from(pf)
                .join("NVIDIA Corporation")
                .join("NVSMI")
                .join("nvidia-smi.exe"),
        );
    }

    // Return the first candidate that exists as a verified file on disk
    candidates.into_iter().find(|p| p.is_file())
}

/// Executes `nvidia-smi.exe` asynchronously with a strict 1500ms timeout guard.
///
/// Uses `CREATE_NO_WINDOW` to avoid flashing a command prompt window on the user's desktop.
/// Spawns a dedicated thread to drain standard output to prevent pipe buffer deadlocks.
#[cfg(target_os = "windows")]
fn run_nvidia_smi_with_timeout() -> Option<String> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let bin = find_trusted_nvidia_smi()?;
    let mut cmd = Command::new(bin);
    // Request raw CSV data without header rows and without unit suffix strings (e.g. "W", "MHz", "MiB")
    cmd.args([
        "--query-gpu=name,temperature.gpu,power.draw,utilization.gpu,utilization.memory,memory.used,memory.total,clocks.current.graphics",
        "--format=csv,noheader,nounits",
    ]);
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().ok()?;
    let stdout_pipe = child.stdout.take();

    // Spawn background reader thread to drain stdout pipe without blocking child process
    let reader = std::thread::spawn(move || {
        let mut out = String::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_string(&mut out);
        }
        out
    });

    let deadline = Instant::now() + NVIDIA_SMI_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // Process terminated before deadline; join stdout thread and return output
                let text = reader.join().unwrap_or_default();
                return status.success().then_some(text);
            }
            Ok(None) => {
                // Process still running: check timeout deadline
                if Instant::now() >= deadline {
                    // Deadline exceeded: forcibly kill the child process to release system resources
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                // Process wait error: kill child, join stdout reader thread, and exit
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return None;
            }
        }
    }
}

/// Selects the NVIDIA telemetry entry matching `preferred_adapter` (case-insensitive substring match),
/// falling back to the adapter with the highest total VRAM.
#[cfg(any(target_os = "windows", test))]
fn select_preferred_gpu_telemetry(
    parsed_list: Vec<GpuTelemetry>,
    preferred_adapter: Option<&str>,
) -> Option<GpuTelemetry> {
    if parsed_list.is_empty() {
        return None;
    }
    if let Some(pref) = preferred_adapter.map(str::trim).filter(|s| !s.is_empty()) {
        let pref_lower = pref.to_ascii_lowercase();
        if let Some(matched) = parsed_list.iter().find(|g| {
            let gl = g.gpu_name.to_ascii_lowercase();
            gl.contains(&pref_lower) || pref_lower.contains(&gl)
        }) {
            return Some(matched.clone());
        }
    }
    parsed_list.into_iter().max_by_key(|g| g.memory_total_mb)
}

#[cfg(target_os = "windows")]
mod nvml_win {
    use super::{GpuTelemetry, NvmlMemory, NvmlUtilization};
    use std::ffi::{c_void, CStr};
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};

    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const NVML_SUCCESS: u32 = 0;
    const NVML_TEMPERATURE_GPU: u32 = 0;
    const NVML_CLOCK_GRAPHICS: u32 = 0;
    const BYTES_PER_MIB: u64 = 1024 * 1024;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> *mut c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
    }

    type FnNvmlInitV2 = unsafe extern "system" fn() -> u32;
    type FnNvmlDeviceGetCountV2 = unsafe extern "system" fn(*mut u32) -> u32;
    type FnNvmlDeviceGetHandleByIndexV2 = unsafe extern "system" fn(u32, *mut *mut c_void) -> u32;
    type FnNvmlDeviceGetName = unsafe extern "system" fn(*mut c_void, *mut u8, u32) -> u32;
    type FnNvmlDeviceGetTemperature =
        unsafe extern "system" fn(*mut c_void, u32, *mut u32) -> u32;
    type FnNvmlDeviceGetPowerUsage = unsafe extern "system" fn(*mut c_void, *mut u32) -> u32;
    type FnNvmlDeviceGetUtilizationRates =
        unsafe extern "system" fn(*mut c_void, *mut NvmlUtilization) -> u32;
    type FnNvmlDeviceGetMemoryInfo =
        unsafe extern "system" fn(*mut c_void, *mut NvmlMemory) -> u32;
    type FnNvmlDeviceGetClockInfo = unsafe extern "system" fn(*mut c_void, u32, *mut u32) -> u32;

    struct NvmlApi {
        _module: usize,
        device_get_count_v2: FnNvmlDeviceGetCountV2,
        device_get_handle_by_index_v2: FnNvmlDeviceGetHandleByIndexV2,
        device_get_name: FnNvmlDeviceGetName,
        device_get_temperature: FnNvmlDeviceGetTemperature,
        device_get_power_usage: Option<FnNvmlDeviceGetPowerUsage>,
        device_get_utilization_rates: FnNvmlDeviceGetUtilizationRates,
        device_get_memory_info: FnNvmlDeviceGetMemoryInfo,
        device_get_clock_info: Option<FnNvmlDeviceGetClockInfo>,
    }

    // SAFETY: `NvmlApi` holds an immutable process-lifetime DLL handle and plain function pointers;
    // all NVML invocations are serialized via `NVML_CALL_LOCK`.
    unsafe impl Send for NvmlApi {}
    // SAFETY: Same as `Send`.
    unsafe impl Sync for NvmlApi {}

    unsafe fn resolve_proc(module: *mut c_void, name: &[u8]) -> Option<*const c_void> {
        // SAFETY: Caller passes a valid loaded HMODULE and a NUL-terminated ASCII symbol name.
        let p = unsafe { GetProcAddress(module, name.as_ptr()) };
        (!p.is_null()).then_some(p)
    }

    fn load_nvml_module() -> *mut c_void {
        let sys_name: Vec<u16> = "nvml.dll\0".encode_utf16().collect();
        // SAFETY: Passes valid NUL-terminated UTF-16 string and `LOAD_LIBRARY_SEARCH_SYSTEM32`.
        let h = unsafe {
            LoadLibraryExW(sys_name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
        };
        if !h.is_null() {
            return h;
        }
        if let Ok(prog_files) = std::env::var("ProgramFiles") {
            let p = PathBuf::from(prog_files)
                .join("NVIDIA Corporation")
                .join("NVSMI")
                .join("nvml.dll");
            if p.is_file() {
                if let Some(s) = p.to_str() {
                    if !s.contains('\0') {
                        let w: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
                        // SAFETY: Validated NUL-free path pointing to an existing regular file under ProgramFiles.
                        let fh = unsafe { LoadLibraryExW(w.as_ptr(), std::ptr::null_mut(), 0) };
                        if !fh.is_null() {
                            return fh;
                        }
                    }
                }
            }
        }
        std::ptr::null_mut()
    }

    fn init_nvml_api() -> Option<NvmlApi> {
        let module = load_nvml_module();
        if module.is_null() {
            return None;
        }
        // SAFETY: Symbol names are valid NUL-terminated C strings matching NVIDIA NVML C ABI signatures.
        let loaded = unsafe {
            (|| -> Option<NvmlApi> {
                let init_fn: FnNvmlInitV2 =
                    std::mem::transmute(resolve_proc(module, b"nvmlInit_v2\0")?);
                let device_get_count_v2: FnNvmlDeviceGetCountV2 =
                    std::mem::transmute(resolve_proc(module, b"nvmlDeviceGetCount_v2\0")?);
                let device_get_handle_by_index_v2: FnNvmlDeviceGetHandleByIndexV2 =
                    std::mem::transmute(resolve_proc(module, b"nvmlDeviceGetHandleByIndex_v2\0")?);
                let device_get_name: FnNvmlDeviceGetName =
                    std::mem::transmute(resolve_proc(module, b"nvmlDeviceGetName\0")?);
                let device_get_temperature: FnNvmlDeviceGetTemperature =
                    std::mem::transmute(resolve_proc(module, b"nvmlDeviceGetTemperature\0")?);
                let device_get_utilization_rates: FnNvmlDeviceGetUtilizationRates =
                    std::mem::transmute(resolve_proc(module, b"nvmlDeviceGetUtilizationRates\0")?);
                let device_get_memory_info: FnNvmlDeviceGetMemoryInfo =
                    std::mem::transmute(resolve_proc(module, b"nvmlDeviceGetMemoryInfo\0")?);
                let device_get_power_usage = resolve_proc(module, b"nvmlDeviceGetPowerUsage\0")
                    .map(|p| std::mem::transmute::<*const c_void, FnNvmlDeviceGetPowerUsage>(p));
                let device_get_clock_info = resolve_proc(module, b"nvmlDeviceGetClockInfo\0")
                    .map(|p| std::mem::transmute::<*const c_void, FnNvmlDeviceGetClockInfo>(p));

                if init_fn() != NVML_SUCCESS {
                    return None;
                }
                Some(NvmlApi {
                    _module: module as usize,
                    device_get_count_v2,
                    device_get_handle_by_index_v2,
                    device_get_name,
                    device_get_temperature,
                    device_get_power_usage,
                    device_get_utilization_rates,
                    device_get_memory_info,
                    device_get_clock_info,
                })
            })()
        };
        if loaded.is_none() {
            // SAFETY: `module` was returned non-null by `load_nvml_module`.
            unsafe {
                let _ = FreeLibrary(module);
            }
        }
        loaded
    }

    fn nvml_api() -> Option<&'static NvmlApi> {
        static NVML_INSTANCE: OnceLock<Option<NvmlApi>> = OnceLock::new();
        NVML_INSTANCE.get_or_init(init_nvml_api).as_ref()
    }

    pub(super) fn collect_devices() -> Option<Vec<(u32, GpuTelemetry)>> {
        static NVML_CALL_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        let api = nvml_api()?;
        let _guard = NVML_CALL_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let mut count: u32 = 0;
        // SAFETY: `count` points to valid writable `u32` stack storage.
        if unsafe { (api.device_get_count_v2)(&mut count) } != NVML_SUCCESS || count == 0 {
            return Some(Vec::new());
        }

        let mut devices = Vec::with_capacity(count as usize);
        for idx in 0..count {
            let mut handle: *mut c_void = std::ptr::null_mut();
            // SAFETY: `handle` is valid stack storage and `idx < count`.
            if unsafe { (api.device_get_handle_by_index_v2)(idx, &mut handle) } != NVML_SUCCESS
                || handle.is_null()
            {
                continue;
            }
            let mut name_buf = [0u8; 96];
            // SAFETY: `handle` is a valid NVML device handle and `name_buf` has 96 bytes capacity.
            let gpu_name = if unsafe {
                (api.device_get_name)(handle, name_buf.as_mut_ptr(), name_buf.len() as u32)
            } == NVML_SUCCESS
            {
                CStr::from_bytes_until_nul(&name_buf)
                    .ok()
                    .map(|c| c.to_string_lossy().trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("NVIDIA GPU {}", idx))
            } else {
                format!("NVIDIA GPU {}", idx)
            };

            let mut temp: u32 = 0;
            // SAFETY: Valid device handle and output `u32` pointer.
            let temperature_c = if unsafe {
                (api.device_get_temperature)(handle, NVML_TEMPERATURE_GPU, &mut temp)
            } == NVML_SUCCESS
            {
                temp.min(150)
            } else {
                0
            };

            let mut power_mw: u32 = 0;
            let power_usage_watts = api
                .device_get_power_usage
                .and_then(|f| {
                    // SAFETY: Valid device handle and output `u32` pointer.
                    (unsafe { f(handle, &mut power_mw) } == NVML_SUCCESS)
                        .then_some((power_mw as f32) / 1000.0)
                })
                .filter(|w| w.is_finite() && *w >= 0.0)
                .unwrap_or(0.0);

            let mut util = NvmlUtilization::default();
            // SAFETY: Valid device handle and `NvmlUtilization` POD struct pointer.
            let (gpu_utilization_percent, memory_utilization_percent) = if unsafe {
                (api.device_get_utilization_rates)(handle, &mut util)
            } == NVML_SUCCESS
            {
                (util.gpu.min(100), util.memory.min(100))
            } else {
                (0, 0)
            };

            let mut mem = NvmlMemory::default();
            // SAFETY: Valid device handle and `NvmlMemory` POD struct pointer.
            let (memory_used_mb, memory_total_mb) =
                if unsafe { (api.device_get_memory_info)(handle, &mut mem) } == NVML_SUCCESS {
                    (mem.used / BYTES_PER_MIB, mem.total / BYTES_PER_MIB)
                } else {
                    (0, 0)
                };

            let mut clock_mhz: u32 = 0;
            let core_clock_mhz = api
                .device_get_clock_info
                .and_then(|f| {
                    // SAFETY: Valid device handle and output `u32` pointer.
                    (unsafe { f(handle, NVML_CLOCK_GRAPHICS, &mut clock_mhz) } == NVML_SUCCESS)
                        .then_some(clock_mhz)
                })
                .unwrap_or(0);

            devices.push((
                idx,
                GpuTelemetry {
                    gpu_name,
                    temperature_c,
                    power_usage_watts,
                    gpu_utilization_percent,
                    memory_utilization_percent,
                    memory_used_mb,
                    memory_total_mb,
                    core_clock_mhz,
                    all_gpus: Vec::new(),
                },
            ));
        }
        Some(devices)
    }
}

/// Enumerates NVIDIA GPUs `(index, name, total_vram_mb)` in-process via `nvml.dll`, if available.
#[cfg(target_os = "windows")]
pub(crate) fn enumerate_nvml_gpus_windows() -> Option<Vec<(u32, String, Option<u64>)>> {
    let devs = nvml_win::collect_devices()?;
    if devs.is_empty() {
        return None;
    }
    Some(
        devs.into_iter()
            .map(|(idx, t)| {
                let vram = (t.memory_total_mb > 0).then_some(t.memory_total_mb);
                (idx, t.gpu_name, vram)
            })
            .collect(),
    )
}

/// Queries NVIDIA telemetry using in-process `nvml.dll` first, falling back to `nvidia-smi.exe`
/// only when NVML cannot be initialized.
///
/// Employs `NVIDIA_CACHE` with a 1200ms TTL for NVML and a 15s TTL for `nvidia-smi.exe` fallback.
#[cfg(target_os = "windows")]
fn query_nvidia_telemetry() -> Option<GpuTelemetry> {
    static NVIDIA_CACHE: OnceLock<Mutex<(Instant, Duration, Option<GpuTelemetry>)>> =
        OnceLock::new();
    let cache = NVIDIA_CACHE.get_or_init(|| {
        Mutex::new((
            Instant::now() - Duration::from_secs(60),
            NVIDIA_CACHE_TTL,
            None,
        ))
    });

    if let Ok(guard) = cache.lock() {
        if guard.0.elapsed() < guard.1 {
            return guard.2.clone();
        }
    }

    let (_, _, preferred_adapter) = system_info::read_sunshine_config_info();

    // 1. Preferred zero-subprocess path: native in-process nvml.dll
    if let Some(nvml_devs) = nvml_win::collect_devices() {
        let list: Vec<GpuTelemetry> = nvml_devs.into_iter().map(|(_, t)| t).collect();
        let selected = select_preferred_gpu_telemetry(list, preferred_adapter.as_deref());
        if let Ok(mut guard) = cache.lock() {
            *guard = (Instant::now(), NVIDIA_CACHE_TTL, selected.clone());
        }
        return selected;
    }

    // 2. Fallback path: spawn nvidia-smi.exe with extended TTL to avoid process spam
    let stdout = match run_nvidia_smi_with_timeout() {
        Some(s) => s,
        None => {
            if let Ok(mut guard) = cache.lock() {
                *guard = (Instant::now(), NVIDIA_SMI_FALLBACK_CACHE_TTL, None);
            }
            return None;
        }
    };

    let parsed_list: Vec<GpuTelemetry> = stdout
        .lines()
        .filter_map(parse_nvidia_smi_csv_line)
        .collect();
    let selected = select_preferred_gpu_telemetry(parsed_list, preferred_adapter.as_deref());

    if let Ok(mut guard) = cache.lock() {
        *guard = (
            Instant::now(),
            NVIDIA_SMI_FALLBACK_CACHE_TTL,
            selected.clone(),
        );
    }
    selected
}

/// Fallback telemetry collector for Windows machines running AMD, Intel, or virtual GPUs.
///
/// Enumerates DXGI adapters via `system_info::enumerate_gpus` and returns available VRAM and adapter name.
#[cfg(target_os = "windows")]
fn query_generic_windows_gpu() -> Option<GpuTelemetry> {
    let gpus = system_info::enumerate_gpus();
    let preferred = system_info::read_sunshine_config_info().2;
    let chosen = preferred
        .as_ref()
        .and_then(|pref| {
            gpus.iter()
                .find(|g| g.name.to_ascii_lowercase().contains(&pref.to_ascii_lowercase()))
        })
        .or_else(|| gpus.iter().find(|g| g.is_discrete))
        .or_else(|| gpus.first())?;

    Some(GpuTelemetry {
        gpu_name: chosen.name.clone(),
        temperature_c: 0,
        power_usage_watts: 0.0,
        gpu_utilization_percent: 0,
        memory_utilization_percent: 0,
        memory_used_mb: 0,
        memory_total_mb: chosen.vram_mb.unwrap_or(0),
        core_clock_mhz: 0,
        all_gpus: Vec::new(),
    })
}

/// Fallback telemetry collector for macOS and non-Windows Unix systems.
///
/// Resolves Apple Silicon Metal devices or discrete GPUs via `system_info::enumerate_gpus`.
#[cfg(not(target_os = "windows"))]
fn query_generic_unix_gpu() -> Option<GpuTelemetry> {
    let gpus = system_info::enumerate_gpus();
    let chosen = gpus.iter().find(|g| g.is_discrete).or_else(|| gpus.first())?;
    Some(GpuTelemetry {
        gpu_name: chosen.name.clone(),
        temperature_c: 0,
        power_usage_watts: 0.0,
        gpu_utilization_percent: 0,
        memory_utilization_percent: 0,
        memory_used_mb: 0,
        memory_total_mb: chosen.vram_mb.unwrap_or(0),
        core_clock_mhz: 0,
        all_gpus: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_parsers_reject_nan_inf_and_handle_commas_in_names() {
        assert_eq!(parse_optional_f32("NaN"), 0.0);
        assert_eq!(parse_optional_f32("inf"), 0.0);
        assert_eq!(parse_optional_f32("-3.5"), 0.0);
        assert_eq!(parse_optional_u32("inf"), 0);
        assert_eq!(parse_optional_u64("[N/A]"), 0);

        let parsed = parse_nvidia_smi_csv_line(
            "NVIDIA GeForce RTX, Studio Edition, 54, inf, 12, 30, 1024, 24576, 2100",
        )
        .unwrap();
        assert_eq!(parsed.gpu_name, "NVIDIA GeForce RTX, Studio Edition");
        assert_eq!(parsed.temperature_c, 54);
        assert_eq!(parsed.power_usage_watts, 0.0);
        assert_eq!(parsed.memory_used_mb, 1024);
        assert_eq!(parsed.memory_total_mb, 24576);
        assert_eq!(parsed.core_clock_mhz, 2100);
        assert!(parsed.all_gpus.is_empty());

        let json = serde_json::to_string(&parsed).unwrap();
        assert!(json.contains("\"all_gpus\":[]"));
        let de: GpuTelemetry = serde_json::from_str(&json).unwrap();
        assert_eq!(de.gpu_name, "NVIDIA GeForce RTX, Studio Edition");
        assert!(de.all_gpus.is_empty());
    }

    #[test]
    fn query_gpu_telemetry_enumerates_physical_gpus() {
        if let Some(t) = query_gpu_telemetry() {
            assert!(!t.gpu_name.is_empty());
            assert!(!t.all_gpus.is_empty());
            assert!(t.all_gpus.iter().any(|g| g.eq_ignore_ascii_case(&t.gpu_name)));
        }
    }

    #[test]
    fn nvml_structs_match_expected_c_abi_and_selection_prefers_adapter_or_vram() {
        assert_eq!(std::mem::size_of::<NvmlUtilization>(), 8);
        assert_eq!(std::mem::size_of::<NvmlMemory>(), 24);

        let gpus = vec![
            GpuTelemetry {
                gpu_name: "NVIDIA GeForce RTX 4060 Laptop GPU".into(),
                temperature_c: 45,
                power_usage_watts: 12.0,
                gpu_utilization_percent: 5,
                memory_utilization_percent: 10,
                memory_used_mb: 400,
                memory_total_mb: 8192,
                core_clock_mhz: 1500,
                all_gpus: Vec::new(),
            },
            GpuTelemetry {
                gpu_name: "NVIDIA RTX 4090".into(),
                temperature_c: 60,
                power_usage_watts: 100.0,
                gpu_utilization_percent: 50,
                memory_utilization_percent: 40,
                memory_used_mb: 4096,
                memory_total_mb: 24576,
                core_clock_mhz: 2500,
                all_gpus: Vec::new(),
            },
        ];

        assert_eq!(
            select_preferred_gpu_telemetry(gpus.clone(), Some("RTX 4060"))
                .unwrap()
                .gpu_name,
            "NVIDIA GeForce RTX 4060 Laptop GPU"
        );
        assert_eq!(
            select_preferred_gpu_telemetry(gpus, None)
                .unwrap()
                .gpu_name,
            "NVIDIA RTX 4090"
        );
        assert!(select_preferred_gpu_telemetry(Vec::new(), Some("RTX")).is_none());
    }
}
