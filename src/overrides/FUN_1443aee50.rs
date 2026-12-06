//! Override for `FUN_1443aee50` (`game.exe` VA `0x1443aee50`, RVA `0x43aee50`).
//!
//! Ghidra evidence:
//! - Size: 40 bytes, 1 caller (`FUN_1443ad8b0`).
//! - Calls `XApuConnect(&DAT_149ae9890, &DAT_149ae98a8, &DAT_149ae8960)` and returns `-1 < hr`.
//!
//! PC override:
//! - Connects an Opus decoder session via `victory_hle::modules::apu::XApuConnect` (Windows),
//!   stores the active connection handle + shared command memory for `FUN_1443ae920`,
//!   `FUN_144ee9920`, `FUN_144f20900`, `FUN_144f20ad0`, and `FUN_144eaa840`.

use core::ffi::c_void;
use std::sync::{Mutex, OnceLock};

use crate::overrides::FUN_1443aec40::CONTEXT_COUNT;
use crate::overrides::helpers::{FunctionOverride, fnv1a_64, runtime_state};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x1443aee50;
pub const RVA: u32 = 0x43aee50;
pub const NAME: &str = "FUN_1443aee50";
pub const FAMILY: FunctionFamily = FunctionFamily::ApuCommand;
pub const DOMAIN: MemoryDomain = MemoryDomain::Apu;

const DEFAULT_XAPU_MEMORY_BYTES: u32 = 0x20_0000;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "XApuConnect session establishment via victory-hle apu module",
};

static ACTIVE_XAPU_SESSION: OnceLock<Mutex<(usize, usize)>> = OnceLock::new();

fn session_lock() -> &'static Mutex<(usize, usize)> {
    ACTIVE_XAPU_SESSION.get_or_init(|| Mutex::new((0, 0)))
}

/// Returns the active XApu connection handle pointer (`0` when disconnected).
pub fn active_handle() -> *mut c_void {
    session_lock().lock().unwrap_or_else(|e| e.into_inner()).0 as *mut c_void
}

/// Returns the shared command buffer memory returned by `XApuConnect`.
pub fn active_command_memory() -> usize {
    session_lock().lock().unwrap_or_else(|e| e.into_inner()).1
}

/// Takes and resets the stored session handle on disconnect (`FUN_1443ae920`).
pub fn take_active_handle() -> *mut c_void {
    let mut guard = session_lock().lock().unwrap_or_else(|e| e.into_inner());
    let handle = guard.0 as *mut c_void;
    *guard = (0, 0);
    handle
}

/// Connects an XApu decoder session when pointers are supplied.
pub fn connect(
    input: *const c_void,
    output: *mut c_void,
    handle: *mut *mut c_void,
) -> bool {
    if input.is_null() || output.is_null() || handle.is_null() {
        return false;
    }
    #[cfg(windows)]
    {
        let hr = victory_hle::modules::apu::XApuConnect(
            input.cast(),
            output.cast(),
            handle.cast(),
        );
        hr >= 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// C ABI override entry point matching `bool FUN_1443aee50(void)`.
pub extern "system" fn override_entry() -> u8 {
    if !active_handle().is_null() {
        return 1;
    }
    #[cfg(windows)]
    {
        use victory_hle::modules::apu::{ConnectInput, ConnectOutput};

        #[repr(C)]
        struct LocalConnectInput {
            process: u32,
            streams: u32,
            commands_per_stream: u32,
            memory: u32,
            frames_per_output: u32,
            options: u32,
        }
        #[repr(C)]
        struct LocalConnectOutput {
            memory: *mut c_void,
            result_event: *mut c_void,
        }
        const _: () = assert!(size_of::<LocalConnectInput>() == size_of::<ConnectInput>());
        const _: () = assert!(size_of::<LocalConnectOutput>() == size_of::<ConnectOutput>());

        let input = LocalConnectInput {
            process: 1, // DECODE_OPUS
            streams: CONTEXT_COUNT as u32,
            commands_per_stream: 8,
            memory: DEFAULT_XAPU_MEMORY_BYTES,
            frames_per_output: 0,
            options: 0,
        };
        let mut output = LocalConnectOutput {
            memory: core::ptr::null_mut(),
            result_event: core::ptr::null_mut(),
        };
        let mut handle: *mut c_void = core::ptr::null_mut();
        if connect(
            (&raw const input).cast(),
            (&raw mut output).cast(),
            &raw mut handle,
        ) && !handle.is_null()
        {
            *session_lock().lock().unwrap_or_else(|e| e.into_inner()) =
                (handle as usize, output.memory as usize);
            runtime_state().registered_configs.insert(
                fnv1a_64(b"XApuSession"),
                format!("handle=0x{:x},mem=0x{:x}", handle as usize, output.memory as usize),
            );
            return 1;
        }
    }
    let _ = (DEFAULT_XAPU_MEMORY_BYTES, CONTEXT_COUNT, runtime_state, fnv1a_64);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_null_connect_pointers() {
        let mut handle: *mut c_void = core::ptr::null_mut();
        assert!(!connect(core::ptr::null(), core::ptr::null_mut(), &raw mut handle));
    }
}
