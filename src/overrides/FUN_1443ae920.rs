//! Override for `FUN_1443ae920` (`game.exe` VA `0x1443ae920`, RVA `0x43ae920`).
//!
//! Ghidra evidence:
//! - Size: 37 bytes, 1 caller (`FUN_1443ada70`).
//! - If `DAT_149ae8960 != 0`, calls `XApuDisconnect(DAT_149ae8960)` and clears the handle.
//!
//! PC override:
//! - Disconnects the active XApu handle via `victory_hle::modules::apu::XApuDisconnect`
//!   and clears the stored session state.

use core::ffi::c_void;

use crate::overrides::FUN_1443aee50;
use crate::overrides::helpers::{FunctionOverride, fnv1a_64, runtime_state};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x1443ae920;
pub const RVA: u32 = 0x43ae920;
pub const NAME: &str = "FUN_1443ae920";
pub const FAMILY: FunctionFamily = FunctionFamily::ApuCommand;
pub const DOMAIN: MemoryDomain = MemoryDomain::Apu;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "XApuDisconnect teardown via victory-hle apu module",
};

/// Disconnects and clears `*handle_slot` if non-null.
pub fn disconnect(handle_slot: *mut *mut c_void) {
    if handle_slot.is_null() {
        return;
    }
    // SAFETY: caller supplies a valid pointer to the handle slot.
    let handle = unsafe { *handle_slot };
    if handle.is_null() {
        return;
    }
    #[cfg(windows)]
    {
        let _ = victory_hle::modules::apu::XApuDisconnect(handle.cast());
    }
    // SAFETY: handle was disconnected; clear slot to prevent double-free.
    unsafe { *handle_slot = core::ptr::null_mut() };
}

/// C ABI override entry point matching `void FUN_1443ae920(void)`.
pub extern "system" fn override_entry() {
    let mut handle = FUN_1443aee50::take_active_handle();
    if !handle.is_null() {
        disconnect(&raw mut handle);
    }
    runtime_state()
        .registered_configs
        .remove(&fnv1a_64(b"XApuSession"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disconnect_clears_null_and_ignores_null_slot() {
        disconnect(core::ptr::null_mut());
        let mut null_handle: *mut c_void = core::ptr::null_mut();
        disconnect(&raw mut null_handle);
        assert!(null_handle.is_null());
    }
}
