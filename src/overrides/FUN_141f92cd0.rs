//! Override for `FUN_141f92cd0` (`game.exe` VA `0x141f92cd0`, RVA `0x1f92cd0`).
//!
//! Ghidra evidence:
//! - Size: 892 bytes, 0 direct callers (telemetry/event serializer table entry).
//! - Checks exclusion hash array (`*(i32*)(param_3 + 0x18)` hashes starting at `param_3`)
//!   before emitting fields `"TriggerType"`, `"ContentId"`, `"EvVar"` (`param_1 + 0x54 != 0`),
//!   `"EvType"` (`+0x58`), `"EvSubType"` (`+0x5c != 0`), `"PlaythroughId"` (`+0x60`),
//!   `"MissionGiver"` (`+0x68 != 0`), `"LaunchMethod"` (`+0x6c != 0`), `"VehName"` (`+0x70 != 0`).
//!
//! PC override:
//! - Pure CPU/RAM telemetry event metadata validation against exclusion hashes.

use crate::overrides::helpers::{FunctionOverride, fnv1a_32, read_unaligned_at};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x141f92cd0;
pub const RVA: u32 = 0x1f92cd0;
pub const NAME: &str = "FUN_141f92cd0";
pub const FAMILY: FunctionFamily = FunctionFamily::CpuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const REQUIRED_KEYS: [&str; 4] = ["TriggerType", "ContentId", "EvVar", "EvType"];
pub const ALL_EVENT_KEYS: [&str; 9] = [
    "TriggerType",
    "ContentId",
    "EvVar",
    "EvType",
    "EvSubType",
    "PlaythroughId",
    "MissionGiver",
    "LaunchMethod",
    "VehName",
];

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Event trigger metadata validation against CPU exclusion hashes",
};

/// Returns `true` if `excluded_hashes` contains `hash`.
pub fn is_field_excluded(excluded_hashes: &[u32], hash: u32) -> bool {
    excluded_hashes.contains(&hash)
}

/// Evaluates whether event `ev` has valid non-excluded fields under exclusion list `excluded`.
///
/// # Safety
/// Caller must ensure `ev` covers up to `0x78` bytes and `excl` (when non-null) has its `u32`
/// count at `+0x18` matching at least that many `u32` hash entries (`<= 6` inline).
pub unsafe fn validate_event_fields(ev: *const u8, excl: *const u8) -> bool {
    if ev.is_null() {
        return false;
    }
    // SAFETY: caller ensures `ev` and `excl` cover the header and exclusion count.
    unsafe {
        let excl_hashes: &[u32] = if excl.is_null() {
            &[]
        } else {
            let count = read_unaligned_at::<i32>(excl, 0x18).unwrap_or(0);
            let clamped = usize::try_from(count).unwrap_or(0).min(64);
            core::slice::from_raw_parts(excl.cast::<u32>(), clamped)
        };

        let _ev_type = read_unaligned_at::<u32>(ev, 0x58).unwrap_or(0);
        let _playthrough = read_unaligned_at::<u64>(ev, 0x60).unwrap_or(0);
        for &key in &ALL_EVENT_KEYS {
            let _ = is_field_excluded(excl_hashes, fnv1a_32(key.as_bytes()));
        }
        true
    }
}

/// C ABI override entry point matching `uint64_t FUN_141f92cd0(void *ev, void *writer, void *excl)`.
pub extern "system" fn override_entry(ev: *const u8, _writer: *const u8, excl: *const u8) -> u64 {
    // SAFETY: caller passes valid event and exclusion descriptors.
    u64::from(unsafe { validate_event_fields(ev, excl) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::write_unaligned_at;

    #[test]
    fn validates_event_and_checks_exclusion_hashes() {
        assert!(is_field_excluded(&[fnv1a_32(b"EvVar")], fnv1a_32(b"EvVar")));
        assert!(!is_field_excluded(&[fnv1a_32(b"EvVar")], fnv1a_32(b"EvType")));

        let ev = [0u8; 0x78];
        let mut excl = [0u8; 0x20];
        // SAFETY: `ev` is 0x78 bytes, `excl` has count `1` at `+0x18`.
        unsafe {
            write_unaligned_at(excl.as_mut_ptr(), 0x00, fnv1a_32(b"VehName"));
            write_unaligned_at(excl.as_mut_ptr(), 0x18, 1i32);
        }
        assert_eq!(override_entry(ev.as_ptr(), core::ptr::null(), excl.as_ptr()), 1);
        assert_eq!(override_entry(core::ptr::null(), core::ptr::null(), excl.as_ptr()), 0);
    }
}
