//! Override for `FUN_144f20900` (`game.exe` VA `0x144f20900`, RVA `0x4f20900`).
//!
//! Ghidra evidence:
//! - Size: 73 bytes, 1 caller (`FUN_144f20630`).
//! - Reads stream id from `*(u32*)(param_1 + 0x5b58)`, builds `DEACTIVATE` (`kind = 2`),
//!   calls `XApuEnqueueCommand`, and updates stream state to `3` via `FUN_144eaa940`.
//!
//! PC override:
//! - Submits `DEACTIVATE` via `victory_hle::modules::apu::XApuEnqueueCommand` and updates
//!   [`ApuStreamTable`] and runtime state to `StreamState::Deactivating`.

use core::ffi::c_void;

use crate::overrides::FUN_1443aee50;
use crate::overrides::FUN_144eaa940::{
    ApuStreamTable, StreamState, global_stream_table, sync_runtime_stream,
};
use crate::overrides::FUN_144ee9920::STREAM_ID_OFFSET;
use crate::overrides::helpers::{FunctionOverride, read_unaligned_at};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x144f20900;
pub const RVA: u32 = 0x4f20900;
pub const NAME: &str = "FUN_144f20900";
pub const FAMILY: FunctionFamily = FunctionFamily::ApuCommand;
pub const DOMAIN: MemoryDomain = MemoryDomain::Apu;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "XApuEnqueueCommand DEACTIVATE builder and RAM stream state update",
};

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeactivateCommand {
    pub kind: u32,
    pub stream: u32,
    pub sequence: u32,
}

pub fn deactivate_stream(
    apu_handle: *mut c_void,
    table: &mut ApuStreamTable,
    stream: u32,
) -> bool {
    let cmd = DeactivateCommand {
        kind: 2,
        stream,
        sequence: 0,
    };
    let ok = if apu_handle.is_null() {
        false
    } else {
        #[cfg(windows)]
        {
            victory_hle::modules::apu::XApuEnqueueCommand(
                apu_handle.cast(),
                (&raw const cmd).cast(),
                core::ptr::null_mut(),
            ) >= 0
        }
        #[cfg(not(windows))]
        {
            let _ = cmd;
            true
        }
    };
    table.set_state(stream as usize, StreamState::Deactivating);
    sync_runtime_stream(stream as usize, StreamState::Deactivating);
    ok
}

/// C ABI override entry point matching `void FUN_144f20900(void *stream_obj)`.
pub extern "system" fn override_entry(stream_obj: *mut u8) {
    if stream_obj.is_null() {
        return;
    }
    // SAFETY: caller provides `stream_obj` with `i32` stream ID at `+0x5b58`.
    let sid = unsafe { read_unaligned_at::<i32>(stream_obj, STREAM_ID_OFFSET).unwrap_or(-1) };
    if sid < 0 {
        return;
    }
    let handle = FUN_1443aee50::active_handle();
    let mut table = global_stream_table();
    let _ = deactivate_stream(handle, &mut table, sid as u32);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::write_unaligned_at;

    #[test]
    fn transitions_stream_to_deactivating_from_object_slot() {
        let mut stream_obj = vec![0u8; STREAM_ID_OFFSET + 8];
        // SAFETY: `stream_obj` covers `+0x5b58`.
        unsafe {
            write_unaligned_at(stream_obj.as_mut_ptr(), STREAM_ID_OFFSET, 5i32);
        }
        global_stream_table().set_state(5, StreamState::Ready);
        override_entry(stream_obj.as_mut_ptr());
        assert_eq!(global_stream_table().state(5), Some(StreamState::Deactivating));
        global_stream_table().set_state(5, StreamState::Inactive);
    }
}
