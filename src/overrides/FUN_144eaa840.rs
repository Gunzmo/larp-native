//! Override for `FUN_144eaa840` (`game.exe` VA `0x144eaa840`, RVA `0x4eaa840`).
//!
//! Ghidra evidence:
//! - Size: 241 bytes, 0 direct callers (polled/dispatched via table).
//! - Queries `XApuGetResultCount(handle, 0)` and loops `XApuDequeueResult(handle, &result)`:
//!   - `kind == 1` (activate): transitions stream state `1 -> 4`
//!   - `kind == 3` (process): if state `4` -> `5` and records output frame count (`uStack_44`); if `1` -> `4`
//!   - `kind == 2` (deactivate): invokes stream cleanup (`FUN_144eaa970`)
//!   - `kind == 5` (reset): when state `2`, clears stream (`FUN_144e64eb0`) and transitions `-> 4`.
//!
//! PC override:
//! - Drives the APU command result state machine against `victory_hle::modules::apu`
//!   (`XApuGetResultCount` / `XApuDequeueResult`) and syncs `FUN_144eaa940` stream state.

use core::ffi::c_void;

use crate::overrides::FUN_1443aee50;
use crate::overrides::FUN_144eaa940::{
    ApuStreamTable, StreamState, global_stream_table, sync_runtime_stream,
};
use crate::overrides::helpers::FunctionOverride;
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x144eaa840;
pub const RVA: u32 = 0x4eaa840;
pub const NAME: &str = "FUN_144eaa840";
pub const FAMILY: FunctionFamily = FunctionFamily::ApuCommand;
pub const DOMAIN: MemoryDomain = MemoryDomain::Apu;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "XApuGetResultCount / XApuDequeueResult poll loop updating RAM stream state",
};

/// Applies a single dequeued APU result `(kind, stream_idx, frames)` to `table`.
pub fn process_result(table: &mut ApuStreamTable, kind: u32, stream_idx: usize, frames: u32) {
    let Some(current) = table.state(stream_idx) else {
        return;
    };
    if current == StreamState::Deactivating && kind != 2 {
        return;
    }
    match kind {
        1 => {
            if current == StreamState::Activating {
                table.set_state(stream_idx, StreamState::Ready);
                sync_runtime_stream(stream_idx, StreamState::Ready);
            }
        }
        2 => {
            table.set_state(stream_idx, StreamState::Inactive);
            sync_runtime_stream(stream_idx, StreamState::Inactive);
        }
        3 => {
            if current == StreamState::Ready {
                table.set_frames(stream_idx, frames);
                table.set_state(stream_idx, StreamState::Processed);
                sync_runtime_stream(stream_idx, StreamState::Processed);
            } else if current == StreamState::Activating {
                table.set_state(stream_idx, StreamState::Ready);
                sync_runtime_stream(stream_idx, StreamState::Ready);
            }
        }
        5 => {
            if current == StreamState::Resetting {
                table.set_state(stream_idx, StreamState::Ready);
                sync_runtime_stream(stream_idx, StreamState::Ready);
            }
        }
        _ => {}
    }
}

/// Polls all pending results from `apu_handle` on Windows.
pub fn poll_results(apu_handle: *mut c_void, table: &mut ApuStreamTable) -> u32 {
    if apu_handle.is_null() {
        return 0;
    }
    #[cfg(windows)]
    {
        use victory_hle::modules::apu::{ApuResult, XApuDequeueResult, XApuGetResultCount};

        #[repr(C, packed)]
        #[derive(Clone, Copy)]
        struct LocalApuResult {
            kind: u32,
            stream: u32,
            sequence: u32,
            options: u32,
            context: u64,
            state: u32,
            state_data: u64,
            usec: u64,
            error: i32,
            frames: u32,
            output_length: u32,
            output: *mut u8,
            pitch: f32,
            input_length: u32,
            input: *const u8,
        }
        const _: () = assert!(size_of::<LocalApuResult>() == size_of::<ApuResult>());

        let count = XApuGetResultCount(apu_handle.cast(), core::ptr::null_mut());
        let mut processed = 0u32;
        for _ in 0..count {
            // SAFETY: `LocalApuResult` matches `ApuResult` layout (verified by size assert).
            let mut res: LocalApuResult = unsafe { core::mem::zeroed() };
            if XApuDequeueResult(apu_handle.cast(), (&raw mut res).cast()) >= 0 {
                let kind = res.kind;
                let stream = res.stream;
                let frames = res.frames;
                process_result(table, kind, stream as usize, frames);
                processed += 1;
            }
        }
        processed
    }
    #[cfg(not(windows))]
    {
        let _ = table;
        0
    }
}

/// C ABI override entry point matching `void FUN_144eaa840(void)`.
pub extern "system" fn override_entry() {
    let handle = FUN_1443aee50::active_handle();
    if handle.is_null() {
        return;
    }
    let mut table = global_stream_table();
    let _ = poll_results(handle, &mut table);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transitions_stream_states_on_apu_results() {
        let mut table = ApuStreamTable::new(4);
        table.set_state(1, StreamState::Activating);
        process_result(&mut table, 1, 1, 0);
        assert_eq!(table.state(1), Some(StreamState::Ready));
        process_result(&mut table, 3, 1, 960);
        assert_eq!(table.state(1), Some(StreamState::Processed));
        assert_eq!(table.frames(1), Some(960));
    }
}
