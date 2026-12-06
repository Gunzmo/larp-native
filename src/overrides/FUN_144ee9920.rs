//! Override for `FUN_144ee9920` (`game.exe` VA `0x144ee9920`, RVA `0x4ee9920`).
//!
//! Ghidra evidence:
//! - Size: 106 bytes, 1 caller (`FUN_144ee95f0`).
//! - Checks stream availability (`FUN_144ee99e0`), allocates stream ID (`FUN_144ee9990`)
//!   stored at `param_1 + 0x5b58`, builds a `kind = 1` (`ACTIVATE`) command with
//!   `channels = param_3` (`local_30`), and submits via `XApuEnqueueCommand`.
//!
//! PC override:
//! - Allocates an active stream ID from [`crate::overrides::FUN_144eaa940`], stores it at
//!   `stream_obj + 0x5b58`, updates `runtime_state().apu_streams`, and submits `ACTIVATE`
//!   via `victory_hle::modules::apu::XApuEnqueueCommand`.

use core::ffi::c_void;

use crate::overrides::FUN_1443aee50;
use crate::overrides::FUN_144eaa940::{StreamState, global_stream_table, sync_runtime_stream};
use crate::overrides::helpers::{ApuStreamState, FunctionOverride, runtime_state, write_unaligned_at};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x144ee9920;
pub const RVA: u32 = 0x4ee9920;
pub const NAME: &str = "FUN_144ee9920";
pub const FAMILY: FunctionFamily = FunctionFamily::ApuCommand;
pub const DOMAIN: MemoryDomain = MemoryDomain::Apu;

pub const STREAM_ID_OFFSET: usize = 0x5b58;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "XApuEnqueueCommand stream ACTIVATE builder and ID slot assignment",
};

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ActivateCommand {
    pub kind: u32,
    pub stream: u32,
    pub sequence: u32,
    pub options: u32,
    pub context: u64,
    pub channels: u32,
    pub init_length: u32,
    pub init: u64,
    pub start_pitch: f32,
    pub processing_length: u32,
    pub processing: u64,
}

pub fn build_activate(stream: u32, channels: u32) -> ActivateCommand {
    ActivateCommand {
        kind: 1,
        stream,
        sequence: 0,
        options: 0,
        context: 0,
        channels,
        init_length: 0,
        init: 0,
        start_pitch: 0.0,
        processing_length: 0,
        processing: 0,
    }
}

/// Enqueues an `ACTIVATE` command on Windows.
pub fn enqueue_activate(apu_handle: *mut c_void, stream: u32, channels: u32) -> bool {
    if apu_handle.is_null() {
        return false;
    }
    let cmd = build_activate(stream, channels);
    #[cfg(windows)]
    {
        let hr = victory_hle::modules::apu::XApuEnqueueCommand(
            apu_handle.cast(),
            (&raw const cmd).cast(),
            core::ptr::null_mut(),
        );
        hr >= 0
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
        false
    }
}

/// C ABI override entry point matching `bool FUN_144ee9920(void *stream_obj, void *init, uint32_t channels)`.
pub extern "system" fn override_entry(stream_obj: *mut u8, _init: *const u8, channels: u32) -> u8 {
    if stream_obj.is_null() {
        return 0;
    }
    let Some(stream_id) = global_stream_table().allocate_stream() else {
        return 0;
    };
    // SAFETY: caller provides `stream_obj` covering `+0x5b58` (`i32` stream ID slot).
    unsafe {
        let _ = write_unaligned_at(stream_obj, STREAM_ID_OFFSET, stream_id as i32);
    }

    {
        let mut rt = runtime_state();
        rt.apu_streams.insert(
            stream_id,
            ApuStreamState {
                stream_id: stream_id as i32,
                flags: StreamState::Activating as u32,
                channels: channels.max(1),
                sample_rate: 48_000,
                cpu_ring: 0,
                device_ring: 0,
                bytes_queued: 0,
                active: true,
            },
        );
    }
    sync_runtime_stream(stream_id, StreamState::Activating);

    let handle = FUN_1443aee50::active_handle();
    if !handle.is_null() {
        let _ = enqueue_activate(handle, stream_id as u32, channels.max(1));
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::read_unaligned_at;

    #[test]
    fn allocates_stream_id_into_object_and_records_activate_state() {
        let mut stream_obj = vec![0u8; STREAM_ID_OFFSET + 8];
        let ok = override_entry(stream_obj.as_mut_ptr(), core::ptr::null(), 2);
        assert_eq!(ok, 1);
        // SAFETY: reading stored `i32` stream ID at `+0x5b58`.
        let sid = unsafe { read_unaligned_at::<i32>(stream_obj.as_ptr(), STREAM_ID_OFFSET).unwrap() };
        assert!(sid >= 0);
        assert_eq!(
            global_stream_table().state(sid as usize),
            Some(StreamState::Activating)
        );
        global_stream_table().set_state(sid as usize, StreamState::Inactive);
    }
}
