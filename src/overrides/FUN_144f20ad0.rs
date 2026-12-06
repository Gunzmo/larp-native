//! Override for `FUN_144f20ad0` (`game.exe` VA `0x144f20ad0`, RVA `0x4f20ad0`).
//!
//! Ghidra evidence:
//! - Size: 257 bytes, 1 caller (`FUN_144f20990`).
//! - Copies Opus packet bytes (`*(ptr + 2)`, length `param_1[1] - 2`) into APU shared buffer
//!   `apu_mem + slot * 0x280`, sets output buffer `apu_mem + 0x14000 + slot * 0x1e00`,
//!   frame offset `byte(+0x24) * 0xf00`, `frame_count = 0x3c0` (960 frames), `target_pitch`,
//!   and submits `PROCESS` (`kind = 3`) via `XApuEnqueueCommand`.
//!
//! PC override:
//! - Copies Opus packet into the active APU command buffer (`MemoryDomain::Apu`) with explicit
//!   bounds checks (`packet_len <= 0x280`) before calling `XApuEnqueueCommand`.

use crate::overrides::FUN_1443aec40::{self, APU_TOTAL_BYTES};
use crate::overrides::FUN_1443aee50;
use crate::overrides::FUN_144eaa940::global_stream_table;
use crate::overrides::helpers::{FunctionOverride, read_unaligned_at, runtime_state};
use crate::overrides::memory::{AllocError, MemoryDomain};
use crate::FunctionFamily;

pub const VA: u64 = 0x144f20ad0;
pub const RVA: u32 = 0x4f20ad0;
pub const NAME: &str = "FUN_144f20ad0";
pub const FAMILY: FunctionFamily = FunctionFamily::ApuCommand;
pub const DOMAIN: MemoryDomain = MemoryDomain::Apu;

pub const INPUT_SLOT_STRIDE: usize = 0x280;
pub const OUTPUT_REGION_OFFSET: usize = 0x14000;
pub const OUTPUT_SLOT_STRIDE: usize = 0x1e00;
pub const OUTPUT_FRAME_STRIDE: usize = 0xf00;
pub const FRAMES_PER_PACKET: u32 = 0x3c0;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Bounded Opus packet staging into APU shared memory and PROCESS enqueue",
};

/// Stages `packet[2..]` into the APU input slot and returns `(input_offset, output_offset, output_bytes)`.
pub fn stage_opus_packet(
    apu_memory: &mut [u8],
    slot: usize,
    output_page: usize,
    packet: &[u8],
) -> Result<(usize, usize, usize), AllocError> {
    if packet.len() < 2 {
        return Err(AllocError::ZeroSize);
    }
    let payload = &packet[2..];
    if payload.len() > INPUT_SLOT_STRIDE {
        return Err(AllocError::Overflow);
    }
    let in_off = slot.checked_mul(INPUT_SLOT_STRIDE).ok_or(AllocError::Overflow)?;
    let in_end = in_off.checked_add(payload.len()).ok_or(AllocError::Overflow)?;
    let out_off = OUTPUT_REGION_OFFSET
        .checked_add(slot.checked_mul(OUTPUT_SLOT_STRIDE).ok_or(AllocError::Overflow)?)
        .ok_or(AllocError::Overflow)?;
    let out_len = output_page
        .checked_mul(OUTPUT_FRAME_STRIDE)
        .ok_or(AllocError::Overflow)?;
    if in_end > apu_memory.len() || out_off.saturating_add(out_len) > apu_memory.len() {
        return Err(AllocError::OutOfMemory {
            domain: MemoryDomain::Apu,
            bytes: in_end.max(out_off.saturating_add(out_len)),
        });
    }
    apu_memory[in_off..in_end].copy_from_slice(payload);
    Ok((in_off, out_off, out_len))
}

/// C ABI override entry point matching `void FUN_144f20ad0(void *packet_desc)`.
pub extern "system" fn override_entry(packet_desc: *const u8) {
    if packet_desc.is_null() {
        return;
    }
    // SAFETY: caller supplies `packet_desc` covering `0x28` bytes and readable source packet slice.
    unsafe {
        let src_ptr = read_unaligned_at::<u64>(packet_desc, 0x00).unwrap_or(0) as *const u8;
        let total_len = read_unaligned_at::<u64>(packet_desc, 0x08).unwrap_or(0) as usize;
        let stream_id = read_unaligned_at::<i32>(packet_desc, 0x14).unwrap_or(-1);
        let pitch_u32 = read_unaligned_at::<u32>(packet_desc, 0x18).unwrap_or(0);
        let first_frame = read_unaligned_at::<u32>(packet_desc, 0x20).unwrap_or(0);
        let page_idx = read_unaligned_at::<u8>(packet_desc, 0x24).unwrap_or(0) as usize;
        if src_ptr.is_null() || total_len <= 2 || stream_id < 0 {
            return;
        }
        let payload_len = total_len - 2;
        if payload_len > INPUT_SLOT_STRIDE {
            return;
        }

        let slot = global_stream_table()
            .slot(stream_id as usize)
            .filter(|&s| s >= 0)
            .unwrap_or(stream_id) as usize;

        let shared_mem = FUN_1443aee50::active_command_memory();
        let mem_base = if shared_mem != 0 {
            shared_mem
        } else if let Some((apu_base, _)) = FUN_1443aec40::active_apu_heap_base() {
            apu_base
        } else {
            return;
        };

        let packet = core::slice::from_raw_parts(src_ptr, total_len);
        let apu_slice = core::slice::from_raw_parts_mut(mem_base as *mut u8, APU_TOTAL_BYTES);
        let Ok((in_off, out_off, out_len)) = stage_opus_packet(apu_slice, slot, page_idx, packet) else {
            return;
        };

        if let Some(entry) = runtime_state().apu_streams.get_mut(&(stream_id as usize)) {
            entry.bytes_queued = entry.bytes_queued.saturating_add(payload_len);
        }

        #[cfg(windows)]
        {
            use victory_hle::modules::apu::XApuEnqueueCommand;

            let handle = FUN_1443aee50::active_handle();
            if !handle.is_null() {
                #[repr(C, packed)]
                struct LocalProcessCmd {
                    kind: u32,
                    stream: u32,
                    sequence: u32,
                    options: u32,
                    context: u64,
                    pitch_ramp: f32,
                    target_pitch: f32,
                    first_frame: u32,
                    frame_count: u32,
                    input_length: u32,
                    input: *const u8,
                    output_length: u32,
                    output: *mut u8,
                }
                let cmd = LocalProcessCmd {
                    kind: 3,
                    stream: stream_id as u32,
                    sequence: 0,
                    options: 0,
                    context: 0,
                    pitch_ramp: 0.0,
                    target_pitch: pitch_u32 as f32,
                    first_frame,
                    frame_count: FRAMES_PER_PACKET,
                    input_length: payload_len as u32,
                    input: (mem_base + in_off) as *const u8,
                    output_length: out_len as u32,
                    output: (mem_base + out_off) as *mut u8,
                };
                let _ = XApuEnqueueCommand(
                    handle.cast(),
                    (&raw const cmd).cast(),
                    core::ptr::null_mut(),
                );
            }
        }
        let _ = (pitch_u32, first_frame, out_off, out_len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stages_opus_payload_within_apu_bounds() {
        let mut apu_mem = vec![0u8; 0x2_0000];
        let packet = [0x01u8, 0x02, 0xaa, 0xbb, 0xcc, 0xdd];
        let (in_off, out_off, out_len) = stage_opus_packet(&mut apu_mem, 2, 1, &packet).unwrap();
        assert_eq!(in_off, 2 * INPUT_SLOT_STRIDE);
        assert_eq!(out_off, OUTPUT_REGION_OFFSET + 2 * OUTPUT_SLOT_STRIDE);
        assert_eq!(out_len, OUTPUT_FRAME_STRIDE);
        assert_eq!(&apu_mem[in_off..in_off + 4], &[0xaa, 0xbb, 0xcc, 0xdd]);
    }
}
