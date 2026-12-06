//! Override for `FUN_141dff060` (`game.exe` VA `0x141dff060`, RVA `0x1dff060`).
//!
//! Ghidra evidence:
//! - Size: 659 bytes, 1 caller (`FUN_145c0f040`).
//! - Populates radio station manifest IDs (`"RADIO_STATIONS_%02u"`, `1..=16`), sets config
//!   sentinels at `ctx + 0x8dc..+0x960`, sorts pointer array at `ctx + 0x40` (count `*(i32*)(ctx + 0x840)`),
//!   counts active entries where `(flags & 0x30) != 0x10 && (flags & 0xc) != 4` into
//!   `ctx + 0x964`, and clears `ctx + 0x979`.
//!
//! PC override:
//! - Pure CPU/RAM station sorting, flag filtering, and sentinel initialization.

use crate::overrides::helpers::{
    FunctionOverride, fnv1a_32, fnv1a_64, read_unaligned_at, runtime_state, write_unaligned_at,
};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x141dff060;
pub const RVA: u32 = 0x1dff060;
pub const NAME: &str = "FUN_141dff060";
pub const FAMILY: FunctionFamily = FunctionFamily::CpuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

const MAX_STATIONS: usize = 256;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "CPU-side radio station manifest registration, sorting, and active counting",
};

/// Counts entries matching `(flags & 0x30) != 0x10 && (flags & 0xc) != 4`.
pub fn count_active_flags(flags: &[u32]) -> usize {
    flags
        .iter()
        .filter(|&&f| (f & 0x30) != 0x10 && (f & 0xc) != 4)
        .count()
}

/// C ABI override entry point matching `void FUN_141dff060(void *ctx)`.
pub extern "system" fn override_entry(ctx: *mut u8) {
    if ctx.is_null() {
        return;
    }

    {
        let mut state = runtime_state();
        for idx in 1..=16u32 {
            let name = format!("RADIO_STATIONS_{idx:02}");
            let h = fnv1a_32(name.as_bytes());
            state
                .registered_configs
                .insert(fnv1a_64(name.as_bytes()), format!("{name}:0x{h:08x}"));
        }
    }

    // SAFETY: caller provides radio station context covering up to `0x980` bytes.
    unsafe {
        let _ = write_unaligned_at(ctx, 0x8dc, 0x0000_0002_ffff_ffffu64);
        let _ = write_unaligned_at(ctx, 0x8e4, 0x14ae_b456u64);
        let _ = write_unaligned_at(ctx, 0x8ec, 0x0000_0002_ffff_ffffu64);
        let _ = write_unaligned_at(ctx, 0x8f4, 0x5228_6504u64);
        let _ = write_unaligned_at(ctx, 0x960, 0u64);

        let raw_count = read_unaligned_at::<i32>(ctx, 0x840).unwrap_or(0);
        let count = usize::try_from(raw_count).unwrap_or(0).min(MAX_STATIONS);
        let ptr_array = ctx.add(0x40) as *mut u64;

        let mut entries: Vec<u64> = Vec::with_capacity(count);
        for i in 0..count {
            entries.push(ptr_array.add(i).read_unaligned());
        }
        entries.sort_unstable();
        for (i, &ptr) in entries.iter().enumerate() {
            ptr_array.add(i).write_unaligned(ptr);
        }

        let mut active = read_unaligned_at::<i32>(ctx, 0x964).unwrap_or(0);
        for ptr in entries {
            let item = ptr as *const u8;
            if item.is_null() {
                continue;
            }
            let desc_ptr = read_unaligned_at::<u64>(item, 0x360).unwrap_or(0) as *const u8;
            if desc_ptr.is_null() {
                continue;
            }
            let flags = read_unaligned_at::<u32>(desc_ptr, 1).unwrap_or(0);
            if (flags & 0x30) != 0x10 && (flags & 0x0c) != 4 {
                active = active.saturating_add(1);
            }
        }
        let _ = write_unaligned_at(ctx, 0x964, active);
        let _ = write_unaligned_at(ctx, 0x979, 0u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_entries_and_counts_active_flags() {
        assert_eq!(count_active_flags(&[0x00, 0x10, 0x04, 0x28]), 2);

        let mut desc_active = [0u8; 8];
        desc_active[1..5].copy_from_slice(&0x28u32.to_le_bytes());
        let mut desc_inactive = [0u8; 8];
        desc_inactive[1..5].copy_from_slice(&0x10u32.to_le_bytes());

        let mut item_a = vec![0u8; 0x370];
        let mut item_b = vec![0u8; 0x370];
        let mut ctx = vec![0u8; 0x980];
        // SAFETY: test buffers exceed all accessed field offsets.
        unsafe {
            write_unaligned_at(item_a.as_mut_ptr(), 0x360, desc_active.as_ptr() as u64);
            write_unaligned_at(item_b.as_mut_ptr(), 0x360, desc_inactive.as_ptr() as u64);
            write_unaligned_at(ctx.as_mut_ptr(), 0x40, item_a.as_ptr() as u64);
            write_unaligned_at(ctx.as_mut_ptr(), 0x48, item_b.as_ptr() as u64);
            write_unaligned_at(ctx.as_mut_ptr(), 0x840, 2i32);
            write_unaligned_at(ctx.as_mut_ptr(), 0x979, 1u8);
        }
        override_entry(ctx.as_mut_ptr());
        // SAFETY: reading initialized summary fields.
        unsafe {
            assert_eq!(read_unaligned_at::<i32>(ctx.as_ptr(), 0x964), Some(1));
            assert_eq!(read_unaligned_at::<u8>(ctx.as_ptr(), 0x979), Some(0));
            assert_eq!(read_unaligned_at::<u64>(ctx.as_ptr(), 0x8e4), Some(0x14ae_b456));
        }
    }
}
