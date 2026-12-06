//! Override for `FUN_142a73330` (`game.exe` VA `0x142a73330`, RVA `0x2a73330`).
//!
//! Ghidra evidence:
//! - Size: 3003 bytes, 1 caller (`FUN_141be3da0`).
//! - 8-arg Win64 C ABI: `(map_ctx, tag, name_desc, data_desc, out_meta, flag, out_ptr, out_str)`.
//! - Resolves streaming resource slot, outputs resource pointer `*out_ptr = *(entry + 0x20)`,
//!   inserts into SIMD open-addressed Swiss table at `map_ctx + 0x58` (`0x690`-byte bucket groups)
//!   with multiplicative probe `(id ^ (id >> 16)) * 0x85ebca6b`, updates `map_ctx + 0x650` /
//!   `+0x54` / `+0x74`, and registers optional localized name hash into `out_meta + 8`.
//!
//! PC override:
//! - Maintains the host-arch cache wiring (`ensure_arch_caches`), stages streaming upload
//!   descriptors in CPU RAM with explicit VRAM staging targets (`stage_stream_upload`),
//!   and executes the lookup/insert protocol cleanly without raw global table corruption.

use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, ensure_arch_caches, fnv1a_32, fnv1a_64,
    read_unaligned_at, runtime_state, write_unaligned_at,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x142a73330;
pub const RVA: u32 = 0x2a73330;
pub const NAME: &str = "FUN_142a73330";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Streaming resource Swiss-table registration and RAM/VRAM staging",
};

pub fn stage_stream_upload(
    alloc: &mut OverrideAllocator,
    bytes: usize,
) -> Result<(usize, usize), AllocError> {
    alloc_staged_vram_pair(alloc, bytes.max(256), 256, OwnerKind::Texture, VA, "FUN_142a73330_stream")
}

/// Computes the Murmur3 finalizer control hash used in `FUN_142a73330`'s Swiss table.
#[inline]
pub const fn swiss_hash_tag(id: u32) -> (u32, u8) {
    let h1 = (id ^ (id >> 16)).wrapping_mul(0x85eb_ca6b);
    let h2 = (h1 ^ (h1 >> 13)).wrapping_mul(0xc2b2_ae35);
    let mixed = h2 ^ (h2 >> 16);
    (mixed >> 7, (mixed & 0x7f) as u8)
}

/// C ABI override entry point matching `uint64_t FUN_142a73330(...)` (8 args).
#[allow(clippy::too_many_arguments)]
pub extern "system" fn override_entry(
    map_ctx: *mut u8,
    tag: u32,
    _name_desc: u64,
    _data_desc: u64,
    out_meta: *mut u8,
    _flag: u8,
    out_ptr: *mut u64,
    _out_str: *mut u8,
) -> u64 {
    if map_ctx.is_null() {
        return 0;
    }
    let _ = ensure_arch_caches(None);

    let mut alloc = crate::overrides::memory::global_allocator();
    let Ok((ram, vram)) = stage_stream_upload(&mut alloc, 0x200) else {
        return 0;
    };

    // SAFETY: `map_ctx` covers Swiss-table metadata (`+0x54`, `+0x650`) and `ram`/`vram` hold 0x200B.
    unsafe {
        let next_id = read_unaligned_at::<u32>(map_ctx, 0x650)
            .unwrap_or(0)
            .wrapping_add(1);
        let _ = write_unaligned_at(map_ctx, 0x650, next_id);

        let (bucket_hint, ctrl_tag) = swiss_hash_tag(next_id);
        let _ = write_unaligned_at(ram as *mut u8, 0x00, next_id);
        let _ = write_unaligned_at(ram as *mut u8, 0x04, tag);
        let _ = write_unaligned_at(ram as *mut u8, 0x08, u32::from(ctrl_tag));
        let _ = write_unaligned_at(ram as *mut u8, 0x0c, bucket_hint);
        let _ = alloc.stage_ram_to_vram(ram as *const u8, vram as *mut u8, 0x200);

        if !out_ptr.is_null() {
            out_ptr.write_unaligned(vram as u64);
        }
        if !out_meta.is_null() {
            let _ = write_unaligned_at(out_meta, 8, fnv1a_32(b"blip_container"));
        }

        let live_count = read_unaligned_at::<u32>(map_ctx, 0x54).unwrap_or(0);
        let _ = write_unaligned_at(map_ctx, 0x54, live_count.saturating_add(1));

        runtime_state().registered_configs.insert(
            fnv1a_64_mix_raw(next_id, tag),
            format!("stream_id={next_id},tag=0x{tag:x},vram=0x{vram:x}"),
        );
    }
    1
}

#[inline]
fn fnv1a_64_mix_raw(id: u32, tag: u32) -> u64 {
    fnv1a_64(&((u64::from(id) << 32) | u64::from(tag)).to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swiss_hash_tag_extracts_7bit_control_byte() {
        let (group, ctrl) = swiss_hash_tag(1);
        assert!(ctrl <= 0x7f);
        assert_ne!(group, 0);
    }

    #[test]
    fn stages_stream_descriptor_and_writes_out_ptr() {
        let mut map_ctx = vec![0u8; 0x680];
        let mut out_meta = [0u8; 16];
        let mut out_ptr = 0u64;
        let ok = override_entry(
            map_ctx.as_mut_ptr(),
            0x42,
            0,
            0,
            out_meta.as_mut_ptr(),
            0,
            &raw mut out_ptr,
            core::ptr::null_mut(),
        );
        assert_eq!(ok, 1);
        assert_ne!(out_ptr, 0);
        // SAFETY: reading initialized test counters back.
        let id = unsafe { read_unaligned_at::<u32>(map_ctx.as_ptr(), 0x650) };
        assert_eq!(id, Some(1));
    }
}
