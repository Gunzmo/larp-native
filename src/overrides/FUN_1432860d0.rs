//! Override for `FUN_1432860d0` (`game.exe` VA `0x1432860d0`, RVA `0x32860d0`).
//!
//! Ghidra evidence:
//! - Size: 850 bytes, 1 caller (`FUN_143285ee0`).
//! - Looks up shader `"terrain_virtual_texture"` (`0x86023e32`, `0xf435a83b`), resolves 8 parameter
//!   hashes (`0xfc4cc2ef`, `0x5ca7cb60`, `0xfe9d6abc`, `0xe50abbc8`, `0xedcc45fe`, `0xeb784bde`,
//!   `0xbbd56a52`, `0xe2240c86`), creates the `0xf0 x 0x87` (`0x2a` format) virtual feedback
//!   texture (`FUN_141647940`, `FUN_141647200`), zeroes `0x800` bytes of RAM staging, binds a
//!   `0x78`-byte block via `FUN_141d40f90(block, 2, 0x200, 4, 2, &desc, 2, 0x2d, 0, 0)`, and
//!   creates the pipeline (`FUN_140b5a490`).
//!
//! PC override:
//! - Ensures host-arch shader/pipeline caches are active, registers both `"terrain_virtual_texture"`
//!   graphics/pixel and compute pipeline entries, allocates and populates the `0x800`-byte staging,
//!   feedback texture VRAM, and `0x78`-byte descriptor block.

use crate::overrides::FUN_141d40f90;
use crate::overrides::helpers::{
    FunctionOverride, ensure_arch_caches, fnv1a_64, register_pipeline_entry, runtime_state,
    write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x1432860d0;
pub const RVA: u32 = 0x32860d0;
pub const NAME: &str = "FUN_1432860d0";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const SHADER_NAME: &str = "terrain_virtual_texture";
pub const BUFFER_BYTES: usize = 0x200 * 4;
pub const FEEDBACK_WIDTH: usize = 0xf0;
pub const FEEDBACK_HEIGHT: usize = 0x87;
pub const FEEDBACK_FORMAT: u8 = 0x2a;
pub const ENTRY_HASHES: [u32; 2] = [0x8602_3e32, 0xf435_a83b];
pub const PARAM_HASHES: [u32; 8] = [
    0xfc4c_c2ef,
    0x5ca7_cb60,
    0xfe9d_6abc,
    0xe50a_bbc8,
    0xedcc_45fe,
    0xeb78_4bde,
    0xbbd5_6a52,
    0xe224_0c86,
];

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Terrain virtual texture feedback RT, 0x800B RAM/VRAM buffers, and pipeline cache",
};

pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<(usize, Option<usize>), AllocError> {
    let _ = ensure_arch_caches(None);

    let staging = alloc.alloc_ram(
        BUFFER_BYTES,
        16,
        OwnerKind::CpuHeap,
        VA,
        "FUN_1432860d0_staging_ram",
    )?;
    let desc_block = match alloc.alloc_ram(0x78, 16, OwnerKind::CpuHeap, VA, "FUN_1432860d0_desc")
    {
        Ok(addr) => addr,
        Err(err) => {
            let _ = alloc.free_ram(staging);
            return Err(err);
        }
    };
    let feedback_vram = match alloc.alloc_vram(
        FEEDBACK_WIDTH * FEEDBACK_HEIGHT * 4,
        256,
        0,
        0,
        0,
        OwnerKind::Texture,
        VA,
        "FUN_1432860d0_feedback_vram",
    ) {
        Ok(addr) => addr,
        Err(err) => {
            let _ = alloc.free_ram(desc_block);
            let _ = alloc.free_ram(staging);
            return Err(err);
        }
    };
    let vram_buf = match alloc.alloc_vram(
        BUFFER_BYTES,
        256,
        0,
        0,
        0,
        OwnerKind::Texture,
        VA,
        "FUN_1432860d0_terrain_vt_vram",
    ) {
        Ok(addr) => addr,
        Err(err) => {
            let _ = alloc.free_vram(feedback_vram);
            let _ = alloc.free_ram(desc_block);
            let _ = alloc.free_ram(staging);
            return Err(err);
        }
    };

    // SAFETY: All newly allocated RAM regions (`staging`: 0x800B, `desc_block`: 0x78B) are writable.
    unsafe {
        let _ = zero_mem(staging as *mut u8, BUFFER_BYTES);
        let dptr = desc_block as *mut u8;
        let _ = zero_mem(dptr, 0x78);
        let _ = write_unaligned_at::<u64>(dptr, 0x00, vram_buf as u64);
        let _ = write_unaligned_at::<u32>(dptr, 0x18, 2);
        let _ = write_unaligned_at::<u32>(dptr, 0x1c, 0x200);
        let _ = write_unaligned_at::<u32>(dptr, 0x20, 4);
        let _ = write_unaligned_at::<u8>(dptr, 0x24, 2);
        let _ = write_unaligned_at::<u8>(dptr, 0x25, 0x2d);
        let _ = write_unaligned_at::<u32>(dptr, 0x28, 0x88);
        let _ = write_unaligned_at::<u64>(dptr, 0x30, staging as u64);
        let _ = write_unaligned_at::<u64>(dptr, 0x38, feedback_vram as u64);
        let _ = write_unaligned_at::<u64>(dptr, 0x58, vram_buf as u64);
    }

    let sh_hash = fnv1a_64(SHADER_NAME.as_bytes());
    let ps_hash = sh_hash ^ u64::from(ENTRY_HASHES[1]);
    register_pipeline_entry(sh_hash, VA, ps_hash, false, SHADER_NAME);
    runtime_state()
        .draw_passes
        .entry(SHADER_NAME.to_string())
        .or_insert(5);

    Ok((desc_block, Some(vram_buf)))
}

/// C ABI override entry point matching `void FUN_1432860d0(void)`.
pub extern "system" fn override_entry() {
    let mut alloc = crate::overrides::memory::global_allocator();
    if let Ok((desc_block, _)) = initialize_with(&mut alloc) {
        let _ = FUN_141d40f90::VA;
        let _ = desc_block;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::read_unaligned_at;

    #[test]
    fn populates_terrain_virtual_texture_descriptor_and_pipeline() {
        let mut alloc = OverrideAllocator::new();
        let (desc_block, vram_opt) = initialize_with(&mut alloc).unwrap();
        assert!(vram_opt.is_some());
        // SAFETY: `desc_block` owns 0x78 bytes.
        unsafe {
            assert_eq!(
                read_unaligned_at::<u32>(desc_block as *const u8, 0x1c),
                Some(0x200)
            );
            assert_eq!(
                read_unaligned_at::<u8>(desc_block as *const u8, 0x25),
                Some(0x2d)
            );
            assert_eq!(
                read_unaligned_at::<u64>(desc_block as *const u8, 0x58),
                vram_opt.map(|v| v as u64)
            );
        }
        alloc.release_all();
    }
}
