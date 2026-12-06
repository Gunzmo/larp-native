//! Override for `FUN_141b1b710` (`game.exe` VA `0x141b1b710`, RVA `0x1b1b710`).
//!
//! Ghidra evidence:
//! - Size: 2298 bytes, 1 caller (`FUN_14583fec0`).
//! - When `param_1 == 2`, resolves `"depth_draw"`, `"water_draw"`, and pixel-shader graphics
//!   programs `"uiMap"`, `"minimap"`, `"minimap_interior"`, resolves 26+ parameter hashes, builds
//!   7 blend states (`FUN_141819250`) and 6 depth-stencil states (`FUN_1411bc610`), and initializes
//!   map render-target flags (`0x80` mask across `DAT_1474572b0`).
//!
//! PC override:
//! - Allocates RAM shader-binding metadata paired with VRAM uniform storage, populates all
//!   blend/depth-stencil descriptors and pass indices, and registers the `"uiMap"`, `"minimap"`,
//!   and `"minimap_interior"` pixel-shader graphics pipelines in Victory's arch-aware cache.

use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, ensure_arch_caches, fnv1a_64,
    register_pipeline_entry, runtime_state, write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x141b1b710;
pub const RVA: u32 = 0x1b1b710;
pub const NAME: &str = "FUN_141b1b710";
pub const FAMILY: FunctionFamily = FunctionFamily::ShaderDispatch;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const SHADER_NAMES: [&str; 3] = ["uiMap", "minimap", "minimap_interior"];

/// 7 blend-state keys observed in `FUN_141b1b710` (`local_74` before each `FUN_141819250` call).
pub const BLEND_STATE_KEYS: [u64; 7] = [
    0x0001_0102_0101_0200,
    0x0004_0202_0402_0201,
    0x0001_0605_0106_0501,
    0x0001_0807_0108_0701,
    0x0005_0202_0106_0501,
    0x0001_0605_0106_0501,
    0x0000_0000_0000_0000,
];

/// 6 depth-stencil descriptor base words observed in `FUN_141b1b710` (`FUN_1411bc610`).
pub const DEPTH_STENCIL_KEYS: [u32; 6] = [
    0x0107_0101,
    0x0008_0101,
    0x0101_0000,
    0x0101_0000,
    0x0101_0000,
    0x0101_0001,
];

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "uiMap/minimap pixel-shader graphics pipelines, 7 blend states, 6 DS states, and VRAM UBO",
};

pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<(usize, usize), AllocError> {
    let _ = ensure_arch_caches(None);
    let (ram, vram) = alloc_staged_vram_pair(
        alloc,
        0x400,
        256,
        OwnerKind::ShaderConstant,
        VA,
        "FUN_141b1b710_uimap",
    )?;

    // SAFETY: `ram` owns `0x400` writable bytes.
    unsafe {
        let ptr = ram as *mut u8;
        let _ = zero_mem(ptr, 0x400);
        for (i, &blend_key) in BLEND_STATE_KEYS.iter().enumerate() {
            let _ = write_unaligned_at::<u64>(ptr, i * 8, blend_key);
        }
        for (i, &ds_key) in DEPTH_STENCIL_KEYS.iter().enumerate() {
            let _ = write_unaligned_at::<u32>(ptr, 0x40 + i * 4, ds_key);
        }
        // Store 0x8040 state word (`_DAT_147457228`).
        let _ = write_unaligned_at::<u32>(ptr, 0x60, 0x8040);
    }

    {
        let mut st = runtime_state();
        st.draw_passes.entry("depth_draw".to_string()).or_insert(1);
        st.draw_passes.entry("water_draw".to_string()).or_insert(4);
    }
    for &name in &SHADER_NAMES {
        let hash = fnv1a_64(name.as_bytes());
        register_pipeline_entry(hash, VA, hash, false, name);
    }

    Ok((ram, vram))
}

/// C ABI override entry point matching `void FUN_141b1b710(int param_1)`.
pub extern "system" fn override_entry(phase: i32) {
    if phase == 2 {
        let mut alloc = crate::overrides::memory::global_allocator();
        let _ = initialize_with(&mut alloc);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::read_unaligned_at;

    #[test]
    fn fills_uimap_blend_and_depth_stencil_tables() {
        let mut alloc = OverrideAllocator::new();
        let (ram, _vram) = initialize_with(&mut alloc).unwrap();
        // SAFETY: `ram` owns 0x400 valid bytes.
        unsafe {
            assert_eq!(read_unaligned_at::<u64>(ram as *const u8, 0), Some(BLEND_STATE_KEYS[0]));
            assert_eq!(read_unaligned_at::<u32>(ram as *const u8, 0x40), Some(DEPTH_STENCIL_KEYS[0]));
            assert_eq!(read_unaligned_at::<u32>(ram as *const u8, 0x60), Some(0x8040));
        }
        alloc.release_all();
    }
}
