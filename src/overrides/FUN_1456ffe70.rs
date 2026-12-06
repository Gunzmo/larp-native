//! Override for `FUN_1456ffe70` (`game.exe` VA `0x1456ffe70`, RVA `0x56ffe70`).
//!
//! Ghidra evidence:
//! - Size: 267 bytes, 1 caller (`FUN_140cba630`).
//! - Looks up `"depth_pyramid"` compute shader (`FUN_141adcc20`), resolves entry points
//!   `0xc3b5f1a6` and `0x5730a009` via `FUN_144f28cd0`, and resolves 9 SRV/UAV/CBV parameter
//!   hashes (`0xc4902ccd`, `0x31f53313`, `0xe4c71562`, `0xf67d38ce`, `0x02985104`,
//!   `0x14f2f5b9`, `0xafc3cade`, `0xca14dcc1`, `0xcad86f76`).
//!
//! PC override:
//! - Allocates RAM shader parameter metadata paired with a VRAM depth-pyramid scratch buffer
//!   and registers `"depth_pyramid"` in Victory's arch-aware pipeline cache.

use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, ensure_arch_caches, fnv1a_64,
    register_pipeline_entry, write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x1456ffe70;
pub const RVA: u32 = 0x56ffe70;
pub const NAME: &str = "FUN_1456ffe70";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const SHADER_NAME: &str = "depth_pyramid";
pub const ENTRY_HASHES: [u32; 2] = [0xc3b5_f1a6, 0x5730_a009];
pub const PARAM_HASHES: [(u32, u8); 9] = [
    (0xc490_2ccd, 0),
    (0x31f5_3313, 0),
    (0xe4c7_1562, 1),
    (0xf67d_38ce, 1),
    (0x0298_5104, 1),
    (0x14f2_f5b9, 1),
    (0xafc3_cade, 0),
    (0xca14_dcc1, 0),
    (0xcad8_6f76, 0),
];

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Depth pyramid compute pipeline registration and parameter metadata in RAM + VRAM scratch",
};

pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<(usize, usize), AllocError> {
    let _ = ensure_arch_caches(None);
    let (ram, vram) = alloc_staged_vram_pair(alloc, 0x1000, 256, OwnerKind::Texture, VA, SHADER_NAME)?;

    // SAFETY: `ram` owns `0x1000` writable bytes.
    unsafe {
        let ptr = ram as *mut u8;
        let _ = zero_mem(ptr, 0x1000);
        let _ = write_unaligned_at::<u32>(ptr, 0, ENTRY_HASHES[0]);
        let _ = write_unaligned_at::<u32>(ptr, 4, ENTRY_HASHES[1]);
        for (i, &(hash, kind)) in PARAM_HASHES.iter().enumerate() {
            let off = 8 + i * 8;
            let _ = write_unaligned_at::<u32>(ptr, off, hash);
            let _ = write_unaligned_at::<u8>(ptr, off + 4, kind);
        }
    }

    let pso_hash = fnv1a_64(SHADER_NAME.as_bytes());
    register_pipeline_entry(pso_hash, VA, 0, true, SHADER_NAME);
    Ok((ram, vram))
}

/// C ABI override entry point matching `void FUN_1456ffe70(void)`.
pub extern "system" fn override_entry() {
    let mut alloc = crate::overrides::memory::global_allocator();
    let _ = initialize_with(&mut alloc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::read_unaligned_at;

    #[test]
    fn fills_depth_pyramid_entries_and_params() {
        let mut alloc = OverrideAllocator::new();
        let (ram, _vram) = initialize_with(&mut alloc).unwrap();
        // SAFETY: `ram` holds `0x1000` valid bytes.
        unsafe {
            assert_eq!(read_unaligned_at::<u32>(ram as *const u8, 0), Some(ENTRY_HASHES[0]));
            assert_eq!(read_unaligned_at::<u32>(ram as *const u8, 8), Some(PARAM_HASHES[0].0));
        }
        alloc.release_all();
    }
}
