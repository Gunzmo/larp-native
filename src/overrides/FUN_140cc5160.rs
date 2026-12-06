//! Override for `FUN_140cc5160` (`game.exe` VA `0x140cc5160`, RVA `0xcc5160`).
//!
//! Ghidra evidence:
//! - Size: 1649 bytes, 1 caller (`FUN_140cba630`).
//! - Looks up shaders `"bvh_skinning"`, `"bvh_skinning_smh"`, `"instance_rotation_fixup"`,
//!   `"shader_binning_utils"`, resolves 39+ parameter hashes via `FUN_1408e8930(hash, kind)`,
//!   allocates a `0x1280`-byte descriptor array (`0xe8` stride) and `0x7c`-byte (`31 * u32`) slot
//!   array, zeroes/initializes tables, and invokes `FUN_14325d710`.
//!
//! PC override:
//! - Populates shader/param metadata in RAM, allocates aligned VRAM BVH skinning & fixup
//!   scratch buffers, and registers each compute pipeline in Victory's arch-aware pipeline cache.

use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, ensure_arch_caches, fnv1a_64,
    register_pipeline_entry, runtime_state, write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x140cc5160;
pub const RVA: u32 = 0xcc5160;
pub const NAME: &str = "FUN_140cc5160";
pub const FAMILY: FunctionFamily = FunctionFamily::PhysicalGpu;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const SHADER_NAMES: [&str; 4] = [
    "bvh_skinning",
    "bvh_skinning_smh",
    "instance_rotation_fixup",
    "shader_binning_utils",
];

/// Parameter hashes observed in `FUN_140cc5160` paired with binding kind (`0..=3`).
pub const PARAM_BINDINGS: [(u32, u8); 10] = [
    (0x4c24_f4e0, 0),
    (0x7a03_2465, 0),
    (0x3d66_a9cf, 0),
    (0x16ee_62e6, 0),
    (0x95fb_3cde, 0),
    (0x42de_ed2a, 1),
    (0x4862_f212, 0),
    (0xaa35_1f09, 0),
    (0x38ab_bede, 3),
    (0x293e_6476, 0),
];

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "BVH skinning compute shader descriptors in RAM paired with VRAM scratch & pipeline cache",
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BvhSkinningState {
    pub ram_descriptors: usize,
    pub vram_scratch: usize,
    pub slot_table_ram: usize,
    pub bytes: usize,
}

/// Allocates and fills BVH skinning descriptor RAM tables, VRAM scratch space, and pipeline cache entries.
pub fn initialize_with(
    alloc: &mut OverrideAllocator,
    scratch_bytes: usize,
) -> Result<BvhSkinningState, AllocError> {
    let _ = ensure_arch_caches(None);

    let bytes = scratch_bytes.max(0x1280);
    let (ram_descriptors, vram_scratch) = alloc_staged_vram_pair(
        alloc,
        bytes,
        256,
        OwnerKind::PhysicalGpu,
        VA,
        "FUN_140cc5160_bvh_skinning",
    )?;
    let slot_table_ram = match alloc.alloc_ram(
        0x7c,
        16,
        OwnerKind::CpuHeap,
        VA,
        "FUN_140cc5160_slot_array",
    ) {
        Ok(addr) => addr,
        Err(err) => {
            let _ = alloc.free_ram(ram_descriptors);
            let _ = alloc.free_vram(vram_scratch);
            return Err(err);
        }
    };

    // SAFETY: `ram_descriptors` holds `bytes` bytes; `slot_table_ram` holds `0x7c` (`31 * u32`) bytes.
    unsafe {
        let _ = zero_mem(ram_descriptors as *mut u8, bytes);
        let _ = zero_mem(slot_table_ram as *mut u8, 0x7c);
        for (idx, &(hash, kind)) in PARAM_BINDINGS.iter().enumerate() {
            let entry_off = idx * 8;
            if entry_off + 8 <= bytes {
                let _ = write_unaligned_at::<u32>(ram_descriptors as *mut u8, entry_off, hash);
                let _ = write_unaligned_at::<u8>(ram_descriptors as *mut u8, entry_off + 4, kind);
            }
        }
        for slot in 0..0x1f {
            let _ = write_unaligned_at::<u32>(slot_table_ram as *mut u8, slot * 4, slot as u32);
        }
    }

    for &name in &SHADER_NAMES {
        let hash = fnv1a_64(name.as_bytes());
        register_pipeline_entry(hash, VA, 0, true, name);
    }
    runtime_state().registered_configs.insert(
        VA,
        format!("bvh_skinning:desc={ram_descriptors:#x}:vram={vram_scratch:#x}:slots={slot_table_ram:#x}"),
    );

    Ok(BvhSkinningState {
        ram_descriptors,
        vram_scratch,
        slot_table_ram,
        bytes,
    })
}

/// C ABI override entry point matching `void FUN_140cc5160(void)`.
pub extern "system" fn override_entry() {
    let mut alloc = crate::overrides::memory::global_allocator();
    let _ = initialize_with(&mut alloc, 0x1280);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::read_unaligned_at;

    #[test]
    fn initializes_bvh_skinning_tables_and_pipelines() {
        let mut alloc = OverrideAllocator::new();
        let state = initialize_with(&mut alloc, 0x1000).unwrap();
        assert_eq!(state.bytes, 0x1280);
        // SAFETY: `state.ram_descriptors` holds populated binding entries.
        unsafe {
            assert_eq!(
                read_unaligned_at::<u32>(state.ram_descriptors as *const u8, 0),
                Some(PARAM_BINDINGS[0].0)
            );
            assert_eq!(
                read_unaligned_at::<u32>(state.slot_table_ram as *const u8, 0x1e * 4),
                Some(0x1e)
            );
        }
        alloc.release_all();
    }
}
