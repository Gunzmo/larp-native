//! Override for `FUN_141af3ba0` (`game.exe` VA `0x141af3ba0`, RVA `0x1af3ba0`).
//!
//! Note: Listed in both `GPU_FUNCTIONS` (`ShaderDispatch`) and `CPU_APU_FUNCTIONS` (`CpuHeap`)
//! in `manifest.rs`.
//!
//! Ghidra evidence:
//! - Size: 168 bytes, 1 caller (`FUN_1458370f0`).
//! - Resolves compute shaders `"GpuParticleUpdate"`, `"GpuParticleCollision"`,
//!   `"GpuParticleEmit"`, `"GpuParticleSort"` and populates a `0xf0`-byte (`30 * 8` entry)
//!   dispatch table (`lVar4` from `4` to `0xf4`, stride `8`).
//!
//! PC override:
//! - Populates the 30-entry GPU particle dispatch table in CPU RAM (`CpuHeap`),
//!   allocates VRAM compute dispatch staging (`OwnerKind::ComputeDispatch`),
//!   and registers all 4 compute pipelines in Victory's arch-aware pipeline cache.

use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, ensure_arch_caches, fnv1a_64,
    register_pipeline_entry, write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x141af3ba0;
pub const RVA: u32 = 0x1af3ba0;
pub const NAME: &str = "FUN_141af3ba0";
pub const FAMILY: FunctionFamily = FunctionFamily::ShaderDispatch;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const PARTICLE_SHADERS: [&str; 4] = [
    "GpuParticleUpdate",
    "GpuParticleCollision",
    "GpuParticleEmit",
    "GpuParticleSort",
];
pub const DISPATCH_TABLE_BYTES: usize = 0xf0;
pub const DISPATCH_SLOTS: usize = DISPATCH_TABLE_BYTES / 8;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "GPU particle compute shader dispatch table (RAM), VRAM buffer, and pipeline registration",
};

/// Allocates and fills the particle compute dispatch table and registers each compute shader pipeline.
pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<(usize, usize), AllocError> {
    let _ = ensure_arch_caches(None);
    let (ram, vram) = alloc_staged_vram_pair(
        alloc,
        DISPATCH_TABLE_BYTES.max(256),
        256,
        OwnerKind::ComputeDispatch,
        VA,
        "FUN_141af3ba0_particles",
    )?;

    let shader_hashes: [u64; 4] = [
        fnv1a_64(PARTICLE_SHADERS[0].as_bytes()),
        fnv1a_64(PARTICLE_SHADERS[1].as_bytes()),
        fnv1a_64(PARTICLE_SHADERS[2].as_bytes()),
        fnv1a_64(PARTICLE_SHADERS[3].as_bytes()),
    ];

    // SAFETY: `ram` owns at least 256 writable bytes (`> DISPATCH_SLOTS * 8`).
    unsafe {
        let ptr = ram as *mut u8;
        let _ = zero_mem(ptr, DISPATCH_TABLE_BYTES.max(256));
        for slot in 0..DISPATCH_SLOTS {
            let shader_idx = slot % shader_hashes.len();
            let _ = write_unaligned_at::<u64>(ptr, slot * 8, shader_hashes[shader_idx]);
        }
    }

    for (idx, &name) in PARTICLE_SHADERS.iter().enumerate() {
        register_pipeline_entry(shader_hashes[idx], VA, 0, true, name);
    }

    Ok((ram, vram))
}

/// C ABI override entry point matching `void FUN_141af3ba0(void)`.
pub extern "system" fn override_entry() {
    let mut alloc = crate::overrides::memory::global_allocator();
    let _ = initialize_with(&mut alloc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::read_unaligned_at;

    #[test]
    fn populates_particle_dispatch_table_and_registers_pipelines() {
        let mut alloc = OverrideAllocator::new();
        let (ram, _vram) = initialize_with(&mut alloc).unwrap();
        // SAFETY: `ram` holds `DISPATCH_SLOTS` filled u64 shader IDs.
        unsafe {
            assert_eq!(
                read_unaligned_at::<u64>(ram as *const u8, 0),
                Some(fnv1a_64(PARTICLE_SHADERS[0].as_bytes()))
            );
            assert_eq!(
                read_unaligned_at::<u64>(ram as *const u8, 8),
                Some(fnv1a_64(PARTICLE_SHADERS[1].as_bytes()))
            );
        }
        alloc.release_all();
    }
}
