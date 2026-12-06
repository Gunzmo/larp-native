//! Override for `FUN_145c11310` (`game.exe` VA `0x145c11310`, RVA `0x5c11310`).
//!
//! Ghidra evidence:
//! - Size: 1227 bytes, 1 caller (`FUN_145c11180`).
//! - Builds 3 packed 6-byte descriptor records (`DAT_14855a246`, `DAT_14855a24c`,
//!   `DAT_14855a252`) via `FUN_141d186a0`, registers `{0x1c1c1c, 0x14}`, looks up shader
//!   `"reflectiongbuffer"` (`FUN_1419f3f90`), and binds 3 constant descriptor slots via
//!   `FUN_1419f4070` with capacities `[0x10000, 0x10, 4]` and masks `[0xfffff, 1, 0xfffff]`.
//!
//! PC override:
//! - Ensures host-arch shader & pipeline caches are active (`ensure_arch_caches`), registers
//!   `"reflectiongbuffer"` in [`crate::overrides::helpers::register_pipeline_entry`], and allocates
//!   staged RAM/VRAM constant descriptor blocks.

use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, ensure_arch_caches, fnv1a_64, fnv1a_64_mix_u64,
    register_pipeline_entry, runtime_state, write_unaligned_at,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x145c11310;
pub const RVA: u32 = 0x5c11310;
pub const NAME: &str = "FUN_145c11310";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const SHADER_NAME: &str = "reflectiongbuffer";
pub const PARAM_MASKS: [u32; 3] = [0x000f_ffff, 1, 0x000f_ffff];
pub const PARAM_SIZES: [u32; 3] = [0x10000, 0x10, 4];
pub const PARAM_COUNTS: [u32; 3] = [1, 1, 8];
pub const FORMAT_DESC: (u64, u8) = (0x1c_1c1c, 0x14);

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Reflection G-Buffer arch-cached shader pipeline and descriptor CB staging",
};

pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<(usize, usize), AllocError> {
    let arch = ensure_arch_caches(None);
    let ps_hash = fnv1a_64(SHADER_NAME.as_bytes());
    let root_hash = fnv1a_64_mix_u64(ps_hash, u64::from(PARAM_SIZES[0]));
    let pso_hash = fnv1a_64_mix_u64(root_hash, fnv1a_64(arch.arch_tag.as_bytes()));
    register_pipeline_entry(pso_hash, root_hash, ps_hash, false, SHADER_NAME);

    let (ram, vram) =
        alloc_staged_vram_pair(alloc, 0x100, 256, OwnerKind::Texture, VA, "FUN_145c11310_cb")?;
    // SAFETY: `ram` and `vram` are 256-byte buffers allocated above.
    unsafe {
        let base = ram as *mut u8;
        core::ptr::write_bytes(base, 0, 0x100);
        let _ = write_unaligned_at(base, 0x00, ps_hash);
        let _ = write_unaligned_at(base, 0x08, FORMAT_DESC.0);
        let _ = write_unaligned_at(base, 0x10, FORMAT_DESC.1);
        for i in 0..3 {
            let off = 0x20 + i * 0x10;
            let _ = write_unaligned_at(base, off, PARAM_MASKS[i]);
            let _ = write_unaligned_at(base, off + 4, PARAM_SIZES[i]);
            let _ = write_unaligned_at(base, off + 8, PARAM_COUNTS[i]);
        }
        alloc.stage_ram_to_vram(base as *const u8, vram as *mut u8, 0x100)?;
    }

    runtime_state()
        .registered_configs
        .insert(ps_hash, format!("{SHADER_NAME}:arch={}", arch.arch_tag));

    Ok((ram, vram))
}

/// C ABI override entry point matching `void FUN_145c11310(void)`.
pub extern "system" fn override_entry() {
    let mut alloc = crate::overrides::memory::global_allocator();
    let _ = initialize_with(&mut alloc);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_reflectiongbuffer_pipeline_and_stages_cb() {
        let mut alloc = OverrideAllocator::new();
        let (ram, vram) = initialize_with(&mut alloc).unwrap();
        assert_ne!(ram, vram);
        let ps_hash = fnv1a_64(SHADER_NAME.as_bytes());
        assert!(
            runtime_state()
                .pipelines
                .values()
                .any(|p| p.pixel_shader_hash == ps_hash && p.label == SHADER_NAME)
        );
        // SAFETY: `vram` holds 256 staged bytes.
        let staged_hash = unsafe { (vram as *const u64).read_unaligned() };
        assert_eq!(staged_hash, ps_hash);
        alloc.release_all();
    }
}
