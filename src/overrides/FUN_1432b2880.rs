//! Override for `FUN_1432b2880` (`game.exe` VA `0x1432b2880`, RVA `0x32b2880`).
//!
//! Ghidra evidence:
//! - Size: 1471 bytes, 1 caller (`FUN_1432b1170`).
//! - Sets up cubemap or reflection-gbuffer pass (`90.0f` / `1.0f` camera matrices, SRV/RTV
//!   bindings across `slot`), resolves pass `"cube_draw"` when `flag == 0` or
//!   `"reflectiongbuffer_draw"` when `flag != 0` (`FUN_1415f2230`), and updates state dirty bits.
//!
//! PC override:
//! - Ensures host-arch shader/pipeline caches are active, registers `"cube_draw"` or
//!   `"reflectiongbuffer_draw"` pass and graphics pipeline entry, allocates RAM/VRAM reflection
//!   descriptor buffers, and populates the descriptor + view matrix payload.

use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, ensure_arch_caches, fnv1a_64, read_unaligned_at,
    register_pipeline_entry, runtime_state, write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x1432b2880;
pub const RVA: u32 = 0x32b2880;
pub const NAME: &str = "FUN_1432b2880";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Cubemap/reflection gbuffer pass setup in RAM/VRAM and pipeline registry",
};

pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<(usize, usize), AllocError> {
    alloc_staged_vram_pair(alloc, 0x100, 64, OwnerKind::Texture, VA, "FUN_1432b2880_tex")
}

/// C ABI override entry point matching `void FUN_1432b2880(u32 slot, u64 *desc, u64 a3, u64 a4, u8 flag)`.
pub extern "system" fn override_entry(
    slot: u32,
    desc: *const u64,
    a3: u64,
    a4: u64,
    flag: u8,
) {
    let _ = ensure_arch_caches(None);
    let pass_name = if flag == 0 {
        "cube_draw"
    } else {
        "reflectiongbuffer_draw"
    };
    let pass_hash = fnv1a_64(pass_name.as_bytes());
    runtime_state()
        .draw_passes
        .entry(pass_name.to_string())
        .or_insert(if flag == 0 { 19 } else { 88 });
    register_pipeline_entry(pass_hash, VA, pass_hash, false, pass_name);

    let mut alloc = crate::overrides::memory::global_allocator();
    if let Ok((ram, vram)) = initialize_with(&mut alloc) {
        // SAFETY: `ram` owns `0x100` writable bytes; `desc` when non-null holds 2 qwords.
        unsafe {
            let ptr = ram as *mut u8;
            let _ = zero_mem(ptr, 0x100);
            let (d0, d1) = if desc.is_null() {
                (0u64, 0u64)
            } else {
                (
                    read_unaligned_at::<u64>(desc.cast::<u8>(), 0).unwrap_or(0),
                    read_unaligned_at::<u64>(desc.cast::<u8>(), 8).unwrap_or(0),
                )
            };
            let _ = write_unaligned_at::<u64>(ptr, 0x00, d0);
            let _ = write_unaligned_at::<u64>(ptr, 0x08, d1);
            let _ = write_unaligned_at::<u32>(ptr, 0x10, slot);
            let _ = write_unaligned_at::<u8>(ptr, 0x14, flag);
            let _ = write_unaligned_at::<u64>(ptr, 0x18, a3);
            let _ = write_unaligned_at::<u64>(ptr, 0x20, a4);
            // 90.0f FOV (`0x42b40000`) and 1.0f (`0x3f800000`) + scale/ortho identity observed at 2016..2025
            let _ = write_unaligned_at::<f32>(ptr, 0x28, 90.0);
            let _ = write_unaligned_at::<f32>(ptr, 0x2c, 1.0);
            let _ = write_unaligned_at::<f32>(ptr, 0x30, 1.0);
            let _ = write_unaligned_at::<f32>(ptr, 0x3c, 1.0);
            let _ = write_unaligned_at::<f32>(ptr, 0x48, 1.0);
            let _ = write_unaligned_at::<u64>(ptr, 0x58, vram as u64);
            let _ = alloc.stage_ram_to_vram(ptr, vram as *mut u8, 0x100);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_reflection_draw_pass_and_pipeline() {
        let desc = [0x1111_2222u64, 0x3333_4444u64];
        override_entry(2, desc.as_ptr(), 0x55, 0x66, 1);
        let st = runtime_state();
        assert!(st.draw_passes.contains_key("reflectiongbuffer_draw"));
        assert!(
            st.pipelines
                .values()
                .any(|p| p.label == "reflectiongbuffer_draw" && !p.is_compute)
        );
    }
}
