//! Override for `FUN_1457010f0` (`game.exe` VA `0x1457010f0`, RVA `0x57010f0`).
//!
//! Ghidra evidence:
//! - Size: 421 bytes, 1 caller (`FUN_140cba630`).
//! - Zeroes a `0x1000`-byte constant buffer, allocates a `0x78`-byte descriptor (`FUN_144f97130`),
//!   binds `(2, 0x1000, 1, ...)` via `FUN_141d40f90`, looks up compute shader `"puddleDetectCS"`
//!   (`0x2aa07b2c`, params `0x81e3fd70`, `0xc673f952`), pass `"puddledetect"`, and builds blend
//!   and depth-stencil states for Victory's graphics/compute pipeline cache.
//!
//! PC override:
//! - Allocates and zeroes the `0x78`-byte descriptor and `0x1000`-byte VRAM buffer, populates the
//!   compute/render state metadata, and registers `"puddleDetectCS"` / `"puddledetect"` in
//!   Victory's host-arch pipeline cache.

use crate::overrides::helpers::{
    FunctionOverride, alloc_shader_binding_block, ensure_arch_caches, fnv1a_64,
    register_pipeline_entry, runtime_state, write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x1457010f0;
pub const RVA: u32 = 0x57010f0;
pub const NAME: &str = "FUN_1457010f0";
pub const FAMILY: FunctionFamily = FunctionFamily::ShaderDispatch;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const SHADER_NAME: &str = "puddleDetectCS";
pub const PASS_NAME: &str = "puddledetect";
pub const CB_BYTES: usize = 0x1000;
pub const ENTRY_HASH: u32 = 0x2aa0_7b2c;
pub const PARAM_HASHES: [(u32, u8); 2] = [(0x81e3_fd70, 0), (0xc673_f952, 1)];
pub const BLEND_STATE_QWORD: u64 = 0x0101_0102_0104_0301;
pub const DEPTH_STENCIL_QWORD: u64 = 0x0108_0101_01ff_ff00;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "puddleDetectCS compute shader setup, 0x1000B zeroed VRAM CB, and pipeline registration",
};

pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<(usize, Option<usize>), AllocError> {
    let _ = ensure_arch_caches(None);
    let (ram_desc, vram_opt) = alloc_shader_binding_block(
        alloc,
        CB_BYTES,
        VA,
        OwnerKind::ComputeDispatch,
        "FUN_1457010f0_puddle_cs",
    )?;

    // SAFETY: `ram_desc` owns `0x78` writable bytes; `vram_opt` when mapped on host/non-placeholder.
    unsafe {
        let ptr = ram_desc as *mut u8;
        let _ = zero_mem(ptr, 0x78);
        let _ = write_unaligned_at::<u32>(ptr, 0x10, ENTRY_HASH);
        let _ = write_unaligned_at::<u32>(ptr, 0x14, PARAM_HASHES[0].0);
        let _ = write_unaligned_at::<u32>(ptr, 0x18, PARAM_HASHES[1].0);
        let _ = write_unaligned_at::<u64>(ptr, 0x20, BLEND_STATE_QWORD);
        let _ = write_unaligned_at::<u64>(ptr, 0x28, DEPTH_STENCIL_QWORD);
        if let Some(vram) = vram_opt {
            let _ = write_unaligned_at::<u64>(ptr, 0x58, vram as u64);
            if !cfg!(windows) {
                let _ = zero_mem(vram as *mut u8, CB_BYTES);
            }
        }
    }

    let cs_hash = fnv1a_64(SHADER_NAME.as_bytes());
    let pass_hash = fnv1a_64(PASS_NAME.as_bytes());
    register_pipeline_entry(cs_hash, VA, 0, true, SHADER_NAME);
    register_pipeline_entry(pass_hash, cs_hash, pass_hash, false, PASS_NAME);
    runtime_state().draw_passes.entry(PASS_NAME.to_string()).or_insert(5);

    Ok((ram_desc, vram_opt))
}

/// C ABI override entry point matching `void FUN_1457010f0(void)`.
pub extern "system" fn override_entry() {
    let mut alloc = crate::overrides::memory::global_allocator();
    let _ = initialize_with(&mut alloc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::read_unaligned_at;

    #[test]
    fn initializes_puddle_detect_descriptor_and_pipeline() {
        let mut alloc = OverrideAllocator::new();
        let (ram, vram) = initialize_with(&mut alloc).unwrap();
        assert!(vram.is_some());
        // SAFETY: `ram` holds `0x78` valid bytes.
        unsafe {
            assert_eq!(read_unaligned_at::<u32>(ram as *const u8, 0x10), Some(ENTRY_HASH));
            assert_eq!(read_unaligned_at::<u64>(ram as *const u8, 0x58), vram.map(|v| v as u64));
        }
        alloc.release_all();
    }
}
