//! Override for `FUN_14247af60` (`game.exe` VA `0x14247af60`, RVA `0x247af60`).
//!
//! Ghidra evidence:
//! - Size: 1440 bytes, 1 caller (`FUN_142478440`).
//! - Allocates per-pass index lookup tables (`FUN_1419f48e0`, `FUN_144f97130`) in RAM
//!   with trailing sentinel `0xffff_ffff`, builds default null graphics program (`FUN_141d65750`),
//!   verifies pass IDs (`"unlit_draw"=0`, `"depth_draw"=1`, `"draw"=2`, `"tess_draw"=3`),
//!   and registers indirect argument signatures (`DispatchIndirectArgs` 12B,
//!   `DrawIndirectArgs` 16B, `DrawIndexedIndirectArgs` 20B).
//!
//! PC override:
//! - Fills indirect signatures, free-index pass lookup tables, and draw-pass IDs into RAM
//!   and `helpers::runtime_state()`, reserves VRAM indirect-argument backing, and warms
//!   Victory's host-arch pipeline cache.

use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, ensure_arch_caches, fnv1a_64,
    register_pipeline_entry, runtime_state, write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x14247af60;
pub const RVA: u32 = 0x247af60;
pub const NAME: &str = "FUN_14247af60";
pub const FAMILY: FunctionFamily = FunctionFamily::ShaderDispatch;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const INDIRECT_SIGNATURES: [(&str, usize, usize); 3] = [
    ("DispatchIndirectArgs", 3, 0x0c),
    ("DrawIndirectArgs", 4, 0x10),
    ("DrawIndexedIndirectArgs", 5, 0x14),
];

pub const DRAW_PASS_IDS: [(&str, u8); 4] = [
    ("unlit_draw", 0),
    ("depth_draw", 1),
    ("draw", 2),
    ("tess_draw", 3),
];

pub const DEFAULT_PASS_SLOTS: usize = 64;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Indirect draw/dispatch signatures, pass table (RAM), VRAM buffer, and pipeline warmup",
};

pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<(usize, usize), AllocError> {
    let _ = ensure_arch_caches(None);
    let (ram, vram) = alloc_staged_vram_pair(
        alloc,
        0x1000,
        256,
        OwnerKind::ComputeDispatch,
        VA,
        "FUN_14247af60_indirect",
    )?;

    // Fill the free-index chain (`[1, 2, ..., N-1, 0xffffffff]`) and signature descriptors in RAM.
    // SAFETY: `ram` owns `0x1000` writable bytes.
    unsafe {
        let ptr = ram as *mut u8;
        let _ = zero_mem(ptr, 0x1000);
        for i in 0..DEFAULT_PASS_SLOTS {
            let next = if i + 1 == DEFAULT_PASS_SLOTS {
                u32::MAX
            } else {
                (i + 1) as u32
            };
            let _ = write_unaligned_at::<u32>(ptr, i * 4, next);
        }
        for (idx, &(name, arg_count, byte_stride)) in INDIRECT_SIGNATURES.iter().enumerate() {
            let sig_off = 0x200 + idx * 0x18;
            let _ = write_unaligned_at::<u64>(ptr, sig_off, fnv1a_64(name.as_bytes()));
            let _ = write_unaligned_at::<u32>(ptr, sig_off + 8, arg_count as u32);
            let _ = write_unaligned_at::<u32>(ptr, sig_off + 12, byte_stride as u32);
        }
    }

    {
        let mut st = runtime_state();
        for &(pass, id) in &DRAW_PASS_IDS {
            st.draw_passes.insert(pass.to_string(), id);
        }
        for &(sig, args, stride) in &INDIRECT_SIGNATURES {
            st.indirect_signatures.insert(sig.to_string(), (args, stride));
        }
    }
    register_pipeline_entry(fnv1a_64(b"null_graphics_pso"), VA, 0, false, "null_graphics_pso");

    Ok((ram, vram))
}

/// C ABI override entry point matching `void FUN_14247af60(void)`.
pub extern "system" fn override_entry() {
    let mut alloc = crate::overrides::memory::global_allocator();
    let _ = initialize_with(&mut alloc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::read_unaligned_at;

    #[test]
    fn fills_pass_freelist_and_registers_indirect_signatures() {
        let mut alloc = OverrideAllocator::new();
        let (ram, _vram) = initialize_with(&mut alloc).unwrap();
        // SAFETY: `ram` has 0x1000 valid bytes.
        unsafe {
            assert_eq!(read_unaligned_at::<u32>(ram as *const u8, 0), Some(1));
            assert_eq!(
                read_unaligned_at::<u32>(ram as *const u8, (DEFAULT_PASS_SLOTS - 1) * 4),
                Some(u32::MAX)
            );
            assert_eq!(read_unaligned_at::<u32>(ram as *const u8, 0x208), Some(3));
            assert_eq!(read_unaligned_at::<u32>(ram as *const u8, 0x20c), Some(0x0c));
        }
        let st = runtime_state();
        assert_eq!(st.draw_passes.get("tess_draw"), Some(&3));
        assert_eq!(st.indirect_signatures.get("DrawIndexedIndirectArgs"), Some(&(5, 0x14)));
        drop(st);
        alloc.release_all();
    }
}
