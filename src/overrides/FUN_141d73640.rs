//! Override for `FUN_141d73640` (`game.exe` VA `0x141d73640`, RVA `0x1d73640`).
//!
//! Ghidra evidence:
//! - Size: 410 bytes, 0 direct callers (render pass vtable entry).
//! - Checks pass mode (`*(i32*)(*(a2 + 0x18) + 0xc) != 5 || *(u8*)(a1 + 0x11) != 0`) and
//!   enable flags (`*(u8*)(a2 + 0x26) != 0 || *(u8*)(a2 + 0x27) == 1`), binds `"overlay"`
//!   shader/pass at slot `10` (`FUN_1405305f0`), sets `*(u8*)(a2 + 0x25) = 1`, and updates
//!   descriptor wrapper state.
//!
//! PC override:
//! - Ensures host-arch shader & pipeline caches are configured, registers `"overlay"` in
//!   [`crate::overrides::helpers::runtime_state`] draw passes/pipeline map, marks pass active
//!   at `a2 + 0x25`, and stages transient RAM/VRAM overlay binding memory.

use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, ensure_arch_caches, fnv1a_64, fnv1a_64_mix_u64,
    read_unaligned_at, register_pipeline_entry, runtime_state, write_unaligned_at,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x141d73640;
pub const RVA: u32 = 0x1d73640;
pub const NAME: &str = "FUN_141d73640";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERLAY_PASS_NAME: &str = "overlay";
pub const OVERLAY_SLOT: u32 = 10;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Per-frame overlay pass arch-cached shader registration and VRAM binding setup",
};

pub fn prepare_overlay_binding(
    alloc: &mut OverrideAllocator,
) -> Result<(usize, usize), AllocError> {
    alloc_staged_vram_pair(alloc, 0x100, 256, OwnerKind::Texture, VA, "FUN_141d73640_overlay")
}

/// Evaluates whether the overlay pass is enabled from `a1` and `a2`.
///
/// # Safety
/// Caller ensures non-null pointers cover the accessed overlay pass header offsets.
pub unsafe fn should_bind_overlay(a1: *const u8, a2: *const u8) -> bool {
    if a1.is_null() || a2.is_null() {
        return false;
    }
    // SAFETY: caller guarantees valid struct pointers.
    unsafe {
        let sub_ptr = read_unaligned_at::<u64>(a2, 0x18).unwrap_or(0) as *const u8;
        let mode = if sub_ptr.is_null() {
            0
        } else {
            read_unaligned_at::<i32>(sub_ptr, 0x0c).unwrap_or(0)
        };
        let a1_flag = read_unaligned_at::<u8>(a1, 0x11).unwrap_or(0);
        let enable_a = read_unaligned_at::<u8>(a2, 0x26).unwrap_or(0);
        let enable_b = read_unaligned_at::<u8>(a2, 0x27).unwrap_or(0);
        (mode != 5 || a1_flag != 0) && (enable_a != 0 || enable_b == 1)
    }
}

/// C ABI override entry point matching `uint64_t FUN_141d73640(void *a1, void *a2)`.
pub extern "system" fn override_entry(a1: *const u8, a2: *mut u8) -> u64 {
    if a2.is_null() {
        return 0;
    }
    // SAFETY: caller supplies `a2` (`>= 0x30` bytes) and `a1` (`>= 0x18` bytes when checked).
    unsafe {
        if !a1.is_null() && !should_bind_overlay(a1, a2) {
            return 0;
        }
        let _ = write_unaligned_at(a2, 0x25, 1u8);
    }

    let arch = ensure_arch_caches(None);
    let ps_hash = fnv1a_64(OVERLAY_PASS_NAME.as_bytes());
    let pso_hash = fnv1a_64_mix_u64(ps_hash, u64::from(OVERLAY_SLOT));
    register_pipeline_entry(
        pso_hash,
        fnv1a_64(arch.arch_tag.as_bytes()),
        ps_hash,
        false,
        OVERLAY_PASS_NAME,
    );
    runtime_state()
        .draw_passes
        .insert(OVERLAY_PASS_NAME.to_string(), OVERLAY_SLOT as u8);

    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_overlay_pass_and_registers_pipeline_when_enabled() {
        let mut a1 = [0u8; 0x20];
        a1[0x11] = 1;
        let sub = [0u8; 0x10];
        let mut a2 = [0u8; 0x30];
        // SAFETY: local structs are sized for the tested offsets.
        unsafe {
            let _ = write_unaligned_at(a2.as_mut_ptr(), 0x18, sub.as_ptr() as u64);
            a2[0x27] = 1;
        }
        let rc = override_entry(a1.as_ptr(), a2.as_mut_ptr());
        assert_eq!(rc, 0);
        assert_eq!(a2[0x25], 1);
        assert_eq!(
            runtime_state().draw_passes.get(OVERLAY_PASS_NAME),
            Some(&(OVERLAY_SLOT as u8))
        );
    }
}
