//! Override for `FUN_1443a6110` (`game.exe` VA `0x1443a6110`, RVA `0x43a6110`).
//!
//! Ghidra evidence:
//! - Size: 33 bytes, 2 callers (`FUN_1443aec40`, `FUN_141e74390`).
//! - Calls `ApuAlloc(param_1, 0, param_2, 0x800, param_3)`.
//!
//! PC override:
//! - Routes directly to `OverrideAllocator::alloc_apu(..., 0x800, flags)` / `victory_hle::modules::audio::ApuAlloc`.

use core::ffi::c_void;

use crate::overrides::helpers::FunctionOverride;
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::FunctionFamily;

pub const VA: u64 = 0x1443a6110;
pub const RVA: u32 = 0x43a6110;
pub const NAME: &str = "FUN_1443a6110";
pub const FAMILY: FunctionFamily = FunctionFamily::ApuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::Apu;

pub const DEFAULT_APU_ALIGN: usize = 0x800;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "2 KiB-aligned APU heap allocation routed through HLE ApuAlloc",
};

/// Allocates `size` bytes on the APU heap with `0x800` alignment.
pub fn alloc_apu_block(
    alloc: &mut OverrideAllocator,
    size: u32,
    flags: u32,
) -> Result<(usize, u32), AllocError> {
    alloc.alloc_apu(size as usize, DEFAULT_APU_ALIGN, flags, VA, "FUN_1443a6110_apu")
}

/// C ABI override entry point matching `void FUN_1443a6110(void **out, uint32_t size, uint32_t flags)`.
pub extern "system" fn override_entry(out: *mut *mut c_void, size: u32, flags: u32) {
    if out.is_null() {
        return;
    }
    if size == 0 {
        // SAFETY: `out` checked non-null.
        unsafe { out.write(core::ptr::null_mut()) };
        return;
    }
    let mut alloc = crate::overrides::memory::global_allocator();
    if let Ok((ptr, _apu)) = alloc_apu_block(&mut alloc, size, flags) {
        // SAFETY: `out` checked non-null.
        unsafe { out.write(ptr as *mut c_void) };
    } else {
        // SAFETY: `out` checked non-null.
        unsafe { out.write(core::ptr::null_mut()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_2kib_aligned_apu_memory() {
        let mut alloc = OverrideAllocator::new();
        let (ptr, dev) = alloc_apu_block(&mut alloc, 0x1200, 2).unwrap();
        assert_eq!(ptr % DEFAULT_APU_ALIGN, 0);
        assert_ne!(dev, 0);
        assert_eq!(alloc.stats().live_apu_bytes, 0x1200);
        alloc.release_all();
    }
}
