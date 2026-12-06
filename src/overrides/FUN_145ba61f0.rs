//! Override for `FUN_145ba61f0` (`game.exe` VA `0x145ba61f0`, RVA `0x5ba61f0`).
//!
//! Ghidra evidence:
//! - Size: 167 bytes, 1 caller (`FUN_145ba61c0`).
//! - Initializes the global `"BvhDrawableStore"` (resource slot `0xf`, align `1`, pool flag `6`)
//!   and initializes lock/path metadata (`FUN_1419ca0b0`, `FUN_141a625a0`, `FUN_144ebbc30(0xf, 0)`,
//!   `FUN_145978830`).
//!
//! PC override:
//! - Populates `BvhDrawableStore` metadata in RAM (name, slot `0xf`, flag `6`), reserves
//!   its VRAM tracking buffer (`OwnerKind::PhysicalGpu`), and records the store in runtime state.

use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, fnv1a_64, runtime_state, write_c_str,
    write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x145ba61f0;
pub const RVA: u32 = 0x5ba61f0;
pub const NAME: &str = "FUN_145ba61f0";
pub const FAMILY: FunctionFamily = FunctionFamily::PhysicalGpu;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const STORE_NAME: &str = "BvhDrawableStore";
pub const STORE_SLOT: u32 = 0xf;
pub const STORE_FLAGS: u32 = 6;
pub const STORE_BYTES: usize = 0x1000;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "BvhDrawableStore initialization with filled RAM metadata and VRAM tracking backing",
};

/// Allocates and initializes the `BvhDrawableStore` header in RAM plus VRAM backing.
pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<(usize, usize), AllocError> {
    let (ram, vram) =
        alloc_staged_vram_pair(alloc, STORE_BYTES, 256, OwnerKind::PhysicalGpu, VA, STORE_NAME)?;
    // SAFETY: `ram` owns `STORE_BYTES` writable bytes.
    unsafe {
        let ptr = ram as *mut u8;
        let _ = zero_mem(ptr, STORE_BYTES);
        let _ = write_unaligned_at::<u32>(ptr, 0, STORE_SLOT);
        let _ = write_unaligned_at::<u32>(ptr, 4, STORE_FLAGS);
        let _ = write_unaligned_at::<u64>(ptr, 8, vram as u64);
        let _ = write_c_str(ptr.add(0x10), 64, STORE_NAME);
    }
    runtime_state().registered_configs.insert(
        fnv1a_64(STORE_NAME.as_bytes()),
        format!("{STORE_NAME}:slot={STORE_SLOT:#x}:ram={ram:#x}:vram={vram:#x}"),
    );
    Ok((ram, vram))
}

/// C ABI override entry point matching `void FUN_145ba61f0(void)`.
pub extern "system" fn override_entry() {
    let mut alloc = crate::overrides::memory::global_allocator();
    let _ = initialize_with(&mut alloc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::read_unaligned_at;

    #[test]
    fn fills_bvh_drawable_store_metadata() {
        let mut alloc = OverrideAllocator::new();
        let (ram, vram) = initialize_with(&mut alloc).unwrap();
        // SAFETY: `ram` has at least `STORE_BYTES` valid bytes.
        unsafe {
            assert_eq!(read_unaligned_at::<u32>(ram as *const u8, 0), Some(STORE_SLOT));
            assert_eq!(read_unaligned_at::<u32>(ram as *const u8, 4), Some(STORE_FLAGS));
            assert_eq!(read_unaligned_at::<u64>(ram as *const u8, 8), Some(vram as u64));
        }
        alloc.release_all();
    }
}
