//! Override for `FUN_142473090` (`game.exe` VA `0x142473090`, RVA `0x2473090`).
//!
//! Ghidra evidence:
//! - Size: 303 bytes, 2 callers (`FUN_14248b570`, `FUN_142481c30`).
//! - Tears down the 5-region VRAM pool initialized by `FUN_141e86440`:
//!   - Unmaps regions (`XMemMapPhysicalPages(..., 0)`)
//!   - Frees physical pages (`XMemFreePhysicalPages`)
//!   - Frees RAM page handle table (`thunk_FUN_140003ab0`)
//!   - Releases virtual reservations (`VirtualFree(..., 0, MEM_RELEASE)`).
//!
//! PC override:
//! - Flushes pipeline cache, unmaps and frees the active `SplitVramRegions` physical pool,
//!   all 5 VRAM region reservations, and the RAM handle copy, then resets GPU pool layout metadata.

use crate::FunctionFamily;
use crate::overrides::FUN_141e86440::{SplitVramRegions, take_active_regions};
use crate::overrides::helpers::{FunctionOverride, flush_pipeline_cache, runtime_state};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};

pub const VA: u64 = 0x142473090;
pub const RVA: u32 = 0x2473090;
pub const NAME: &str = "FUN_142473090";
pub const FAMILY: FunctionFamily = FunctionFamily::ResourceCleanup;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Teardown for split VRAM physical pool, region reservations, and RAM handle table",
};

/// Releases all VRAM and RAM allocations owned by `regions`.
pub fn cleanup_with(
    alloc: &mut OverrideAllocator,
    regions: SplitVramRegions,
) -> Result<(), AllocError> {
    alloc.free_physical_pool(regions.physical_pool_id)?;
    for &base in &regions.region_bases {
        alloc.free_vram(base)?;
    }
    alloc.free_ram(regions.ram_handle_copy)?;
    let mut st = runtime_state();
    if st.gpu_layout.physical_pool_id == regions.physical_pool_id {
        st.gpu_layout.physical_pool_id = 0;
        st.gpu_layout.physical_reserve_bytes = 0;
    }
    Ok(())
}

/// C ABI override entry point matching `void FUN_142473090(void)`.
pub extern "system" fn override_entry() {
    flush_pipeline_cache();
    let mut alloc = crate::overrides::memory::global_allocator();
    if let Some(regions) = take_active_regions() {
        let _ = cleanup_with(&mut alloc, regions);
    } else {
        alloc.release_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::FUN_141e86440;
    use crate::overrides::memory::PAGE_SIZE_64K;

    #[test]
    fn releases_all_split_vram_and_ram_resources() {
        let mut alloc = OverrideAllocator::new();
        let regions = FUN_141e86440::initialize_with(&mut alloc, [PAGE_SIZE_64K; 5]).unwrap();
        assert!(alloc.stats().live_vram_bytes > 0);
        assert!(alloc.stats().live_ram_bytes > 0);
        cleanup_with(&mut alloc, regions).unwrap();
        assert_eq!(alloc.stats().live_vram_bytes, 0);
        assert_eq!(alloc.stats().live_ram_bytes, 0);
        assert_eq!(alloc.stats().live_physical_pages, 0);
    }
}
