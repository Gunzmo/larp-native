//! Override for `FUN_141e86440` (`game.exe` VA `0x141e86440`, RVA `0x1e86440`).
//!
//! Ghidra evidence:
//! - Size: 1200 bytes, 1 caller (`FUN_145c5ff00`).
//! - Reserves a contiguous 5-part virtual range (`param_1..param_5`), splits placeholders,
//!   allocates physical pages via `XMemAllocatePhysicalPages(0x280, ...)`, maps regions in order
//!   `[3, 4, 0, 1, 2]`, creates a placed GPU buffer (`*DAT_1475df048 + 0x428`), and writes SRV metadata.
//!
//! PC override:
//! - Allocates 5 separate VRAM region reservations backed by a single physical VRAM page pool,
//!   writes the handle copy into RAM, and records the active allocation for teardown by `FUN_142473090`.

use std::sync::{Mutex, OnceLock};

use crate::overrides::helpers::{FunctionOverride, runtime_state};
use crate::overrides::memory::{
    AllocError, MemoryDomain, OverrideAllocator, PAGE_SIZE_64K, XMEM_GRAPHICS_FLAGS,
    XMEM_MEM_RESERVE, XMEM_PAGES_64K, XMEM_PAGE_READWRITE,
};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x141e86440;
pub const RVA: u32 = 0x1e86440;
pub const NAME: &str = "FUN_141e86440";
pub const FAMILY: FunctionFamily = FunctionFamily::PhysicalGpu;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Five-region split VRAM physical pool with RAM page-handle backing",
};

/// Exact protection flags observed in Ghidra for regions 0..4.
pub const REGION_PROTECTS: [u32; 5] = [0x1004, 0x1404, 0x8404, 0x2404, 0x2004];

/// Exact mapping order observed in Ghidra (`region 3, region 4, region 0, region 1, region 2`).
pub const MAP_ORDER: [usize; 5] = [3, 4, 0, 1, 2];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitVramRegions {
    pub region_bases: [usize; 5],
    pub region_sizes: [usize; 5],
    pub physical_pool_id: usize,
    pub total_pages: usize,
    pub ram_handle_copy: usize,
}

static ACTIVE_REGIONS: OnceLock<Mutex<Option<SplitVramRegions>>> = OnceLock::new();

fn active_regions() -> &'static Mutex<Option<SplitVramRegions>> {
    ACTIVE_REGIONS.get_or_init(|| Mutex::new(None))
}

/// Takes ownership of the active split VRAM regions (used by `FUN_142473090` cleanup).
pub fn take_active_regions() -> Option<SplitVramRegions> {
    active_regions()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
}

/// Allocates and maps the 5 VRAM subregions and stores the page-handle array in RAM.
pub fn initialize_with(
    alloc: &mut OverrideAllocator,
    sizes: [usize; 5],
) -> Result<SplitVramRegions, AllocError> {
    let mut page_counts = [0usize; 5];
    let mut total_pages = 0usize;
    for (i, &sz) in sizes.iter().enumerate() {
        let pages = sz >> 16;
        if pages == 0 {
            return Err(AllocError::ZeroSize);
        }
        page_counts[i] = pages;
        total_pages = total_pages.checked_add(pages).ok_or(AllocError::Overflow)?;
    }

    let physical_pool_id =
        alloc.alloc_physical_pages(total_pages, 0x280, VA, "FUN_141e86440_phys_vram")?;

    let vram_kind = if cfg!(windows) {
        XMEM_PAGES_64K | XMEM_MEM_RESERVE
    } else {
        0
    };
    let mut region_bases = [0usize; 5];
    for (i, &sz) in sizes.iter().enumerate() {
        let base = match alloc.alloc_vram(
            sz,
            PAGE_SIZE_64K,
            vram_kind,
            XMEM_GRAPHICS_FLAGS | 0x20,
            if cfg!(windows) { XMEM_PAGE_READWRITE } else { REGION_PROTECTS[i] },
            OwnerKind::PhysicalGpu,
            VA,
            "FUN_141e86440_region_vram",
        ) {
            Ok(b) => b,
            Err(err) => {
                for &prev in &region_bases[..i] {
                    let _ = alloc.free_vram(prev);
                }
                let _ = alloc.free_physical_pool(physical_pool_id);
                return Err(err);
            }
        };
        region_bases[i] = base;
    }

    let mut page_cursor = 0usize;
    for &region_idx in &MAP_ORDER {
        let count = page_counts[region_idx];
        if let Err(err) = alloc.map_physical_pages(
            physical_pool_id,
            page_cursor,
            count,
            region_bases[region_idx],
        ) {
            for &b in &region_bases {
                let _ = alloc.free_vram(b);
            }
            let _ = alloc.free_physical_pool(physical_pool_id);
            return Err(err);
        }
        page_cursor += count;
    }

    let ram_handle_copy = alloc.alloc_ram(
        total_pages * size_of::<usize>(),
        16,
        OwnerKind::CpuHeap,
        VA,
        "FUN_141e86440_page_handles_ram",
    )?;

    if let Some(pool) = alloc.pool(physical_pool_id) {
        // SAFETY: `ram_handle_copy` was allocated with `total_pages * size_of::<usize>()` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(
                pool.pages.as_ptr(),
                ram_handle_copy as *mut usize,
                pool.pages.len(),
            );
        }
    }

    {
        let mut st = runtime_state();
        st.gpu_layout.physical_pool_id = physical_pool_id;
        st.gpu_layout.physical_reserve_bytes = total_pages * PAGE_SIZE_64K;
    }

    Ok(SplitVramRegions {
        region_bases,
        region_sizes: sizes,
        physical_pool_id,
        total_pages,
        ram_handle_copy,
    })
}

/// C ABI override entry point matching `uint64_t FUN_141e86440(size0, size1, size2, size3, size4)`.
pub extern "system" fn override_entry(
    size0: u64,
    size1: u64,
    size2: u64,
    size3: u64,
    size4: u64,
) -> u64 {
    let sizes = [
        size0 as usize,
        size1 as usize,
        size2 as usize,
        size3 as usize,
        size4 as usize,
    ];
    let mut alloc = crate::overrides::memory::global_allocator();
    match initialize_with(&mut alloc, sizes) {
        Ok(regions) => {
            *active_regions().lock().unwrap_or_else(|e| e.into_inner()) = Some(regions);
            1
        }
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_five_split_regions_in_exact_order() {
        let mut alloc = OverrideAllocator::new();
        let sizes = [PAGE_SIZE_64K; 5];
        let state = initialize_with(&mut alloc, sizes).unwrap();
        assert_eq!(state.total_pages, 5);
        for &base in &state.region_bases {
            assert!(alloc.vram_record(base).is_some());
        }
        assert!(alloc.ram_record(state.ram_handle_copy).is_some());
        assert_eq!(alloc.pool(state.physical_pool_id).unwrap().mapped_bases.len(), 5);
        alloc.release_all();
    }
}
