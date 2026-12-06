//! Override for `FUN_141e6c110` (`game.exe` VA `0x141e6c110`, RVA `0x1e6c110`).
//!
//! Ghidra evidence:
//! - Size: 944 bytes, 1 caller (`FUN_145c4ceb0`).
//! - Calls `XMemVirtualAlloc`, `XMemAllocatePhysicalPages(0x380, ...)`,
//!   `XMemFreePhysicalPages`, `XMemMapPhysicalPages`, `VirtualFree`, `FUN_144f97130`.
//! - Packs 64 KiB physical page handles into 21-bit entries (`3` per `u64` at `DAT_1471bfcc0`),
//!   initializes a 21-bit free-list (`DAT_1471bfcd0`) ending in `0x1fffff`, and allocates a
//!   per-page state bitmap (`DAT_1471bfab0`).
//!
//! PC override:
//! - Allocates physical 64 KiB pages in VRAM (`PhysicalPagePool`) and maps them into a
//!   dedicated VRAM virtual reservation (`OwnerKind::PhysicalGpu`), records layout in
//!   [`crate::overrides::helpers::runtime_state`], and keeps the 21-bit packed page table,
//!   free-list, and page bitmap in system RAM.

use crate::overrides::helpers::{FunctionOverride, ensure_arch_caches, runtime_state};
use crate::overrides::memory::{
    AllocError, MemoryDomain, OverrideAllocator, PAGE_SIZE_64K, XMEM_GRAPHICS_FLAGS,
    XMEM_MEM_RESERVE, XMEM_PAGES_64K, XMEM_PAGE_READWRITE, is_series_s, pack_21bit_entries,
};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x141e6c110;
pub const RVA: u32 = 0x1e6c110;
pub const NAME: &str = "FUN_141e6c110";
pub const FAMILY: FunctionFamily = FunctionFamily::PhysicalGpu;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Physical 64 KiB VRAM page pool with RAM-hosted 21-bit packed page tables and bitmap",
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysicalGpuPoolState {
    pub vram_base: usize,
    pub virtual_bytes: usize,
    pub physical_pool_id: usize,
    pub page_count: usize,
    pub packed_page_table_ram: usize,
    pub free_list_ram: usize,
    pub state_bitmap_ram: usize,
}

/// Builds the 21-bit free-list table (`[1, 2, ..., count - 1, 0x1fffff]`) matching `FUN_141e6c110`.
pub fn build_free_list(page_count: usize) -> Vec<u64> {
    if page_count == 0 {
        return Vec::new();
    }
    let mut entries = Vec::with_capacity(page_count);
    for i in 0..page_count.saturating_sub(1) {
        entries.push((i + 1) as u32);
    }
    entries.push(0x1f_ffff);
    pack_21bit_entries(&entries)
}

/// Initializes the physical VRAM pool, RAM page-table metadata, and runtime GPU layout status.
pub fn initialize_with(
    alloc: &mut OverrideAllocator,
    virtual_bytes: usize,
    physical_bytes: usize,
) -> Result<PhysicalGpuPoolState, AllocError> {
    let page_count = physical_bytes >> 16;
    if virtual_bytes == 0 || page_count == 0 {
        return Err(AllocError::ZeroSize);
    }

    let _ = ensure_arch_caches(None);

    let physical_pool_id =
        alloc.alloc_physical_pages(page_count, 0x380, VA, "FUN_141e6c110_phys_vram")?;

    let vram_kind = if cfg!(windows) {
        XMEM_PAGES_64K | XMEM_MEM_RESERVE
    } else {
        0
    };
    let vram_base = match alloc.alloc_vram(
        virtual_bytes.max(page_count * PAGE_SIZE_64K),
        PAGE_SIZE_64K,
        vram_kind,
        XMEM_GRAPHICS_FLAGS | 0x20,
        XMEM_PAGE_READWRITE,
        OwnerKind::PhysicalGpu,
        VA,
        "FUN_141e6c110_vram_va",
    ) {
        Ok(addr) => addr,
        Err(err) => {
            let _ = alloc.free_physical_pool(physical_pool_id);
            return Err(err);
        }
    };

    if let Err(err) = alloc.map_physical_pages(physical_pool_id, 0, page_count, vram_base) {
        let _ = alloc.free_vram(vram_base);
        let _ = alloc.free_physical_pool(physical_pool_id);
        return Err(err);
    }

    let packed_indices: Vec<u32> = alloc
        .pool(physical_pool_id)
        .map(|p| p.pages.iter().map(|&h| ((h >> 4) & 0x1f_ffff) as u32).collect())
        .unwrap_or_default();
    let packed_table = pack_21bit_entries(&packed_indices);
    let free_list = build_free_list(page_count);

    let packed_page_table_ram = alloc.alloc_ram(
        (packed_table.len() * 8).max(8),
        8,
        OwnerKind::CpuHeap,
        VA,
        "FUN_141e6c110_packed_table",
    )?;
    let free_list_ram = alloc.alloc_ram(
        (free_list.len() * 8).max(8),
        8,
        OwnerKind::CpuHeap,
        VA,
        "FUN_141e6c110_free_list",
    )?;
    let state_bitmap_ram = alloc.alloc_ram(
        page_count,
        16,
        OwnerKind::CpuHeap,
        VA,
        "FUN_141e6c110_bitmap",
    )?;

    // SAFETY: newly allocated RAM regions sized for `packed_table` and `free_list`.
    unsafe {
        core::ptr::copy_nonoverlapping(
            packed_table.as_ptr(),
            packed_page_table_ram as *mut u64,
            packed_table.len(),
        );
        core::ptr::copy_nonoverlapping(
            free_list.as_ptr(),
            free_list_ram as *mut u64,
            free_list.len(),
        );
    }

    {
        let mut state = runtime_state();
        state.gpu_layout.virtual_pool_base = vram_base;
        state.gpu_layout.virtual_pool_bytes = virtual_bytes;
        state.gpu_layout.physical_reserve_bytes = physical_bytes;
        state.gpu_layout.physical_pool_id = physical_pool_id;
        state.gpu_layout.series_s_profile = is_series_s();
    }

    Ok(PhysicalGpuPoolState {
        vram_base,
        virtual_bytes,
        physical_pool_id,
        page_count,
        packed_page_table_ram,
        free_list_ram,
        state_bitmap_ram,
    })
}

/// C ABI override entry point matching `uint64_t FUN_141e6c110(uint64_t virtual_bytes, uint64_t physical_bytes)`.
pub extern "system" fn override_entry(virtual_bytes: u64, physical_bytes: u64) -> u64 {
    if runtime_state().gpu_layout.physical_reserve_bytes != 0 {
        return 0;
    }
    let mut alloc = crate::overrides::memory::global_allocator();
    match initialize_with(&mut alloc, virtual_bytes as usize, physical_bytes as usize) {
        Ok(_) => 1,
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::memory::unpack_21bit_entry;

    #[test]
    fn initializes_physical_vram_and_21bit_ram_tables() {
        let mut alloc = OverrideAllocator::new();
        let state = initialize_with(&mut alloc, 4 * PAGE_SIZE_64K, 4 * PAGE_SIZE_64K).unwrap();
        assert_eq!(state.page_count, 4);
        assert!(alloc.vram_record(state.vram_base).is_some());
        assert!(alloc.ram_record(state.packed_page_table_ram).is_some());
        assert!(alloc.ram_record(state.free_list_ram).is_some());
        assert!(alloc.ram_record(state.state_bitmap_ram).is_some());

        // SAFETY: `free_list_ram` holds 2 u64 words for 4 entries.
        let free_words = unsafe { core::slice::from_raw_parts(state.free_list_ram as *const u64, 2) };
        assert_eq!(unpack_21bit_entry(free_words, 0), Some(1));
        assert_eq!(unpack_21bit_entry(free_words, 1), Some(2));
        assert_eq!(unpack_21bit_entry(free_words, 2), Some(3));
        assert_eq!(unpack_21bit_entry(free_words, 3), Some(0x1f_ffff));
        alloc.release_all();
    }
}
