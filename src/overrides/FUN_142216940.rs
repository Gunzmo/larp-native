//! Override for `FUN_142216940` (`game.exe` VA `0x142216940`, RVA `0x2216940`).
//!
//! Ghidra evidence:
//! - Size: 287 bytes, 1 caller (`FUN_14004c030`).
//! - Checks `DAT_1471b63d8 != 0` (free page count), binary-searches sorted mapped table,
//!   inserts `free_head | param_1`, maps 1 physical page via `XMemMapPhysicalPages(param_1, 1, ...)`,
//!   updates `max_used`, and advances `free_head = free_next[free_head]`.
//!
//! PC override:
//! - Maps a single 64 KiB physical VRAM page from the active [`DynamicPagePool`] into `target_va`
//!   while syncing the sorted lookup table and `free_next` indices in RAM.

use crate::FunctionFamily;
use crate::overrides::FUN_1422163d0::{DynamicPagePool, active_pool};
use crate::overrides::helpers::FunctionOverride;
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};

pub const VA: u64 = 0x142216940;
pub const RVA: u32 = 0x2216940;
pub const NAME: &str = "FUN_142216940";
pub const FAMILY: FunctionFamily = FunctionFamily::PhysicalGpu;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Single-page 64 KiB VRAM physical mapping from dynamic pool with RAM binary-search index",
};

/// Maps one physical page from `pool` at `target_va`. Returns `true` on success, `false` when exhausted.
pub fn map_one_page(
    alloc: &mut OverrideAllocator,
    pool: &mut DynamicPagePool,
    target_va: u64,
) -> Result<bool, AllocError> {
    if pool.free_count == 0 {
        return Ok(false);
    }
    let page_idx = pool.free_head as usize;
    if page_idx >= pool.page_count {
        return Err(AllocError::InvalidState("free_head out of bounds"));
    }

    alloc.map_physical_pages(pool.physical_pool_id, page_idx, 1, target_va as usize)?;

    let insert_at = pool.mapped_entries.partition_point(|&entry| entry < target_va);
    pool.mapped_entries.insert(insert_at, target_va | u64::from(pool.free_head));
    pool.free_head = pool.free_next[page_idx];
    pool.free_count -= 1;
    pool.max_used = pool.max_used.max(pool.page_count - pool.free_count);

    // Sync the sorted mapped table in RAM when `ram_table_base` is valid.
    if pool.ram_table_base != 0 {
        // SAFETY: `ram_table_base` holds `handles[page_count] | sorted[page_count] | free[page_count]`.
        unsafe {
            let sorted_ptr = (pool.ram_table_base as *mut u64).add(pool.page_count);
            core::ptr::copy_nonoverlapping(
                pool.mapped_entries.as_ptr(),
                sorted_ptr,
                pool.mapped_entries.len().min(pool.page_count),
            );
        }
    }
    Ok(true)
}

/// C ABI override entry point matching `uint64_t FUN_142216940(uint64_t target_va)`.
pub extern "system" fn override_entry(target_va: u64) -> u64 {
    if target_va == 0 {
        return 0;
    }
    let mut pool_guard = active_pool();
    let Some(pool) = pool_guard.as_mut() else {
        return 0;
    };
    let mut alloc = crate::overrides::memory::global_allocator();
    match map_one_page(&mut alloc, pool, target_va) {
        Ok(true) => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OwnerKind;
    use crate::overrides::FUN_1422163d0;
    use crate::overrides::memory::{
        PAGE_SIZE_64K, XMEM_GRAPHICS_FLAGS, XMEM_MEM_RESERVE, XMEM_PAGES_64K, XMEM_PAGE_READWRITE,
    };

    #[test]
    fn maps_single_page_and_updates_sorted_table() {
        let mut alloc = OverrideAllocator::new();
        let mut pool = FUN_1422163d0::initialize_with(&mut alloc, 2 * PAGE_SIZE_64K).unwrap();
        let kind = if cfg!(windows) {
            XMEM_PAGES_64K | XMEM_MEM_RESERVE
        } else {
            0
        };
        let va1 = alloc
            .alloc_vram(
                PAGE_SIZE_64K,
                PAGE_SIZE_64K,
                kind,
                XMEM_GRAPHICS_FLAGS,
                XMEM_PAGE_READWRITE,
                OwnerKind::PhysicalGpu,
                VA,
                "test_slot_1",
            )
            .unwrap() as u64;
        let va2 = alloc
            .alloc_vram(
                PAGE_SIZE_64K,
                PAGE_SIZE_64K,
                kind,
                XMEM_GRAPHICS_FLAGS,
                XMEM_PAGE_READWRITE,
                OwnerKind::PhysicalGpu,
                VA,
                "test_slot_2",
            )
            .unwrap() as u64;
        let (hi, lo) = if va1 > va2 { (va1, va2) } else { (va2, va1) };

        assert!(map_one_page(&mut alloc, &mut pool, hi).unwrap());
        assert!(map_one_page(&mut alloc, &mut pool, lo).unwrap());
        assert!(!map_one_page(&mut alloc, &mut pool, hi).unwrap());
        assert_eq!(pool.mapped_entries, vec![lo | 1, hi]);
        assert_eq!(pool.max_used, 2);
        alloc.release_all();
    }
}
