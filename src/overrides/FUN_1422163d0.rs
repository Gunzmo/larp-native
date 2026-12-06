//! Override for `FUN_1422163d0` (`game.exe` VA `0x1422163d0`, RVA `0x22163d0`).
//!
//! Ghidra evidence:
//! - Size: 1392 bytes, 1 caller (`FUN_142240da0`).
//! - Rounds `param_1` up to 64 KiB pages (`uVar15 = (param_1 + 0xffff) >> 16`).
//! - Allocates `uVar15 * 0x12` bytes of system RAM (`handles[N] | sorted[N] | free_next_u16[N]`)
//!   and allocates physical pages via `XMemAllocatePhysicalPages(0x180, &count, handles)`.
//! - Initializes `free_next[i] = i + 1` (with sentinel `0xffff` on `free_next[N - 1]`) and `free_head = 0`.
//!
//! PC override:
//! - Allocates physical VRAM pages via `OverrideAllocator::alloc_physical_pages`, writes the
//!   physical page handles and `u16` free-list into RAM, and stores the active pool for `FUN_142216940`.

use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::overrides::helpers::{FunctionOverride, pages_64k_ceil, zero_mem};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x1422163d0;
pub const RVA: u32 = 0x22163d0;
pub const NAME: &str = "FUN_1422163d0";
pub const FAMILY: FunctionFamily = FunctionFamily::PhysicalGpu;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "64 KiB physical VRAM page pool paired with RAM u16 free-list and handle tables",
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicPagePool {
    pub physical_pool_id: usize,
    pub page_count: usize,
    pub free_count: usize,
    pub free_head: u16,
    pub max_used: usize,
    pub ram_table_base: usize,
    pub mapped_entries: Vec<u64>,
    pub free_next: Vec<u16>,
}

static ACTIVE_POOL: OnceLock<Mutex<Option<DynamicPagePool>>> = OnceLock::new();

pub fn active_pool() -> MutexGuard<'static, Option<DynamicPagePool>> {
    ACTIVE_POOL
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Initializes a dynamic physical VRAM pool and fills its RAM free-list and handle tables.
pub fn initialize_with(
    alloc: &mut OverrideAllocator,
    bytes: usize,
) -> Result<DynamicPagePool, AllocError> {
    let page_count = pages_64k_ceil(bytes);
    if page_count == 0 {
        return Err(AllocError::ZeroSize);
    }
    if page_count > u16::MAX as usize {
        return Err(AllocError::Overflow);
    }

    let physical_pool_id =
        alloc.alloc_physical_pages(page_count, 0x180, VA, "FUN_1422163d0_phys_vram")?;

    let meta_bytes = page_count.checked_mul(0x12).ok_or(AllocError::Overflow)?;
    let ram_table_base = match alloc.alloc_ram(
        meta_bytes,
        16,
        OwnerKind::CpuHeap,
        VA,
        "FUN_1422163d0_meta_ram",
    ) {
        Ok(addr) => addr,
        Err(err) => {
            let _ = alloc.free_physical_pool(physical_pool_id);
            return Err(err);
        }
    };

    let mut free_next = vec![0xffffu16; page_count];
    for (i, slot) in free_next.iter_mut().enumerate().take(page_count.saturating_sub(1)) {
        *slot = (i + 1) as u16;
    }

    // Fill the raw RAM tables (`handles[N]`, zeroed `sorted[N]`, and `free_next[N]`).
    // SAFETY: `ram_table_base` has `page_count * 0x12` writable bytes (`8N + 8N + 2N`).
    unsafe {
        let base = ram_table_base as *mut u8;
        let _ = zero_mem(base, meta_bytes);
        if let Some(pool) = alloc.pool(physical_pool_id) {
            for (i, &handle) in pool.pages.iter().enumerate() {
                *(base as *mut u64).add(i) = handle as u64;
            }
        }
        let free_list_ptr = base.add(page_count * 16).cast::<u16>();
        core::ptr::copy_nonoverlapping(free_next.as_ptr(), free_list_ptr, page_count);
    }

    Ok(DynamicPagePool {
        physical_pool_id,
        page_count,
        free_count: page_count,
        free_head: 0,
        max_used: 0,
        ram_table_base,
        mapped_entries: Vec::with_capacity(page_count),
        free_next,
    })
}

/// C ABI override entry point matching `void FUN_1422163d0(int64_t bytes)`.
pub extern "system" fn override_entry(bytes: i64) {
    if bytes <= 0 {
        return;
    }
    let mut alloc = crate::overrides::memory::global_allocator();
    if let Ok(pool) = initialize_with(&mut alloc, bytes as usize) {
        *active_pool() = Some(pool);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::memory::PAGE_SIZE_64K;

    #[test]
    fn builds_dynamic_pool_and_ram_freelist() {
        let mut alloc = OverrideAllocator::new();
        let pool = initialize_with(&mut alloc, 3 * PAGE_SIZE_64K + 1).unwrap();
        assert_eq!(pool.page_count, 4);
        assert_eq!(pool.free_next, vec![1, 2, 3, 0xffff]);
        assert!(alloc.ram_record(pool.ram_table_base).is_some());
        assert_eq!(alloc.stats().live_physical_pages, 4);
        // Verify written u16 free list in RAM matches `[1, 2, 3, 0xffff]`.
        let free_ptr = (pool.ram_table_base + pool.page_count * 16) as *const u16;
        // SAFETY: `pool.ram_table_base` has `4 * 0x12` valid bytes.
        let free_ram = unsafe { core::slice::from_raw_parts(free_ptr, 4) };
        assert_eq!(free_ram, &[1, 2, 3, 0xffff]);
        alloc.release_all();
    }
}
