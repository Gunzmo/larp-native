//! Override for `FUN_141e1cf60` (`game.exe` VA `0x141e1cf60`, RVA `0x1e1cf60`).
//!
//! Ghidra evidence:
//! - Size: 1533 bytes, 1 caller (`FUN_145c356e0`).
//! - Calls `FUN_1455deb88` (console mode check), `FUN_140075140` (Series S check),
//!   `D3D12ConfigureVirtualMemoryX` (VA `0x145f3fd60`), and `XMemVirtualAlloc` (VA `0x145f3fcc0`).
//! - Reserves huge 64 KiB CPU (`flags=0x21, prot=4`) and GPU (`flags=3, prot=0x801`) virtual pools
//!   (`2 << 33` Series S / `3 << 33` Series X), plus engine sub-heaps `0, 2, 4, 5`.
//!
//! PC override:
//! - Configures host D3D12 virtual memory via `victory_gpu::device::configure_virtual_memory`.
//! - Separates virtual GPU reservation from RAM metadata (populated `(base, size)` descriptors),
//!   records active virtual GPU geometry in `helpers::runtime_state()`, and initializes host
//!   shader architecture probing (`ensure_arch_caches`).

use std::sync::OnceLock;

use crate::overrides::helpers::{
    FunctionOverride, ensure_arch_caches, runtime_state, zero_mem,
};
use crate::overrides::memory::{
    AllocError, MemoryDomain, OverrideAllocator, PAGE_SIZE_2M, PAGE_SIZE_64K, XMEM_GRAPHICS_FLAGS,
    XMEM_MEM_COMMIT, XMEM_MEM_RESERVE, XMEM_PAGES_2M, XMEM_PAGES_64K, XMEM_PAGE_READWRITE,
    is_series_s,
};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x141e1cf60;
pub const RVA: u32 = 0x1e1cf60;
pub const NAME: &str = "FUN_141e1cf60";
pub const FAMILY: FunctionFamily = FunctionFamily::VirtualGpu;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Virtual GPU pool setup separated into VRAM reservations, RAM sub-heaps, and host cache probing",
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualGpuPlan {
    pub series_s: bool,
    pub virtual_span_bytes: u64,
    pub page_table_pages: u32,
    pub sub_heaps: Vec<SubHeapSpec>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubHeapSpec {
    pub case_id: u8,
    pub size: usize,
    pub domain: MemoryDomain,
    pub xmem_flags: u64,
    pub xmem_protect: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualGpuState {
    pub vram_reservation: usize,
    pub vram_span_bytes: usize,
    pub ram_metadata: usize,
    pub sub_heaps: Vec<(u8, usize, MemoryDomain)>,
}

/// Computes the Xbox Series X|S virtual memory layout from `FUN_141e1cf60`.
pub fn build_plan(series_s: bool, sub_heap_sizes: [usize; 6]) -> VirtualGpuPlan {
    let shift_factor: u64 = if series_s { 2 } else { 3 };
    let virtual_span_bytes = shift_factor << 33;
    let page_table_pages = (((shift_factor << 21) as u32).wrapping_add(0x3f_ffff) >> 22) + 2;

    let mut sub_heaps = Vec::new();
    for (idx, &size) in sub_heap_sizes.iter().enumerate() {
        if size == 0 {
            continue;
        }
        let spec = match idx as u8 {
            0 | 4 | 5 => SubHeapSpec {
                case_id: idx as u8,
                size,
                domain: MemoryDomain::Vram,
                xmem_flags: 0x183,
                xmem_protect: 0x22004,
            },
            2 => SubHeapSpec {
                case_id: 2,
                size,
                domain: MemoryDomain::VramWithRamStaging,
                xmem_flags: 0x283,
                xmem_protect: 0x2404,
            },
            _ => continue,
        };
        sub_heaps.push(spec);
    }

    VirtualGpuPlan {
        series_s,
        virtual_span_bytes,
        page_table_pages,
        sub_heaps,
    }
}

/// Executes the PC VRAM+RAM virtual GPU setup using `alloc` and fills the 9-entry RAM descriptor table.
pub fn initialize_with(
    alloc: &mut OverrideAllocator,
    plan: &VirtualGpuPlan,
    reserve_bytes: usize,
) -> Result<VirtualGpuState, AllocError> {
    let _ = ensure_arch_caches(None);

    #[cfg(windows)]
    {
        #[repr(C)]
        struct LocalVirtualMemory {
            flags: u32,
            page_table_pages: u32,
            preserved_bytes: u32,
            lowest: u64,
            highest: u64,
        }
        let mut cfg = LocalVirtualMemory {
            flags: 0,
            page_table_pages: plan.page_table_pages,
            preserved_bytes: 0,
            lowest: 0,
            highest: 0,
        };
        let ptr = (&raw mut cfg).cast();
        let hr = victory_gpu::device::configure_virtual_memory(ptr);
        if hr < 0 {
            return Err(AllocError::HostCallFailed {
                call: "D3D12ConfigureVirtualMemoryX",
                code: hr,
            });
        }
    }

    let vram_bytes = reserve_bytes.max(PAGE_SIZE_64K);
    let vram_kind = if cfg!(windows) {
        XMEM_PAGES_64K | XMEM_MEM_RESERVE
    } else {
        XMEM_MEM_RESERVE | XMEM_MEM_COMMIT
    };
    let vram_reservation = alloc.alloc_vram(
        vram_bytes,
        PAGE_SIZE_64K,
        vram_kind,
        XMEM_GRAPHICS_FLAGS,
        XMEM_PAGE_READWRITE,
        OwnerKind::VirtualGpu,
        VA,
        "FUN_141e1cf60_vram_pool",
    )?;

    // Separate CPU RAM metadata/descriptor table (replacing `DAT_1471c13a8..DAT_1471c1430`).
    let ram_metadata = alloc.alloc_ram(9 * 16, 16, OwnerKind::CpuHeap, VA, "FUN_141e1cf60_ram_meta")?;
    // SAFETY: `ram_metadata` points to 9 * 16 writable bytes owned by `alloc`.
    unsafe {
        let _ = zero_mem(ram_metadata as *mut u8, 9 * 16);
    }

    let mut allocated_heaps = Vec::with_capacity(plan.sub_heaps.len());
    for (slot_idx, spec) in plan.sub_heaps.iter().enumerate() {
        let addr = match spec.domain {
            MemoryDomain::Vram | MemoryDomain::VramWithRamStaging => alloc.alloc_vram(
                spec.size,
                PAGE_SIZE_2M.min(spec.size.next_power_of_two()).max(PAGE_SIZE_64K),
                XMEM_PAGES_2M | XMEM_MEM_RESERVE | XMEM_MEM_COMMIT,
                spec.xmem_flags,
                spec.xmem_protect,
                OwnerKind::VirtualGpu,
                VA,
                "FUN_141e1cf60_subheap_vram",
            )?,
            _ => alloc.alloc_ram(spec.size, 64, OwnerKind::CpuHeap, VA, "FUN_141e1cf60_subheap_ram")?,
        };
        if slot_idx < 9 {
            // SAFETY: `ram_metadata` has space for 9 `[u64; 2]` `(base, size)` descriptors.
            unsafe {
                let entry = (ram_metadata as *mut u64).add(slot_idx * 2);
                *entry = addr as u64;
                *entry.add(1) = spec.size as u64;
            }
        }
        allocated_heaps.push((spec.case_id, addr, spec.domain));
    }

    {
        let mut st = runtime_state();
        st.gpu_layout.virtual_pool_base = vram_reservation;
        st.gpu_layout.virtual_pool_bytes = vram_bytes;
        st.gpu_layout.series_s_profile = plan.series_s;
    }

    Ok(VirtualGpuState {
        vram_reservation,
        vram_span_bytes: vram_bytes,
        ram_metadata,
        sub_heaps: allocated_heaps,
    })
}

static INIT_ONCE: OnceLock<Result<VirtualGpuState, AllocError>> = OnceLock::new();

/// C ABI override entry point matching `void FUN_141e1cf60(void)`.
pub extern "system" fn override_entry() {
    let _ = INIT_ONCE.get_or_init(|| {
        let series_s = is_series_s();
        let default_heaps = if series_s {
            [0x10_0000, 0, 0x20_0000, 0, 0x10_0000, 0x10_0000]
        } else {
            [0x20_0000, 0, 0x40_0000, 0, 0x20_0000, 0x20_0000]
        };
        let plan = build_plan(series_s, default_heaps);
        let mut alloc = crate::overrides::memory::global_allocator();
        let cap = (plan.virtual_span_bytes as usize).min(256 << 20);
        initialize_with(&mut alloc, &plan, cap)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn series_x_vs_s_virtual_spans_match_ghidra_and_fill_descriptors() {
        let sx = build_plan(false, [0x10_0000, 0, 0x20_0000, 0, 0x10_0000, 0x10_0000]);
        assert_eq!(sx.virtual_span_bytes, 3u64 << 33);
        assert_eq!(sx.page_table_pages, 4);
        assert_eq!(sx.sub_heaps.len(), 4);

        let ss = build_plan(true, [0; 6]);
        assert_eq!(ss.virtual_span_bytes, 2u64 << 33);
        assert_eq!(ss.page_table_pages, 3);

        let mut alloc = OverrideAllocator::new();
        let state = initialize_with(&mut alloc, &sx, 1024 * 1024).unwrap();
        assert!(alloc.vram_record(state.vram_reservation).is_some());
        assert!(alloc.ram_record(state.ram_metadata).is_some());
        // SAFETY: `ram_metadata` holds filled subheap descriptors.
        let (first_base, first_size) = unsafe {
            let p = state.ram_metadata as *const u64;
            (*p as usize, *p.add(1) as usize)
        };
        assert_eq!(first_base, state.sub_heaps[0].1);
        assert_eq!(first_size, 0x10_0000);
        alloc.release_all();
    }
}
