//! Explicit VRAM, system RAM, and APU allocation runtime for IAT/function overrides.
//!
//! Xbox Series X|S title code assumes a unified physical memory space (UMA)
//! where CPU cached views and GPU write-combined/device views alias the same
//! physical pages. On PC hosts, VRAM and system RAM are distinct domains.
//! This module provides explicit, non-aliased VRAM, RAM, and APU allocation
//! primitives backed by `victory-hle` and `victory-gpu`, plus deterministic
//! ownership tracking and teardown.

use core::fmt;
use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::sync::{LazyLock, Mutex, MutexGuard};

use crate::{FunctionFamily, HookRegistry, OwnerKind, ResourceClass, ResourceEvent};

/// Default image base observed in `ghidra/headless/game.gpr` (`game.exe`).
pub const GHIDRA_IMAGE_BASE: u64 = 0x1_4000_0000;

/// 64 KiB GPU/physical page size used by Xbox Series X|S virtual/physical allocations.
pub const PAGE_SIZE_64K: usize = 64 << 10;

/// 4 KiB standard slab / host page size.
pub const PAGE_SIZE_4K: usize = 4 << 10;

/// 2 MiB large page alignment.
pub const PAGE_SIZE_2M: usize = 2 << 20;

/// XMem virtual allocation flags matching `victory-hle::modules::xmem`.
pub const XMEM_MEM_RESERVE: u32 = 0x2000;
pub const XMEM_MEM_COMMIT: u32 = 0x1000;
pub const XMEM_MEM_RESERVE_PLACEHOLDER: u32 = 0x40000;
pub const XMEM_PAGES_2M: u32 = 0x2000_0000;
pub const XMEM_PAGES_64K_BIT: u32 = 0x40_0000;
pub const XMEM_PAGES_64K: u32 = XMEM_PAGES_2M | XMEM_PAGES_64K_BIT;
pub const XMEM_PAGE_READWRITE: u32 = 0x04;
pub const XMEM_GRAPHICS_FLAGS: u64 = 0x03;

/// Memory domain enforced by an override instead of Xbox UMA aliasing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MemoryDomain {
    /// Dedicated or device-visible GPU memory (VRAM / D3D12 shadow).
    Vram,
    /// Host CPU system RAM (never implicitly mapped as GPU memory).
    Ram,
    /// Separate VRAM backing paired with a CPU RAM staging/metadata allocation.
    VramWithRamStaging,
    /// Console audio hardware heap / command memory (`acphal.dll` / `xapu.dll`).
    Apu,
    /// Pure computation / descriptor logic with no direct memory allocation.
    CpuOnly,
}

impl fmt::Display for MemoryDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vram => write!(f, "vram"),
            Self::Ram => write!(f, "ram"),
            Self::VramWithRamStaging => write!(f, "vram+ram_staging"),
            Self::Apu => write!(f, "apu"),
            Self::CpuOnly => write!(f, "cpu_only"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AllocError {
    ZeroSize,
    InvalidAlignment(usize),
    Overflow,
    NullPointer,
    OutOfMemory {
        domain: MemoryDomain,
        bytes: usize,
    },
    PageCountMismatch {
        requested: usize,
        allocated: usize,
    },
    MappingFailed {
        base: usize,
        pages: usize,
    },
    NotFound(usize),
    HostCallFailed {
        call: &'static str,
        code: i32,
    },
    InvalidState(&'static str),
}

impl fmt::Display for AllocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroSize => write!(f, "allocation size must be non-zero"),
            Self::InvalidAlignment(align) => write!(f, "invalid alignment {align:#x}"),
            Self::Overflow => write!(f, "size or address arithmetic overflowed"),
            Self::NullPointer => write!(f, "unexpected null pointer"),
            Self::OutOfMemory { domain, bytes } => {
                write!(f, "out of {domain} memory allocating {bytes} bytes")
            }
            Self::PageCountMismatch { requested, allocated } => {
                write!(f, "requested {requested} physical pages, got {allocated}")
            }
            Self::MappingFailed { base, pages } => {
                write!(f, "failed to map {pages} physical pages at {base:#x}")
            }
            Self::NotFound(addr) => write!(f, "allocation {addr:#x} not tracked"),
            Self::HostCallFailed { call, code } => write!(f, "{call} failed ({code:#x})"),
            Self::InvalidState(msg) => write!(f, "invalid state: {msg}"),
        }
    }
}

impl std::error::Error for AllocError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackingKind {
    HostAlloc { layout_size: usize, layout_align: usize },
    #[cfg(windows)]
    XMemAlloc { attributes: u64 },
    #[cfg(windows)]
    XMemVirtual,
    #[cfg(windows)]
    ApuHeap,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocationRecord {
    pub address: usize,
    pub size: usize,
    pub alignment: usize,
    pub domain: MemoryDomain,
    pub owner_kind: OwnerKind,
    pub caller_va: u64,
    pub label: &'static str,
    pub apu_address: u32,
    backing: BackingKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysicalPagePool {
    pub id: usize,
    pub pages: Vec<usize>,
    pub mapped_bases: Vec<(usize, usize)>,
    pub page_size: usize,
    pub caller_va: u64,
    pub label: &'static str,
    host_owned: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryStats {
    pub live_vram_bytes: usize,
    pub live_ram_bytes: usize,
    pub live_apu_bytes: usize,
    pub live_physical_pages: usize,
    pub peak_vram_bytes: usize,
    pub peak_ram_bytes: usize,
    pub total_allocations: u64,
    pub total_frees: u64,
}

#[derive(Debug, Default)]
pub struct OverrideAllocator {
    ram: BTreeMap<usize, AllocationRecord>,
    vram: BTreeMap<usize, AllocationRecord>,
    apu: BTreeMap<usize, AllocationRecord>,
    pools: BTreeMap<usize, PhysicalPagePool>,
    next_pool_id: usize,
    stats: MemoryStats,
}

static GLOBAL_ALLOCATOR: LazyLock<Mutex<OverrideAllocator>> =
    LazyLock::new(|| Mutex::new(OverrideAllocator::new()));

pub fn global_allocator() -> MutexGuard<'static, OverrideAllocator> {
    GLOBAL_ALLOCATOR.lock().unwrap_or_else(|e| e.into_inner())
}

impl OverrideAllocator {
    pub fn new() -> Self {
        Self {
            ram: BTreeMap::new(),
            vram: BTreeMap::new(),
            apu: BTreeMap::new(),
            pools: BTreeMap::new(),
            next_pool_id: 1,
            stats: MemoryStats::default(),
        }
    }

    pub fn stats(&self) -> MemoryStats {
        self.stats
    }

    pub fn ram_record(&self, address: usize) -> Option<&AllocationRecord> {
        self.ram.get(&address)
    }

    pub fn vram_record(&self, address: usize) -> Option<&AllocationRecord> {
        self.vram.get(&address)
    }

    pub fn apu_record(&self, address: usize) -> Option<&AllocationRecord> {
        self.apu.get(&address)
    }

    pub fn pool(&self, pool_id: usize) -> Option<&PhysicalPagePool> {
        self.pools.get(&pool_id)
    }

    /// Allocates system RAM explicitly separated from GPU VRAM.
    pub fn alloc_ram(
        &mut self,
        size: usize,
        align: usize,
        owner_kind: OwnerKind,
        caller_va: u64,
        label: &'static str,
    ) -> Result<usize, AllocError> {
        if size == 0 {
            return Err(AllocError::ZeroSize);
        }
        let align = align.max(16);
        if !align.is_power_of_two() {
            return Err(AllocError::InvalidAlignment(align));
        }
        let layout = Layout::from_size_align(size, align).map_err(|_| AllocError::Overflow)?;

        #[cfg(windows)]
        let (ptr, backing) = {
            // CPU-only attributes (bits 0..1 = 0, no GPU/32-bit flag) so XMemAllocDefault
            // serves strictly from host CPU heap.
            let attributes = (align.trailing_zeros() as u64) << 24;
            let raw = victory_hle::modules::xmem::XMemAllocDefault(size, attributes);
            if !raw.is_null() {
                // SAFETY: `raw` is a newly allocated writable block of `size` bytes.
                unsafe { core::ptr::write_bytes(raw.cast::<u8>(), 0, size) };
                (raw as usize, BackingKind::XMemAlloc { attributes })
            } else {
                // SAFETY: `layout` has non-zero size and power-of-two alignment.
                let host = unsafe { alloc_zeroed(layout) };
                if host.is_null() {
                    return Err(AllocError::OutOfMemory {
                        domain: MemoryDomain::Ram,
                        bytes: size,
                    });
                }
                (
                    host as usize,
                    BackingKind::HostAlloc {
                        layout_size: layout.size(),
                        layout_align: layout.align(),
                    },
                )
            }
        };

        #[cfg(not(windows))]
        let (ptr, backing) = {
            // SAFETY: `layout` has non-zero size and power-of-two alignment.
            let raw = unsafe { alloc_zeroed(layout) };
            if raw.is_null() {
                return Err(AllocError::OutOfMemory {
                    domain: MemoryDomain::Ram,
                    bytes: size,
                });
            }
            (
                raw as usize,
                BackingKind::HostAlloc {
                    layout_size: layout.size(),
                    layout_align: layout.align(),
                },
            )
        };

        let record = AllocationRecord {
            address: ptr,
            size,
            alignment: align,
            domain: MemoryDomain::Ram,
            owner_kind,
            caller_va,
            label,
            apu_address: 0,
            backing,
        };
        self.ram.insert(ptr, record);
        self.stats.live_ram_bytes = self.stats.live_ram_bytes.saturating_add(size);
        self.stats.peak_ram_bytes = self.stats.peak_ram_bytes.max(self.stats.live_ram_bytes);
        self.stats.total_allocations += 1;
        Ok(ptr)
    }

    /// Frees a tracked RAM allocation.
    pub fn free_ram(&mut self, address: usize) -> Result<(), AllocError> {
        let Some(record) = self.ram.remove(&address) else {
            return Err(AllocError::NotFound(address));
        };
        self.release_backing(&record);
        self.stats.live_ram_bytes = self.stats.live_ram_bytes.saturating_sub(record.size);
        self.stats.total_frees += 1;
        Ok(())
    }

    /// Allocates GPU-visible VRAM memory via `victory-hle::modules::xmem` (on Windows)
    /// or a dedicated aligned host backing (for portable verification).
    #[allow(clippy::too_many_arguments)]
    pub fn alloc_vram(
        &mut self,
        size: usize,
        align: usize,
        xmem_kind: u32,
        xmem_flags: u64,
        protect: u32,
        owner_kind: OwnerKind,
        caller_va: u64,
        label: &'static str,
    ) -> Result<usize, AllocError> {
        if size == 0 {
            return Err(AllocError::ZeroSize);
        }
        let align = align.max(PAGE_SIZE_4K);
        if !align.is_power_of_two() {
            return Err(AllocError::InvalidAlignment(align));
        }

        #[cfg(windows)]
        let (ptr, backing) = {
            let kind = if xmem_kind == 0 {
                XMEM_MEM_RESERVE | XMEM_MEM_COMMIT
            } else {
                xmem_kind
            };
            let flags = if xmem_flags == 0 {
                XMEM_GRAPHICS_FLAGS
            } else {
                xmem_flags
            };
            let prot = if protect == 0 {
                XMEM_PAGE_READWRITE
            } else {
                protect
            };
            let raw = victory_hle::modules::xmem::XMemVirtualAlloc(
                core::ptr::null_mut(),
                size,
                kind,
                flags,
                prot,
            );
            if raw.is_null() {
                return Err(AllocError::OutOfMemory {
                    domain: MemoryDomain::Vram,
                    bytes: size,
                });
            }
            (raw as usize, BackingKind::XMemVirtual)
        };

        #[cfg(not(windows))]
        let (ptr, backing) = {
            let _ = (xmem_kind, xmem_flags, protect);
            let layout = Layout::from_size_align(size, align).map_err(|_| AllocError::Overflow)?;
            // SAFETY: `layout` has non-zero size and power-of-two alignment.
            let raw = unsafe { alloc_zeroed(layout) };
            if raw.is_null() {
                return Err(AllocError::OutOfMemory {
                    domain: MemoryDomain::Vram,
                    bytes: size,
                });
            }
            (
                raw as usize,
                BackingKind::HostAlloc {
                    layout_size: layout.size(),
                    layout_align: layout.align(),
                },
            )
        };

        let record = AllocationRecord {
            address: ptr,
            size,
            alignment: align,
            domain: MemoryDomain::Vram,
            owner_kind,
            caller_va,
            label,
            apu_address: 0,
            backing,
        };
        self.vram.insert(ptr, record);
        self.stats.live_vram_bytes = self.stats.live_vram_bytes.saturating_add(size);
        self.stats.peak_vram_bytes = self.stats.peak_vram_bytes.max(self.stats.live_vram_bytes);
        self.stats.total_allocations += 1;
        Ok(ptr)
    }

    /// Frees a tracked VRAM allocation.
    pub fn free_vram(&mut self, address: usize) -> Result<(), AllocError> {
        let Some(record) = self.vram.remove(&address) else {
            return Err(AllocError::NotFound(address));
        };
        self.release_backing(&record);
        self.stats.live_vram_bytes = self.stats.live_vram_bytes.saturating_sub(record.size);
        self.stats.total_frees += 1;
        Ok(())
    }

    /// Allocates 64 KiB physical VRAM pages (`XMemAllocatePhysicalPages` on Windows).
    pub fn alloc_physical_pages(
        &mut self,
        page_count: usize,
        xmem_flags: u64,
        caller_va: u64,
        label: &'static str,
    ) -> Result<usize, AllocError> {
        if page_count == 0 {
            return Err(AllocError::ZeroSize);
        }

        #[cfg(windows)]
        let (pages, host_owned) = {
            let mut allocated = page_count;
            let mut pages = vec![0usize; page_count];
            let ok = victory_hle::modules::xmem::XMemAllocatePhysicalPages(
                xmem_flags,
                &mut allocated,
                pages.as_mut_ptr(),
            );
            if ok == 0 {
                return Err(AllocError::OutOfMemory {
                    domain: MemoryDomain::Vram,
                    bytes: page_count.saturating_mul(PAGE_SIZE_64K),
                });
            }
            if allocated != page_count {
                victory_hle::modules::xmem::XMemFreePhysicalPages(allocated, pages.as_ptr());
                return Err(AllocError::PageCountMismatch {
                    requested: page_count,
                    allocated,
                });
            }
            (pages, false)
        };

        #[cfg(not(windows))]
        let (pages, host_owned) = {
            let _ = xmem_flags;
            let mut pages = Vec::with_capacity(page_count);
            for i in 0..page_count {
                // Synthetic 64 KiB-aligned page handles for portable pool tests.
                pages.push((0x1000_0000usize).saturating_add(i.saturating_mul(PAGE_SIZE_64K)));
            }
            (pages, true)
        };

        let id = self.next_pool_id;
        self.next_pool_id += 1;
        self.stats.live_physical_pages = self.stats.live_physical_pages.saturating_add(page_count);
        self.stats.live_vram_bytes = self
            .stats
            .live_vram_bytes
            .saturating_add(page_count.saturating_mul(PAGE_SIZE_64K));
        self.stats.peak_vram_bytes = self.stats.peak_vram_bytes.max(self.stats.live_vram_bytes);
        self.stats.total_allocations += 1;
        self.pools.insert(
            id,
            PhysicalPagePool {
                id,
                pages,
                mapped_bases: Vec::new(),
                page_size: PAGE_SIZE_64K,
                caller_va,
                label,
                host_owned,
            },
        );
        Ok(id)
    }

    /// Maps `count` physical pages from `pool_id` starting at `page_offset` into `vram_base`.
    pub fn map_physical_pages(
        &mut self,
        pool_id: usize,
        page_offset: usize,
        count: usize,
        vram_base: usize,
    ) -> Result<usize, AllocError> {
        if count == 0 {
            return Err(AllocError::ZeroSize);
        }
        let Some(pool) = self.pools.get_mut(&pool_id) else {
            return Err(AllocError::NotFound(pool_id));
        };
        let end = page_offset.checked_add(count).ok_or(AllocError::Overflow)?;
        if end > pool.pages.len() {
            return Err(AllocError::PageCountMismatch {
                requested: end,
                allocated: pool.pages.len(),
            });
        }

        #[cfg(windows)]
        let mapped = {
            let result = victory_hle::modules::xmem::XMemMapPhysicalPages(
                vram_base as *mut c_void,
                count,
                pool.pages[page_offset..end].as_ptr(),
            );
            if result.is_null() {
                return Err(AllocError::MappingFailed {
                    base: vram_base,
                    pages: count,
                });
            }
            result as usize
        };

        #[cfg(not(windows))]
        let mapped = vram_base;

        pool.mapped_bases.push((mapped, count));
        Ok(mapped)
    }

    /// Unmaps and frees a physical page pool.
    pub fn free_physical_pool(&mut self, pool_id: usize) -> Result<(), AllocError> {
        let Some(pool) = self.pools.remove(&pool_id) else {
            return Err(AllocError::NotFound(pool_id));
        };

        #[cfg(windows)]
        if !pool.host_owned {
            for (base, count) in &pool.mapped_bases {
                victory_hle::modules::xmem::XMemMapPhysicalPages(
                    *base as *mut c_void,
                    *count,
                    core::ptr::null(),
                );
            }
            victory_hle::modules::xmem::XMemFreePhysicalPages(
                pool.pages.len(),
                pool.pages.as_ptr(),
            );
        }
        #[cfg(not(windows))]
        let _ = pool.host_owned;

        self.stats.live_physical_pages = self.stats.live_physical_pages.saturating_sub(pool.pages.len());
        self.stats.live_vram_bytes = self
            .stats
            .live_vram_bytes
            .saturating_sub(pool.pages.len().saturating_mul(pool.page_size));
        self.stats.total_frees += 1;
        Ok(())
    }

    /// Allocates audio hardware heap via `victory_hle::modules::audio::ApuAlloc`
    /// on Windows, or a host aligned buffer on non-Windows hosts.
    pub fn alloc_apu(
        &mut self,
        size: usize,
        align: usize,
        flags: u32,
        caller_va: u64,
        label: &'static str,
    ) -> Result<(usize, u32), AllocError> {
        if size == 0 {
            return Err(AllocError::ZeroSize);
        }
        let align = align.max(4);
        if !align.is_power_of_two() {
            return Err(AllocError::InvalidAlignment(align));
        }

        #[cfg(windows)]
        let (ptr, apu_addr, backing) = {
            let size_u32 = u32::try_from(size).map_err(|_| AllocError::Overflow)?;
            let align_u32 = u32::try_from(align).map_err(|_| AllocError::Overflow)?;
            let mut out_ptr: *mut c_void = core::ptr::null_mut();
            let mut out_apu: u32 = 0;
            let hr = victory_hle::modules::audio::ApuAlloc(
                &mut out_ptr,
                &mut out_apu,
                size_u32,
                align_u32,
                flags,
            );
            if hr < 0 || out_ptr.is_null() {
                return Err(AllocError::HostCallFailed {
                    call: "ApuAlloc",
                    code: hr,
                });
            }
            (out_ptr as usize, out_apu, BackingKind::ApuHeap)
        };

        #[cfg(not(windows))]
        let (ptr, apu_addr, backing) = {
            let _ = flags;
            let layout = Layout::from_size_align(size, align).map_err(|_| AllocError::Overflow)?;
            // SAFETY: `layout` has non-zero size and power-of-two alignment.
            let raw = unsafe { alloc_zeroed(layout) };
            if raw.is_null() {
                return Err(AllocError::OutOfMemory {
                    domain: MemoryDomain::Apu,
                    bytes: size,
                });
            }
            let addr = raw as usize;
            let apu = ((addr as u64) & 0xFFFF_FFFF) as u32 | 0x8000_0000;
            (
                addr,
                apu,
                BackingKind::HostAlloc {
                    layout_size: layout.size(),
                    layout_align: layout.align(),
                },
            )
        };

        let record = AllocationRecord {
            address: ptr,
            size,
            alignment: align,
            domain: MemoryDomain::Apu,
            owner_kind: OwnerKind::ApuHeap,
            caller_va,
            label,
            apu_address: apu_addr,
            backing,
        };
        self.apu.insert(ptr, record);
        self.stats.live_apu_bytes = self.stats.live_apu_bytes.saturating_add(size);
        self.stats.total_allocations += 1;
        Ok((ptr, apu_addr))
    }

    /// Frees an APU heap allocation.
    pub fn free_apu(&mut self, address: usize) -> Result<(), AllocError> {
        let Some(record) = self.apu.remove(&address) else {
            return Err(AllocError::NotFound(address));
        };
        self.release_backing(&record);
        self.stats.live_apu_bytes = self.stats.live_apu_bytes.saturating_sub(record.size);
        self.stats.total_frees += 1;
        Ok(())
    }

    /// Explicitly stages `bytes` from a CPU RAM source buffer into a GPU VRAM destination.
    ///
    /// # Safety
    /// Caller must ensure `ram_src` and `vram_dst` are valid for `len` bytes.
    pub unsafe fn stage_ram_to_vram(
        &self,
        ram_src: *const u8,
        vram_dst: *mut u8,
        len: usize,
    ) -> Result<(), AllocError> {
        if ram_src.is_null() || vram_dst.is_null() {
            return Err(AllocError::NullPointer);
        }
        if len == 0 {
            return Ok(());
        }
        // SAFETY: caller validated both ranges for `len` bytes; RAM and VRAM buffers
        // are distinct allocations and therefore non-overlapping.
        unsafe { core::ptr::copy_nonoverlapping(ram_src, vram_dst, len) };
        Ok(())
    }

    /// Records all live allocations into `HookRegistry` with strict GPU-vs-CPU visibility.
    pub fn sync_registry(&self, registry: &mut HookRegistry, frame: u64) {
        for rec in self.vram.values() {
            let (class, family) = match rec.owner_kind {
                OwnerKind::Texture => (ResourceClass::Texture, FunctionFamily::Texture),
                OwnerKind::ShaderConstant => (ResourceClass::ShaderConstant, FunctionFamily::ShaderDispatch),
                OwnerKind::Matrix => (ResourceClass::Matrix, FunctionFamily::Matrix),
                OwnerKind::ComputeDispatch => (ResourceClass::ComputeDispatch, FunctionFamily::ShaderDispatch),
                OwnerKind::PhysicalGpu => (ResourceClass::PhysicalGpu, FunctionFamily::PhysicalGpu),
                _ => (ResourceClass::VirtualGpu, FunctionFamily::VirtualGpu),
            };
            registry.record(ResourceEvent {
                class,
                address: rec.address,
                size: rec.size,
                family,
                caller: rec.caller_va,
                frame,
            });
        }
        for rec in self.ram.values() {
            registry.record(ResourceEvent {
                class: ResourceClass::CpuHeap,
                address: rec.address,
                size: rec.size,
                family: FunctionFamily::CpuHeap,
                caller: rec.caller_va,
                frame,
            });
        }
        for rec in self.apu.values() {
            registry.record(ResourceEvent {
                class: ResourceClass::ApuHeap,
                address: rec.address,
                size: rec.size,
                family: FunctionFamily::ApuHeap,
                caller: rec.caller_va,
                frame,
            });
        }
    }

    /// Releases every tracked RAM, VRAM, physical pool, and APU allocation.
    pub fn release_all(&mut self) {
        let pool_ids: Vec<usize> = self.pools.keys().copied().collect();
        for id in pool_ids {
            let _ = self.free_physical_pool(id);
        }
        let vram_addrs: Vec<usize> = self.vram.keys().copied().collect();
        for addr in vram_addrs {
            let _ = self.free_vram(addr);
        }
        let apu_addrs: Vec<usize> = self.apu.keys().copied().collect();
        for addr in apu_addrs {
            let _ = self.free_apu(addr);
        }
        let ram_addrs: Vec<usize> = self.ram.keys().copied().collect();
        for addr in ram_addrs {
            let _ = self.free_ram(addr);
        }
    }

    fn release_backing(&self, record: &AllocationRecord) {
        match record.backing {
            BackingKind::HostAlloc {
                layout_size,
                layout_align,
            } => {
                // SAFETY: `record.address` was allocated with this exact `layout_size` and `layout_align`.
                unsafe {
                    let layout = Layout::from_size_align_unchecked(layout_size, layout_align);
                    dealloc(record.address as *mut u8, layout);
                }
            }
            #[cfg(windows)]
            BackingKind::XMemAlloc { attributes } => {
                victory_hle::modules::xmem::XMemFreeDefault(
                    record.address as *mut c_void,
                    attributes,
                );
            }
            #[cfg(windows)]
            BackingKind::XMemVirtual => {
                use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
                // SAFETY: `record.address` is a base address returned by VirtualAlloc/XMemVirtualAlloc.
                unsafe {
                    VirtualFree(record.address as *mut c_void, 0, MEM_RELEASE);
                }
            }
            #[cfg(windows)]
            BackingKind::ApuHeap => {
                victory_hle::modules::audio::ApuFree(record.address as *mut c_void);
            }
        }
    }
}

impl Drop for OverrideAllocator {
    fn drop(&mut self) {
        self.release_all();
    }
}

/// Converts a Ghidra `game.exe` VA (`0x140000000 + rva`) to a relocated runtime address.
pub fn resolve_runtime_va(runtime_image_base: usize, ghidra_va: u64) -> Option<usize> {
    let rva = ghidra_va.checked_sub(GHIDRA_IMAGE_BASE)?;
    let rva_usize = usize::try_from(rva).ok()?;
    runtime_image_base.checked_add(rva_usize)
}

/// Aligns `value` up to `align` (must be a power of two).
pub const fn align_up(value: usize, align: usize) -> Option<usize> {
    if !align.is_power_of_two() {
        return None;
    }
    let mask = align - 1;
    match value.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Returns `true` when running under the Xbox Series S profile (10 GiB console).
pub fn is_series_s() -> bool {
    victory_gpu::console::current() == victory_gpu::console::Console::SeriesS
}

/// Packs 21-bit page-table entries (`3` entries per `u64`), matching `FUN_141e6c110`.
pub fn pack_21bit_entries(values: &[u32]) -> Vec<u64> {
    let words = values.len().div_ceil(3);
    let mut out = vec![0u64; words];
    for (idx, &val) in values.iter().enumerate() {
        let word_idx = idx / 3;
        let bit_shift = (idx % 3) * 21;
        let masked = u64::from(val) & 0x1f_ffff;
        out[word_idx] = (out[word_idx] & !(0x1f_ffffu64 << bit_shift)) | (masked << bit_shift);
    }
    out
}

/// Unpacks a 21-bit entry from a table built by [`pack_21bit_entries`].
pub fn unpack_21bit_entry(table: &[u64], idx: usize) -> Option<u32> {
    let word_idx = idx / 3;
    let bit_shift = (idx % 3) * 21;
    table.get(word_idx).map(|w| ((w >> bit_shift) & 0x1f_ffff) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_ram_vram_and_apu_domains() {
        let mut alloc = OverrideAllocator::new();
        let ram = alloc.alloc_ram(4096, 64, OwnerKind::CpuHeap, 0x141d6bdf0, "test_ram").unwrap();
        let vram = alloc
            .alloc_vram(65536, PAGE_SIZE_64K, 0, XMEM_GRAPHICS_FLAGS, XMEM_PAGE_READWRITE, OwnerKind::VirtualGpu, 0x141e1cf60, "test_vram")
            .unwrap();
        let (apu_cpu, apu_dev) = alloc.alloc_apu(2048, 128, 1, 0x1443a6110, "test_apu").unwrap();

        assert_ne!(ram, vram);
        assert_ne!(apu_cpu, 0);
        assert_ne!(apu_dev, 0);
        assert_eq!(alloc.ram_record(ram).unwrap().domain, MemoryDomain::Ram);
        assert_eq!(alloc.vram_record(vram).unwrap().domain, MemoryDomain::Vram);
        assert_eq!(alloc.apu_record(apu_cpu).unwrap().domain, MemoryDomain::Apu);

        let stats = alloc.stats();
        assert_eq!(stats.live_ram_bytes, 4096);
        assert_eq!(stats.live_vram_bytes, 65536);
        assert_eq!(stats.live_apu_bytes, 2048);

        alloc.release_all();
        let after = alloc.stats();
        assert_eq!(after.live_ram_bytes, 0);
        assert_eq!(after.live_vram_bytes, 0);
        assert_eq!(after.live_apu_bytes, 0);
    }

    #[test]
    fn packs_and_unpacks_21bit_page_entries() {
        let entries = [1u32, 0x1f_fffe, 42, 7, 0x1f_ffff];
        let packed = pack_21bit_entries(&entries);
        assert_eq!(packed.len(), 2);
        for (i, &expected) in entries.iter().enumerate() {
            assert_eq!(unpack_21bit_entry(&packed, i), Some(expected));
        }
    }

    #[test]
    fn resolves_ghidra_va_with_aslr_base() {
        assert_eq!(resolve_runtime_va(0x7ff7_0000_0000, 0x141e1cf60), Some(0x7ff7_01e1_cf60));
        assert_eq!(resolve_runtime_va(0x7ff7_0000_0000, 0x0001_3fff_ffff), None);
    }
}
