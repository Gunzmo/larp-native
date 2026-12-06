//! Override for `FUN_142474500` (`game.exe` VA `0x142474500`, RVA `0x2474500`).
//!
//! Ghidra evidence:
//! - Size: 263 bytes, 1 caller (`FUN_144e9b660`).
//! - Checks `XMemGetWorkingSetStatistics(0x20000001, ...)` for `> 0x6400000` (100 MiB) headroom,
//!   allocates a `0x80`-byte GPU telemetry block via `XMemAlloc(0x80, ...)`, dispatches a D3D12
//!   device breadcrumb/flush, calls `XMemFree`, and breaks via `int 3` (`swi(3)`).
//!
//! PC override:
//! - Evaluates working set headroom, populates the `0x80`-byte telemetry snapshot with host
//!   shader architecture state, flushes the pipeline cache without executing an unhandled `int 3`,
//!   and releases the RAM diagnostic buffer cleanly.

use crate::overrides::helpers::{
    FunctionOverride, ensure_host_shader_arch, flush_pipeline_cache,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x142474500;
pub const RVA: u32 = 0x2474500;
pub const NAME: &str = "FUN_142474500";
pub const FAMILY: FunctionFamily = FunctionFamily::CpuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::Ram;

pub const WORKING_SET_HEADROOM_THRESHOLD: usize = 0x640_0000;
pub const DIAGNOSTIC_BLOCK_BYTES: usize = 0x80;
pub const DIAGNOSTIC_MAGIC: u64 = 0x5649_4354_4449_4147;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Working-set headroom check, host arch telemetry snapshot (0x80B RAM), and cache flush",
};

/// Builds a filled `0x80`-byte telemetry packet encoding headroom and active host shader arch settings.
pub fn build_diagnostic_payload(headroom_bytes: usize) -> [u8; DIAGNOSTIC_BLOCK_BYTES] {
    let mut payload = [0u8; DIAGNOSTIC_BLOCK_BYTES];
    let arch = ensure_host_shader_arch();
    payload[0..8].copy_from_slice(&DIAGNOSTIC_MAGIC.to_le_bytes());
    payload[8..16].copy_from_slice(&(headroom_bytes as u64).to_le_bytes());
    for (idx, word) in arch.iter().enumerate() {
        let off = 16 + idx * 4;
        payload[off..off + 4].copy_from_slice(&word.to_le_bytes());
    }
    payload
}

/// Allocates, populates, and frees the `0x80`-byte RAM diagnostic packet when headroom exceeds 100 MiB.
pub fn record_diagnostic_snapshot(
    alloc: &mut OverrideAllocator,
    headroom_bytes: usize,
    payload: &[u8; DIAGNOSTIC_BLOCK_BYTES],
) -> Result<bool, AllocError> {
    if headroom_bytes <= WORKING_SET_HEADROOM_THRESHOLD {
        return Ok(false);
    }
    let ptr = alloc.alloc_ram(
        DIAGNOSTIC_BLOCK_BYTES,
        16,
        OwnerKind::CpuHeap,
        VA,
        "FUN_142474500_diag_ram",
    )?;
    // SAFETY: `ptr` was allocated with `DIAGNOSTIC_BLOCK_BYTES` bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(payload.as_ptr(), ptr as *mut u8, DIAGNOSTIC_BLOCK_BYTES);
    }
    flush_pipeline_cache();
    alloc.free_ram(ptr)?;
    Ok(true)
}

/// C ABI override entry point matching `void FUN_142474500(void)`.
pub extern "system" fn override_entry() {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct WorkingSet {
            commit: usize,
            resident: usize,
            _rest: [usize; 6],
        }
        // SAFETY: zero-initialized output struct matching `WorkingSet`.
        let mut ws: WorkingSet = unsafe { core::mem::zeroed() };
        let ok = victory_hle::modules::xmem::XMemGetWorkingSetStatistics(
            0x2000_0001,
            (&raw mut ws).cast(),
        );
        if ok != 0 {
            let headroom = ws.commit.saturating_sub(ws.resident);
            let payload = build_diagnostic_payload(headroom);
            let mut alloc = crate::overrides::memory::global_allocator();
            let _ = record_diagnostic_snapshot(&mut alloc, headroom, &payload);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_and_frees_ram_snapshot_only_above_threshold() {
        let mut alloc = OverrideAllocator::new();
        let low = build_diagnostic_payload(0x100_0000);
        let high = build_diagnostic_payload(0x700_0000);
        assert_eq!(&high[0..8], &DIAGNOSTIC_MAGIC.to_le_bytes());
        assert!(!record_diagnostic_snapshot(&mut alloc, 0x100_0000, &low).unwrap());
        assert!(record_diagnostic_snapshot(&mut alloc, 0x700_0000, &high).unwrap());
        assert_eq!(alloc.stats().live_ram_bytes, 0);
        assert_eq!(alloc.stats().total_allocations, 1);
        assert_eq!(alloc.stats().total_frees, 1);
    }
}
