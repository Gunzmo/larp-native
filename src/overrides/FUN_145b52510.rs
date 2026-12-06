//! Override for `FUN_145b52510` (`game.exe` VA `0x145b52510`, RVA `0x5b52510`).
//!
//! Ghidra evidence:
//! - Size: 150 bytes, 1 caller (`FUN_1443ad8b0`).
//! - Clears `*(u8*)(param_1 + 0x4c8) = 0`.
//! - Checks Series S (`FUN_140075140()`): selects count `0x18` and size `0xa00000` (10 MiB) on
//!   Series S, or `0x1e` and `0x1e00000` (30 MiB) on Series X, then allocates via `XMemAlloc`
//!   (optional `0xf0814000` flags) and updates `*(u8*)(param_1 + 0x4c8)` before returning `status & 1`.
//!
//! PC override:
//! - Allocates and zeroes the streaming buffer strictly in CPU RAM (`OwnerKind::CpuHeap`),
//!   updates caller `ctx + 0x4c8`, and records the streaming pool in `helpers::runtime_state()`.

use crate::overrides::helpers::{FunctionOverride, runtime_state, write_unaligned_at, zero_mem};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator, is_series_s};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x145b52510;
pub const RVA: u32 = 0x5b52510;
pub const NAME: &str = "FUN_145b52510";
pub const FAMILY: FunctionFamily = FunctionFamily::CpuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::Ram;

pub const SERIES_S_COUNT: u32 = 0x18;
pub const SERIES_S_BYTES: usize = 0xa0_0000;
pub const SERIES_X_COUNT: u32 = 0x1e;
pub const SERIES_X_BYTES: usize = 0x1e0_0000;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Series X|S tiered CPU RAM streaming ring (30 MiB vs 10 MiB)",
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamingBufferConfig {
    pub count: u32,
    pub bytes: usize,
    pub ram_base: usize,
}

/// Computes `(count, bytes)` for the active console profile.
pub const fn config_for_console(series_s: bool) -> (u32, usize) {
    if series_s {
        (SERIES_S_COUNT, SERIES_S_BYTES)
    } else {
        (SERIES_X_COUNT, SERIES_X_BYTES)
    }
}

/// Allocates and zeroes the streaming buffer in CPU RAM and registers it globally.
pub fn initialize_with(
    alloc: &mut OverrideAllocator,
    series_s: bool,
) -> Result<StreamingBufferConfig, AllocError> {
    let (count, bytes) = config_for_console(series_s);
    let ram_base = alloc.alloc_ram(bytes, 64, OwnerKind::CpuHeap, VA, "FUN_145b52510_ram")?;
    // SAFETY: `ram_base` points to `bytes` writable bytes owned by `alloc`.
    unsafe {
        let _ = zero_mem(ram_base as *mut u8, bytes);
    }
    runtime_state().registered_configs.insert(
        VA,
        format!("stream_ring count={count:#x} bytes={bytes:#x} base={ram_base:#x}"),
    );
    Ok(StreamingBufferConfig {
        count,
        bytes,
        ram_base,
    })
}

/// C ABI override entry point matching `uint64_t FUN_145b52510(void *ctx)`.
pub extern "system" fn override_entry(ctx: *mut u8) -> u64 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: caller supplies context struct with readiness flag at `+0x4c8`.
    unsafe {
        let _ = write_unaligned_at::<u8>(ctx, 0x4c8, 0);
    }
    let mut alloc = crate::overrides::memory::global_allocator();
    let ok = initialize_with(&mut alloc, is_series_s()).is_ok();
    // SAFETY: `ctx + 0x4c8` updated to mirror initialization result.
    unsafe {
        let _ = write_unaligned_at::<u8>(ctx, 0x4c8, u8::from(ok));
    }
    u64::from(ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_series_s_and_series_x_ram_tiers() {
        assert_eq!(config_for_console(true), (0x18, 0xa0_0000));
        assert_eq!(config_for_console(false), (0x1e, 0x1e0_0000));

        let mut alloc = OverrideAllocator::new();
        let cfg = initialize_with(&mut alloc, true).unwrap();
        assert_eq!(cfg.bytes, SERIES_S_BYTES);
        assert!(alloc.ram_record(cfg.ram_base).is_some());
        let mut ctx = vec![0u8; 0x4d0];
        // SAFETY: `ctx` has length 0x4d0 (> 0x4c8).
        unsafe {
            let _ = write_unaligned_at::<u8>(ctx.as_mut_ptr(), 0x4c8, 1);
        }
        assert_eq!(ctx[0x4c8], 1);
        alloc.release_all();
    }
}
