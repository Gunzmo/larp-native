//! Override for `FUN_141d6bdf0` (`game.exe` VA `0x141d6bdf0`, RVA `0x1d6bdf0`).
//!
//! Ghidra evidence:
//! - Size: 626 bytes, 1 caller (`FUN_145b525c0`).
//! - Allocates `0x60000` (384 KiB) via `XMemAlloc(0x60000)` when `param_1[0x92] == 0`.
//! - Stores `0x60000u32` at `param_1 + 0x498` (`(u32*)(param_1 + 0x93)`), `base` at `param_1[0x92]`,
//!   zeros every `0x1000` half-pair, partitions 8 inline pairs + 40 array pairs at `+0xc0`
//!   (stride `0x18`), incrementing counters at `+0x480` (`param_1[0x90]`) and `+0x484`, returning `0x301`.
//!
//! PC override:
//! - Allocates and zeroes the `0x60000`-byte ring/slab pool strictly in CPU RAM (`OwnerKind::CpuHeap`)
//!   with 4 KiB alignment and writes every caller descriptor pointer and counter.

use crate::overrides::helpers::{FunctionOverride, zero_mem};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator, PAGE_SIZE_4K};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x141d6bdf0;
pub const RVA: u32 = 0x1d6bdf0;
pub const NAME: &str = "FUN_141d6bdf0";
pub const FAMILY: FunctionFamily = FunctionFamily::CpuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::Ram;

pub const POOL_BYTES: usize = 0x6_0000;
pub const PAIR_COUNT: usize = 48;
pub const SUCCESS_CODE: u64 = 0x301;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "384 KiB RAM command slab pool partitioned into 48 zeroed 4 KiB pairs",
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuSlabPool {
    pub ram_base: usize,
    pub total_bytes: usize,
    pub pairs: Vec<(usize, usize)>,
}

/// Allocates, zeroes, and partitions `0x60000` bytes of RAM into 48 `(page_a, page_b)` pairs.
pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<CpuSlabPool, AllocError> {
    let ram_base = alloc.alloc_ram(
        POOL_BYTES,
        PAGE_SIZE_4K,
        OwnerKind::CpuHeap,
        VA,
        "FUN_141d6bdf0_slab_ram",
    )?;
    // SAFETY: `ram_base` points to `POOL_BYTES` writable bytes owned by `alloc`.
    unsafe {
        let _ = zero_mem(ram_base as *mut u8, POOL_BYTES);
    }
    let mut pairs = Vec::with_capacity(PAIR_COUNT);
    for i in 0..PAIR_COUNT {
        let offset = i * (2 * PAGE_SIZE_4K);
        pairs.push((ram_base + offset, ram_base + offset + PAGE_SIZE_4K));
    }
    Ok(CpuSlabPool {
        ram_base,
        total_bytes: POOL_BYTES,
        pairs,
    })
}

/// Writes the allocated 48 zeroed `(page_a, page_b)` pairs and counters into a caller struct.
///
/// # Safety
/// Caller must provide either null or a writable `0x49c`-byte struct matching `FUN_141d6bdf0`.
pub unsafe fn fill_state_struct(state: *mut u64, pool: &CpuSlabPool) -> bool {
    if state.is_null() {
        return false;
    }
    // SAFETY: Caller guarantees writable `0x49c`-byte block matching Ghidra layout.
    unsafe {
        if *state.add(0x92) != 0 {
            return false;
        }
        *state.add(0x92) = pool.ram_base as u64;
        *state.add(0x93).cast::<u32>() = POOL_BYTES as u32;
        for (i, &(a, b)) in pool.pairs.iter().enumerate() {
            let slot = i * 3;
            *state.add(slot) = a as u64;
            *state.add(slot + 1) = b as u64;
            if i < 8 {
                let ctr = state.add(0x90).cast::<i32>();
                *ctr += 1;
            } else {
                let ctr = state.cast::<u8>().add(0x484).cast::<i32>();
                *ctr += 1;
            }
        }
    }
    true
}

/// C ABI override entry point matching `uint64_t FUN_141d6bdf0(uint64_t *state)`.
pub extern "system" fn override_entry(state: *mut u64) -> u64 {
    if state.is_null() {
        return 0;
    }
    // SAFETY: `state` is non-null and points to caller state where slot `0x92` is the pool pointer.
    let already_init = unsafe { *state.add(0x92) != 0 };
    if already_init {
        return 0;
    }
    let mut alloc = crate::overrides::memory::global_allocator();
    let Ok(pool) = initialize_with(&mut alloc) else {
        return 0;
    };
    // SAFETY: `state` checked non-null above and `pool` was freshly allocated.
    if unsafe { fill_state_struct(state, &pool) } {
        SUCCESS_CODE
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partitions_384kib_ram_slab_into_48_pairs_and_fills_struct() {
        let mut alloc = OverrideAllocator::new();
        let pool = initialize_with(&mut alloc).unwrap();
        assert_eq!(pool.total_bytes, 0x6_0000);
        assert_eq!(pool.pairs.len(), 48);
        assert_eq!(pool.pairs[47].1 + PAGE_SIZE_4K - pool.ram_base, POOL_BYTES);
        assert_eq!(alloc.stats().live_ram_bytes, POOL_BYTES);

        let mut backing = vec![0u64; 0x96];
        // SAFETY: `backing` has 0x96 u64 elements (> 0x94).
        let ok = unsafe { fill_state_struct(backing.as_mut_ptr(), &pool) };
        assert!(ok);
        assert_eq!(backing[0x92], pool.ram_base as u64);
        assert_eq!(backing[0x93] as u32, POOL_BYTES as u32);
        assert_eq!(backing[0x90] as i32, 8);
        assert_eq!((backing[0x90] >> 32) as i32, 40);
        alloc.release_all();
    }
}
