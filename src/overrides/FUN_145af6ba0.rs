//! Override for `FUN_145af6ba0` (`game.exe` VA `0x145af6ba0`, RVA `0x5af6ba0`).
//!
//! Ghidra evidence:
//! - Size: 657 bytes, 3 callers (`FUN_141833d10`, `FUN_142a61610`, `FUN_145af6a10`).
//! - Copies swapchain/backbuffer descriptor (`+0x788..+0x7b8`), cleans up old `0x78`-byte
//!   binding blocks at `param_1 + 0x818` and `param_1 + 0x820`, zeroes `0x10`-byte CB at
//!   `param_1 + 0x870`, allocates two new `0x78`-byte blocks (`FUN_144f97130(0x78)` + `FUN_141c86e30`),
//!   binds them via `FUN_141d40f90` (`0x10` bytes each), and syncs mirror pointers at
//!   `*(param_1 + 0x758) + 0x198a0..0x198b8`.
//!
//! PC override:
//! - Cleans prior `0x78`-byte blocks on `ctx`, zeroes `ctx + 0x870`, allocates and binds
//!   both dual `0x78`-byte RAM descriptors + `0x10`-byte VRAM views via `FUN_141d40f90`,
//!   writes pointers to `ctx + 0x818` / `0x820`, and syncs the `+0x758` frame target table.

use crate::overrides::helpers::{
    FunctionOverride, alloc_shader_binding_block, read_unaligned_at, write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::overrides::{FUN_141d40f90, FUN_14236ed60};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x145af6ba0;
pub const RVA: u32 = 0x5af6ba0;
pub const NAME: &str = "FUN_145af6ba0";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Dual 0x78B RAM binding blocks with 0x10B VRAM constant buffers and RT sync",
};

pub fn initialize_with(
    alloc: &mut OverrideAllocator,
) -> Result<[(usize, Option<usize>); 2], AllocError> {
    let first = alloc_shader_binding_block(alloc, 0x10, VA, OwnerKind::Texture, "FUN_145af6ba0_a")?;
    let second = match alloc_shader_binding_block(alloc, 0x10, VA, OwnerKind::Texture, "FUN_145af6ba0_b") {
        Ok(b) => b,
        Err(err) => {
            let _ = alloc.free_ram(first.0);
            if let Some(v) = first.1 {
                let _ = alloc.free_vram(v);
            }
            return Err(err);
        }
    };
    Ok([first, second])
}

/// C ABI override entry point matching `void FUN_145af6ba0(void *ctx)`.
pub extern "system" fn override_entry(ctx: *mut u8) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: Caller supplies frame context struct matching Ghidra layout (`+0x758..+0x880`).
    unsafe {
        for off in [0x818usize, 0x820usize] {
            let old = read_unaligned_at::<u64>(ctx, off).unwrap_or(0) as *mut u64;
            if !old.is_null() {
                FUN_14236ed60::override_entry(old);
                let _ = crate::overrides::memory::global_allocator().free_ram(old as usize);
                let _ = write_unaligned_at::<u64>(ctx, off, 0);
            }
        }
        let _ = zero_mem(ctx.add(0x870), 0x10);

        let Ok([first, second]) = initialize_with(&mut crate::overrides::memory::global_allocator()) else {
            return;
        };

        let _ = zero_mem(first.0 as *mut u8, 0x78);
        let _ = zero_mem(second.0 as *mut u8, 0x78);

        let init_a = [ctx.add(0x870) as u64, 0x10u64];
        let mut scratch_b = [0u8; 0x10];
        let init_b = [scratch_b.as_mut_ptr() as u64, 0x10u64];

        FUN_141d40f90::bind_block(first.0 as *mut u64, 2, 1, 0x10, 2, init_a.as_ptr(), 2, 0x2d, 0, 0);
        FUN_141d40f90::bind_block(second.0 as *mut u64, 2, 1, 0x10, 1, init_b.as_ptr(), 2, 0x2d, 2, 0x80);

        let _ = write_unaligned_at::<u64>(ctx, 0x818, first.0 as u64);
        let _ = write_unaligned_at::<u64>(ctx, 0x820, second.0 as u64);

        let frame_ctx = read_unaligned_at::<u64>(ctx, 0x758).unwrap_or(0) as *mut u8;
        if !frame_ctx.is_null() {
            let r0 = read_unaligned_at::<u64>(ctx, 0x788).unwrap_or(0);
            let r1 = read_unaligned_at::<u64>(ctx, 0x790).unwrap_or(0);
            let r2 = read_unaligned_at::<u64>(ctx, 0x7b0).unwrap_or(0);
            let r3 = read_unaligned_at::<u64>(ctx, 0x7b8).unwrap_or(0);
            let _ = write_unaligned_at::<u64>(frame_ctx, 0x198a0, r0);
            let _ = write_unaligned_at::<u64>(frame_ctx, 0x198a8, r1);
            let _ = write_unaligned_at::<u64>(frame_ctx, 0x198b0, r2);
            let _ = write_unaligned_at::<u64>(frame_ctx, 0x198b8, r3);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_dual_0x78_blocks_and_syncs_target_mirrors() {
        let mut frame = vec![0u8; 0x19900];
        let mut ctx = vec![0u8; 0x900];
        // SAFETY: `frame` and `ctx` are large enough for all tested offsets.
        unsafe {
            let _ = write_unaligned_at::<u64>(ctx.as_mut_ptr(), 0x758, frame.as_mut_ptr() as u64);
            let _ = write_unaligned_at::<u64>(ctx.as_mut_ptr(), 0x788, 0x1111);
            let _ = write_unaligned_at::<u64>(ctx.as_mut_ptr(), 0x790, 0x2222);
            let _ = write_unaligned_at::<u64>(ctx.as_mut_ptr(), 0x7b0, 0x3333);
            let _ = write_unaligned_at::<u64>(ctx.as_mut_ptr(), 0x7b8, 0x4444);
            override_entry(ctx.as_mut_ptr());
            assert_ne!(read_unaligned_at::<u64>(ctx.as_ptr(), 0x818), Some(0));
            assert_ne!(read_unaligned_at::<u64>(ctx.as_ptr(), 0x820), Some(0));
            assert_eq!(read_unaligned_at::<u64>(frame.as_ptr(), 0x198a0), Some(0x1111));
            assert_eq!(read_unaligned_at::<u64>(frame.as_ptr(), 0x198b8), Some(0x4444));
        }
    }
}
