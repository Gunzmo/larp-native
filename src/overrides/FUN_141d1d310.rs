//! Override for `FUN_141d1d310` (`game.exe` VA `0x141d1d310`, RVA `0x1d1d310`).
//!
//! Ghidra evidence:
//! - Size: 116 bytes, 1 caller (`FUN_145aa2440`).
//! - Allocates `0x78` bytes via `FUN_144f97130`, initializes via `FUN_141c86e30`, zeroes
//!   `+0x58..+0x70`, stores pointer at `param_1 + 8`, and calls
//!   `FUN_141d40f90(lVar1, 1, 0x2004, 4, 2, 0, 2, 0x2d, 0, 0)`.
//!
//! PC override:
//! - Allocates and initializes the `0x78`-byte RAM descriptor block via `FUN_141d40f90`,
//!   writes it into `owner + 8`, and binds the `0x2004 * 4` (`0x8010`-byte) VRAM buffer.

use crate::FunctionFamily;
use crate::overrides::FUN_141d40f90;
use crate::overrides::helpers::{FunctionOverride, write_unaligned_at, zero_mem};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};

pub const VA: u64 = 0x141d1d310;
pub const RVA: u32 = 0x1d1d310;
pub const NAME: &str = "FUN_141d1d310";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const BUFFER_ELEMENTS: usize = 0x2004;
pub const BUFFER_STRIDE: usize = 4;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "0x78B RAM binding block initialized via FUN_141d40f90 paired with 0x8010B VRAM buffer",
};

pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<(usize, Option<usize>), AllocError> {
    FUN_141d40f90::initialize_binding(alloc, BUFFER_ELEMENTS * BUFFER_STRIDE)
}

/// C ABI override entry point matching `void FUN_141d1d310(void *owner)`.
pub extern "system" fn override_entry(owner: *mut u8) {
    if owner.is_null() {
        return;
    }
    let mut alloc = crate::overrides::memory::global_allocator();
    if let Ok((ram_desc, vram_opt)) = initialize_with(&mut alloc) {
        // SAFETY: `ram_desc` owns `0x78` writable bytes; `+0x58..+0x70` cleared/populated below.
        unsafe {
            let block = ram_desc as *mut u8;
            let _ = zero_mem(block, 0x78);
            if let Some(vram) = vram_opt {
                let _ = write_unaligned_at::<u64>(block, 0x58, vram as u64);
                let _ = write_unaligned_at::<u32>(block, 0x20, (BUFFER_ELEMENTS * BUFFER_STRIDE) as u32);
            }
            let _ = write_unaligned_at::<u64>(owner, 8, ram_desc as u64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::read_unaligned_at;

    #[test]
    fn writes_0x78_descriptor_pointer_to_owner_plus_8() {
        let mut owner = [0u8; 32];
        override_entry(owner.as_mut_ptr());
        // SAFETY: `owner` holds 32 bytes; `+8` was populated with descriptor pointer.
        let desc = unsafe { read_unaligned_at::<u64>(owner.as_ptr(), 8) }.unwrap_or(0);
        assert_ne!(desc, 0);
        let view = unsafe { read_unaligned_at::<u64>(desc as *const u8, 0x58) }.unwrap_or(0);
        assert_ne!(view, 0);
    }
}
