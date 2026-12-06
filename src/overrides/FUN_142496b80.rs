//! Override for `FUN_142496b80` (`game.exe` VA `0x142496b80`, RVA `0x2496b80`).
//!
//! Ghidra evidence:
//! - Size: 62 bytes, 1 caller (`FUN_1415e91e0`).
//! - Calls `FUN_141d40f90(param_1, 1, param_2, param_3, 2, param_4, 3, 0x27, 0, 0x100)`.
//!
//! PC override:
//! - Forwards directly to [`crate::overrides::FUN_141d40f90::bind_block`] with exact parameters
//!   `(block, 1, count, stride, 2, data, 3, 0x27, 0, 0x100)`.

use crate::overrides::FUN_141d40f90;
use crate::overrides::helpers::FunctionOverride;
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::FunctionFamily;

pub const VA: u64 = 0x142496b80;
pub const RVA: u32 = 0x2496b80;
pub const NAME: &str = "FUN_142496b80";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Wrapper configuring structured/texture binding block via FUN_141d40f90",
};

pub fn initialize_with(
    alloc: &mut OverrideAllocator,
    elem_count: usize,
    elem_stride: usize,
) -> Result<(usize, Option<usize>), AllocError> {
    let vram_bytes = elem_count.checked_mul(elem_stride).ok_or(AllocError::Overflow)?;
    FUN_141d40f90::initialize_binding(alloc, vram_bytes)
}

/// C ABI override entry point matching `void FUN_142496b80(void*, uint32_t, uint32_t, void*)`.
pub extern "system" fn override_entry(block: *mut u8, count: u32, stride: u32, data: *const u8) {
    if block.is_null() {
        return;
    }
    // SAFETY: Caller provides writable `0x78`-byte descriptor block and optional `data` descriptor.
    unsafe {
        let _ = FUN_141d40f90::bind_block(
            block.cast::<u64>(),
            1,
            count,
            stride,
            2,
            data.cast::<u64>(),
            3,
            0x27,
            0,
            0x100,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegates_binding_block_to_fun_141d40f90() {
        let mut block = [0u64; 15];
        let payload = [0x33u8; 32];
        let init_desc = [payload.as_ptr() as u64, payload.len() as u64];
        override_entry(block.as_mut_ptr().cast::<u8>(), 8, 4, init_desc.as_ptr().cast::<u8>());
        assert_ne!(block[0], 0);
        assert_eq!(block[0], block[0xb]);
        assert_eq!(block[5] as u32, 0x188);
    }
}
