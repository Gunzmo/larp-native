//! Override for `FUN_14236ed60` (`game.exe` VA `0x14236ed60`, RVA `0x236ed60`).
//!
//! Ghidra evidence:
//! - Size: 261 bytes, 23 callers (`FUN_145af6ba0`, `FUN_141d40f90`, etc.).
//! - Releases and zeroes the 4 GPU view handles at `param_1[0xb..=0xe]` (`+0x58..+0x70`)
//!   via `FUN_141b78860`, and the 3 buffer objects at `param_1[0..=2]` via `FUN_144faf600`.
//!
//! PC override:
//! - Safely releases both tracked VRAM and RAM allocations referenced by the 7 descriptor slots
//!   in deduplicated order and zeroes every pointer slot (`0..=2` and `0xb..=0xe`).

use crate::overrides::helpers::FunctionOverride;
use crate::overrides::memory::{MemoryDomain, OverrideAllocator};
use crate::FunctionFamily;

pub const VA: u64 = 0x14236ed60;
pub const RVA: u32 = 0x236ed60;
pub const NAME: &str = "FUN_14236ed60";
pub const FAMILY: FunctionFamily = FunctionFamily::ResourceCleanup;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "7-slot GPU view and buffer cleanup for 0x78B binding blocks",
};

/// Releases any tracked VRAM/RAM slots referenced by a 7-slot descriptor block.
pub fn cleanup_slots(alloc: &mut OverrideAllocator, slots: &mut [usize; 7]) {
    for slot in slots.iter_mut() {
        let addr = *slot;
        if addr != 0 {
            let _ = alloc.free_vram(addr);
            let _ = alloc.free_ram(addr);
            *slot = 0;
        }
    }
}

/// C ABI override entry point matching `void FUN_14236ed60(uint64_t *block)`.
pub extern "system" fn override_entry(block: *mut u64) {
    if block.is_null() {
        return;
    }
    let mut alloc = crate::overrides::memory::global_allocator();
    // SAFETY: caller supplies a `0x78`-byte (`15 * u64`) descriptor block.
    unsafe {
        for idx in [0x0busize, 0x0c, 0x0d, 0x0e, 0x00, 0x01, 0x02] {
            let slot = block.add(idx);
            let addr = *slot as usize;
            if addr != 0 {
                let _ = alloc.free_vram(addr);
                let _ = alloc.free_ram(addr);
                *slot = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn releases_slots_and_zeroes_pointers() {
        let mut alloc = OverrideAllocator::new();
        let ram = alloc.alloc_ram(0x100, 16, crate::OwnerKind::CpuHeap, VA, "t").unwrap();
        let vram = alloc.alloc_vram(0x100, 256, 0, 0, 0, crate::OwnerKind::Texture, VA, "tv").unwrap();
        let mut slots = [vram, ram, 0, 0, vram, 0, 0];
        cleanup_slots(&mut alloc, &mut slots);
        assert_eq!(slots, [0; 7]);
        assert_eq!(alloc.stats().live_ram_bytes, 0);
        assert_eq!(alloc.stats().live_vram_bytes, 0);
    }
}
