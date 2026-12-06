//! Override for `FUN_141d87ef0` (`game.exe` VA `0x141d87ef0`, RVA `0x1d87ef0`).
//!
//! Ghidra evidence:
//! - Size: 2188 bytes, 1 caller (`FUN_145b6d5c0`).
//! - Allocates 28 subsystem controller objects in CPU RAM via `FUN_144f97130`
//!   (`0x1220, 0xeb0, 0x790, 0x8fd0, 0x1d50, 0x780, 0xec0*2, 0x780, 0xeb0*2, 0x780,
//!    0xf60, 0x73c0, 0xeb0*2, 0x17c0*16, 0x4a20, 0xee0, 0xec0, 0x780, 0x37b0, 0x7b0,
//!    0x9960, 0xed0, 0x2be0, 0xee0, 0x2b90, 0x15f0, 0xeb0`), initializes `"raincollision"`
//!   (`0x29`), links `DAT_14876a0d0 + 0xec0 = DAT_14a02cf00`, and registers each in `DAT_14983c0e0`.
//!
//! PC override:
//! - Allocates all subsystem controller blocks strictly in CPU RAM (`OwnerKind::CpuHeap`),
//!   populates links and `"raincollision"` metadata, and records them in runtime state.

use crate::overrides::helpers::{FunctionOverride, fnv1a_64, runtime_state, write_unaligned_at};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x141d87ef0;
pub const RVA: u32 = 0x1d87ef0;
pub const NAME: &str = "FUN_141d87ef0";
pub const FAMILY: FunctionFamily = FunctionFamily::CpuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::Ram;

pub const RAINCOLLISION_NAME: &str = "raincollision";
pub const RAINCOLLISION_TAG: u32 = 0x29;

pub const SUBSYSTEM_SPECS: [(&str, usize); 45] = [
    ("subsystem_00", 0x1220),
    ("subsystem_01", 0xeb0),
    ("subsystem_02", 0x790),
    ("subsystem_03_14856f160", 0x8fd0),
    ("subsystem_04_1487a01a0", 0x1d50),
    ("subsystem_05", 0x780),
    ("subsystem_06_slot1", 0xec0),
    ("subsystem_07_slot2", 0xec0),
    ("subsystem_08", 0x780),
    ("subsystem_09_14855f4f0", 0xeb0),
    ("subsystem_10_1485644b0", 0xeb0),
    ("subsystem_11", 0x780),
    ("raincollision", 0xf60),
    ("subsystem_13_14a02cf00", 0x73c0),
    ("subsystem_14", 0xeb0),
    ("subsystem_15_14855f4f8", 0xeb0),
    ("subsystem_channel_00", 0x17c0),
    ("subsystem_channel_01", 0x17c0),
    ("subsystem_channel_02", 0x17c0),
    ("subsystem_channel_03", 0x17c0),
    ("subsystem_channel_04", 0x17c0),
    ("subsystem_channel_05", 0x17c0),
    ("subsystem_channel_06", 0x17c0),
    ("subsystem_channel_07", 0x17c0),
    ("subsystem_channel_08", 0x17c0),
    ("subsystem_channel_09", 0x17c0),
    ("subsystem_channel_10", 0x17c0),
    ("subsystem_channel_11", 0x17c0),
    ("subsystem_channel_12", 0x17c0),
    ("subsystem_channel_13", 0x17c0),
    ("subsystem_channel_14", 0x17c0),
    ("subsystem_channel_15", 0x17c0),
    ("subsystem_32_148012a48", 0x4a20),
    ("subsystem_33", 0xee0),
    ("subsystem_34_148012a68", 0xec0),
    ("subsystem_35", 0x780),
    ("subsystem_36", 0x37b0),
    ("subsystem_37", 0x7b0),
    ("subsystem_38_148012a58", 0x9960),
    ("subsystem_39_14876a0d0", 0xed0),
    ("subsystem_40", 0x2be0),
    ("subsystem_41_1485f9be8", 0xee0),
    ("subsystem_42", 0x2b90),
    ("subsystem_43_148012a60", 0x15f0),
    ("subsystem_44", 0xeb0),
];

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "45 subsystem controller object allocations and links in CPU RAM",
};

/// Allocates all 45 subsystem controller objects in RAM and initializes links/tags.
pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<Vec<usize>, AllocError> {
    let mut ptrs = Vec::with_capacity(SUBSYSTEM_SPECS.len());
    for &(label, sz) in &SUBSYSTEM_SPECS {
        match alloc.alloc_ram(sz, 16, OwnerKind::CpuHeap, VA, label) {
            Ok(ptr) => ptrs.push(ptr),
            Err(err) => {
                for p in ptrs {
                    let _ = alloc.free_ram(p);
                }
                return Err(err);
            }
        }
    }

    // Store `"raincollision"` tag (`0x29`) and `DAT_14876a0d0 + 0xec0 = DAT_14a02cf00` link.
    let rain_ptr = ptrs[12] as *mut u8;
    let ctrl_73c0 = ptrs[13];
    let link_ed0 = ptrs[39] as *mut u8;
    // SAFETY: `rain_ptr` (`0xf60` B) and `link_ed0` (`0xed0` B) hold written offsets cleanly.
    unsafe {
        let _ = write_unaligned_at(rain_ptr, 0x08, RAINCOLLISION_TAG);
        let _ = write_unaligned_at(link_ed0, 0xec0, ctrl_73c0 as u64);
    }

    let mut state = runtime_state();
    for (idx, &(label, sz)) in SUBSYSTEM_SPECS.iter().enumerate() {
        state.registered_configs.insert(
            fnv1a_64(label.as_bytes()),
            format!("{label}:0x{sz:x}@0x{:x}", ptrs[idx]),
        );
    }

    Ok(ptrs)
}

/// C ABI override entry point matching `void FUN_141d87ef0(void)`.
pub extern "system" fn override_entry() {
    let mut alloc = crate::overrides::memory::global_allocator();
    let _ = initialize_with(&mut alloc);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_all_45_subsystems_in_cpu_ram() {
        let mut alloc = OverrideAllocator::new();
        let ptrs = initialize_with(&mut alloc).unwrap();
        assert_eq!(ptrs.len(), SUBSYSTEM_SPECS.len());
        // SAFETY: `ptrs[12]` and `ptrs[39]` are live RAM allocations.
        unsafe {
            assert_eq!((ptrs[12] as *const u8).add(0x08).cast::<u32>().read(), RAINCOLLISION_TAG);
            assert_eq!((ptrs[39] as *const u8).add(0xec0).cast::<u64>().read(), ptrs[13] as u64);
        }
        assert!(alloc.stats().live_vram_bytes == 0);
        alloc.release_all();
    }
}
