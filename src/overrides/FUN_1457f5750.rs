//! Override for `FUN_1457f5750` (`game.exe` VA `0x1457f5750`, RVA `0x57f5750`).
//!
//! Ghidra evidence:
//! - Size: 90 bytes, 1 caller (`FUN_1419a7950`).
//! - Initializes a `0xa0`-byte streaming descriptor, sets bit 0 at `+0x08` (`local_98 |= 1`),
//!   writes static metadata pointer at `+0x18`, zeroes `+0x20` and `+0x90`, and registers
//!   `"platform:/data/heightmapStreaming"` with extension `"zmt"` (`FUN_141621a70`).
//!
//! PC override:
//! - Allocates and populates the `0xa0`-byte heightmap streaming descriptor in CPU RAM and
//!   records `"platform:/data/heightmapStreaming"` (`.zmt`) in `runtime_state().registered_configs`.

use crate::overrides::helpers::{
    FunctionOverride, fnv1a_64, runtime_state, write_c_str, write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x1457f5750;
pub const RVA: u32 = 0x57f5750;
pub const NAME: &str = "FUN_1457f5750";
pub const FAMILY: FunctionFamily = FunctionFamily::CpuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::Ram;

pub const STREAM_PATH: &str = "platform:/data/heightmapStreaming";
pub const STREAM_EXT: &str = "zmt";
pub const DESC_BYTES: usize = 0xa0;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Heightmap streaming descriptor (0xa0B) initialization and .zmt registration",
};

/// Allocates and populates the `0xa0`-byte heightmap streaming descriptor in RAM.
pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<usize, AllocError> {
    let ram = alloc.alloc_ram(
        DESC_BYTES,
        16,
        OwnerKind::CpuHeap,
        VA,
        "FUN_1457f5750_heightmap_ram",
    )?;
    // SAFETY: `ram` owns `0xa0` writable bytes.
    unsafe {
        let ptr = ram as *mut u8;
        let _ = zero_mem(ptr, DESC_BYTES);
        let _ = write_unaligned_at::<u8>(ptr, 0x08, 1);
        let _ = write_unaligned_at::<u64>(ptr, 0x18, fnv1a_64(STREAM_PATH.as_bytes()));
        let _ = write_c_str(ptr.add(0x28), 0x58, STREAM_PATH);
        let _ = write_c_str(ptr.add(0x80), 0x10, STREAM_EXT);
    }
    runtime_state()
        .registered_configs
        .insert(VA, format!("{STREAM_PATH}.{STREAM_EXT}"));
    Ok(ram)
}

/// C ABI override entry point matching `void FUN_1457f5750(void)`.
pub extern "system" fn override_entry() {
    let mut alloc = crate::overrides::memory::global_allocator();
    let _ = initialize_with(&mut alloc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::{read_c_bytes, read_unaligned_at};

    #[test]
    fn fills_heightmap_streaming_descriptor() {
        let mut alloc = OverrideAllocator::new();
        let ram = initialize_with(&mut alloc).unwrap();
        // SAFETY: `ram` owns 0xa0 valid bytes.
        unsafe {
            let ptr = ram as *const u8;
            assert_eq!(read_unaligned_at::<u8>(ptr, 0x08), Some(1));
            assert_eq!(read_c_bytes(ptr.add(0x28), 0x58), STREAM_PATH.as_bytes());
            assert_eq!(read_c_bytes(ptr.add(0x80), 0x10), STREAM_EXT.as_bytes());
        }
        alloc.release_all();
    }
}
