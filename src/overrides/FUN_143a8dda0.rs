//! Override for `FUN_143a8dda0` (`game.exe` VA `0x143a8dda0`, RVA `0x3a8dda0`).
//!
//! Ghidra evidence:
//! - Size: 199 bytes, 1 caller (`FUN_14227b160`).
//! - Allocates `"NavMeshes"` descriptor (`0x150` bytes, tag `0x4f`, mode `6`) and runtime
//!   table (`0x120` bytes) via `FUN_144f97130` using counts from `*(lVar1 + 0x41c..0x424)`.
//!
//! PC override:
//! - Allocates both NavMeshes objects strictly in CPU RAM (`OwnerKind::CpuHeap`),
//!   populates tag/label metadata, and records them in runtime state.

use crate::overrides::helpers::{
    FunctionOverride, fnv1a_64, runtime_state, write_c_str, write_unaligned_at,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x143a8dda0;
pub const RVA: u32 = 0x3a8dda0;
pub const NAME: &str = "FUN_143a8dda0";
pub const FAMILY: FunctionFamily = FunctionFamily::CpuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::Ram;

pub const NAVMESH_LABEL: &str = "NavMeshes";
pub const NAVMESH_TAG: u32 = 0x4f;
pub const NAVMESH_DESC_BYTES: usize = 0x150;
pub const NAVMESH_RUNTIME_BYTES: usize = 0x120;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "NavMeshes descriptor (0x150B) and runtime table (0x120B) RAM allocation",
};

/// Allocates and initializes the NavMeshes descriptor and runtime block in CPU RAM.
pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<(usize, usize), AllocError> {
    let desc = alloc.alloc_ram(
        NAVMESH_DESC_BYTES,
        16,
        OwnerKind::CpuHeap,
        VA,
        "FUN_143a8dda0_navmeshes_desc",
    )?;
    let runtime = match alloc.alloc_ram(
        NAVMESH_RUNTIME_BYTES,
        16,
        OwnerKind::CpuHeap,
        VA,
        "FUN_143a8dda0_navmeshes_runtime",
    ) {
        Ok(ptr) => ptr,
        Err(err) => {
            let _ = alloc.free_ram(desc);
            return Err(err);
        }
    };

    // SAFETY: `desc` (`0x150` B) and `runtime` (`0x120` B) were just allocated in RAM.
    unsafe {
        let d_ptr = desc as *mut u8;
        let _ = write_unaligned_at(d_ptr, 0x08, NAVMESH_TAG);
        let _ = write_unaligned_at(d_ptr, 0x0c, 6u32);
        let _ = write_c_str(d_ptr.add(0x10), 32, NAVMESH_LABEL);
    }

    runtime_state().registered_configs.insert(
        fnv1a_64(NAVMESH_LABEL.as_bytes()),
        format!("{NAVMESH_LABEL}:desc=0x{desc:x},runtime=0x{runtime:x}"),
    );

    Ok((desc, runtime))
}

/// C ABI override entry point matching `void FUN_143a8dda0(void)`.
pub extern "system" fn override_entry() {
    let mut alloc = crate::overrides::memory::global_allocator();
    let _ = initialize_with(&mut alloc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::{read_c_bytes, read_unaligned_at};

    #[test]
    fn allocates_navmeshes_descriptor_and_runtime_exclusively_in_ram() {
        let mut alloc = OverrideAllocator::new();
        let (desc, runtime) = initialize_with(&mut alloc).unwrap();
        assert_eq!(alloc.stats().live_ram_bytes, NAVMESH_DESC_BYTES + NAVMESH_RUNTIME_BYTES);
        assert_eq!(alloc.stats().live_vram_bytes, 0);
        // SAFETY: `desc` holds initialized test fields.
        unsafe {
            assert_eq!(read_unaligned_at::<u32>(desc as *const u8, 0x08), Some(NAVMESH_TAG));
            assert_eq!(read_c_bytes((desc + 0x10) as *const u8, 32), NAVMESH_LABEL.as_bytes());
        }
        let _ = runtime;
        alloc.release_all();
    }
}
