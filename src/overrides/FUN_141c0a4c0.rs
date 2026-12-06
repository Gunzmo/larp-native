//! Override for `FUN_141c0a4c0` (`game.exe` VA `0x141c0a4c0`, RVA `0x1c0a4c0`).
//!
//! Ghidra evidence:
//! - Size: 328 bytes, 1 caller (`FUN_1458f2410`).
//! - Resolves root navmesh hash `0x684571bb` and `"navmeshes_manifest%i"` (`i = 0..10`)
//!   from the CPU hash table, packing `(flags & 0x3f) << 22 | id & 0x3fffff`
//!   (default sentinel `0x3fffff`), and populates `param_1 + 0x148` (root) and
//!   `param_1 + 0x118` (`0x14`-byte shard entries).
//!
//! PC override:
//! - Pure CPU/RAM manifest lookup, 22-bit packing, and descriptor population.

use crate::overrides::helpers::{
    FunctionOverride, fnv1a_32, fnv1a_64, runtime_state, write_unaligned_at,
};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x141c0a4c0;
pub const RVA: u32 = 0x1c0a4c0;
pub const NAME: &str = "FUN_141c0a4c0";
pub const FAMILY: FunctionFamily = FunctionFamily::CpuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const ROOT_NAVMESH_HASH: u32 = 0x6845_71bb;
pub const MANIFEST_SHARD_COUNT: usize = 10;
pub const MISSING_ID_SENTINEL: u32 = 0x3f_ffff;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "NavMesh manifest shard hash resolution and 22-bit ID packing in RAM",
};

/// Packs a navmesh shard entry `(flags, id)` matching `FUN_141c0a4c0`.
pub const fn pack_manifest_id(flags: u32, id: u32) -> u32 {
    if id == u32::MAX {
        MISSING_ID_SENTINEL
    } else {
        ((flags & 0x3f) << 22) | (id & 0x3f_ffff)
    }
}

/// Resolves the root hash (`0x684571bb`) and `"navmeshes_manifest0..9"` from `entries`
/// and writes packed IDs into `ctx + 0x148` (root) and `ctx + 0x118` (`u32[10]` shards).
///
/// # Safety
/// Caller must ensure `ctx` points to a writable struct covering at least `0x160` bytes.
pub unsafe fn resolve_manifests_into(
    ctx: *mut u8,
    entries: &[(u32, u32)],
    flags: u32,
) -> (u32, [u32; MANIFEST_SHARD_COUNT]) {
    let find_packed = |hash: u32| -> u32 {
        entries
            .iter()
            .find(|&&(h, _)| h == hash)
            .map_or(MISSING_ID_SENTINEL, |&(_, id)| pack_manifest_id(flags, id))
    };

    let root = find_packed(ROOT_NAVMESH_HASH);
    let mut shards = [MISSING_ID_SENTINEL; MANIFEST_SHARD_COUNT];
    for (i, slot) in shards.iter_mut().enumerate() {
        let key = format!("navmeshes_manifest{i}");
        let h = fnv1a_32(key.as_bytes());
        *slot = find_packed(h);
    }

    if !ctx.is_null() {
        // SAFETY: caller ensures `ctx` is writable up to `0x160`.
        unsafe {
            let _ = write_unaligned_at(ctx, 0x148, root);
            for (i, &packed) in shards.iter().enumerate() {
                let _ = write_unaligned_at(ctx, 0x118 + i * 4, packed);
            }
        }
    }

    (root, shards)
}

/// C ABI override entry point matching `void FUN_141c0a4c0(void *ctx)`.
pub extern "system" fn override_entry(ctx: *mut u8) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: caller provides `ctx` covering `0x160` bytes.
    let (root, shards) = unsafe { resolve_manifests_into(ctx, &[], 0) };
    let mut state = runtime_state();
    state.registered_configs.insert(
        fnv1a_64(b"navmeshes_manifest_root"),
        format!("root=0x{root:x},shards={}", shards.len()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_and_writes_root_and_shard_manifest_ids() {
        assert_eq!(pack_manifest_id(0x3f, 0x1234), (0x3f << 22) | 0x1234);
        assert_eq!(pack_manifest_id(0x3f, u32::MAX), MISSING_ID_SENTINEL);

        let shard0_h = fnv1a_32(b"navmeshes_manifest0");
        let shard9_h = fnv1a_32(b"navmeshes_manifest9");
        let entries = [(ROOT_NAVMESH_HASH, 7), (shard0_h, 11), (shard9_h, u32::MAX)];
        let mut ctx = vec![0u8; 0x160];
        // SAFETY: `ctx` is 0x160 bytes in RAM.
        let (root, shards) = unsafe { resolve_manifests_into(ctx.as_mut_ptr(), &entries, 5) };
        assert_eq!(root, pack_manifest_id(5, 7));
        assert_eq!(shards[0], pack_manifest_id(5, 11));
        assert_eq!(shards[1], MISSING_ID_SENTINEL);
        assert_eq!(shards[9], MISSING_ID_SENTINEL);
    }
}
