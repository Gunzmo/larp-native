//! Override for `FUN_140325090` (`game.exe` VA `0x140325090`, RVA `0x325090`).
//!
//! Ghidra evidence:
//! - Size: 468 bytes, 2 callers (`FUN_1451e4180`, `FUN_140325060`).
//! - Sets vtable, computes layer/cube multiplier (`u16` at `+0x3c` unless `dim == 3`), clamps mip
//!   level count (`param_1 + 0x42`) down to >= 1 until required texture size fits budget
//!   `(*(u16*)(param_1 + 0xc) & 0xfff) * *(u32*)(param_1 + 8)`, re-places resource via
//!   `FUN_14193de10`, updates `tex_obj + 0x28` SRV descriptor (`bVar9 | bVar7`), and registers
//!   view metadata.
//!
//! PC override:
//! - Recomputes clamped mip count, places VRAM texture storage via `FUN_14193de10::place_resource`,
//!   allocates/updates the `0x20`-byte SRV descriptor in CPU RAM with encoded view flags and GPU
//!   pointer, and returns `tex_obj`.

use crate::overrides::FUN_14034beb0::{TextureDim, encode_view_type};
use crate::overrides::FUN_14193de10::{self, TextureResourceAlloc};
use crate::overrides::helpers::{
    FunctionOverride, read_unaligned_at, write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x140325090;
pub const RVA: u32 = 0x325090;
pub const NAME: &str = "FUN_140325090";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Mip-clamped texture VRAM reallocation and SRV descriptor update",
};

/// Computes the clamped mip count matching the loop in `FUN_140325090`.
pub fn clamp_mip_levels(
    initial_mips: u8,
    budget_bytes: usize,
    mut level_size: impl FnMut(u8) -> usize,
) -> u8 {
    let mut mips = initial_mips;
    while mips >= 2 && budget_bytes < level_size(mips) {
        mips -= 1;
    }
    mips
}

pub fn rebind_texture(
    alloc: &mut OverrideAllocator,
    vram_bytes: usize,
) -> Result<TextureResourceAlloc, AllocError> {
    FUN_14193de10::allocate_texture_resource(alloc, vram_bytes, 64, false, None)
}

fn estimate_footprint(width: u16, height: u16, depth_or_slices: u16, mips: u8) -> usize {
    let w = usize::from(width.max(1));
    let h = usize::from(height.max(1));
    let slices = usize::from(depth_or_slices.max(1));
    let base = w.saturating_mul(h).saturating_mul(slices).saturating_mul(4);
    if mips > 1 {
        base.saturating_mul(4) / 3
    } else {
        base
    }
}

/// C ABI override entry point matching `void* FUN_140325090(void *tex_obj)`.
pub extern "system" fn override_entry(tex_obj: *mut u8) -> *mut u8 {
    if tex_obj.is_null() {
        return core::ptr::null_mut();
    }

    // SAFETY: Caller supplies a readable/writable game texture object (`>= 0x50` bytes).
    unsafe {
        let word_0c = read_unaligned_at::<u16>(tex_obj, 0x0c).unwrap_or(0);
        let unit_mul = read_unaligned_at::<u32>(tex_obj, 0x08).unwrap_or(0);
        let budget_bytes = usize::from(word_0c & 0x0fff).saturating_mul(unit_mul as usize);

        let width = read_unaligned_at::<u16>(tex_obj, 0x38).unwrap_or(1);
        let height = read_unaligned_at::<u16>(tex_obj, 0x3a).unwrap_or(1);
        let array_or_depth = read_unaligned_at::<u16>(tex_obj, 0x3c).unwrap_or(1);
        let dim = read_unaligned_at::<u8>(tex_obj, 0x3e).unwrap_or(1);
        let ms_flag = read_unaligned_at::<u8>(tex_obj, 0x41).unwrap_or(0) != 0;
        let initial_mips = read_unaligned_at::<u8>(tex_obj, 0x42).unwrap_or(1);
        let signed_flag = read_unaligned_at::<i8>(tex_obj, 0x45).unwrap_or(0);

        if budget_bytes > 0 && initial_mips >= 2 {
            let clamped = clamp_mip_levels(initial_mips, budget_bytes, |m| {
                estimate_footprint(width, height, array_or_depth, m)
            });
            let _ = write_unaligned_at::<u8>(tex_obj, 0x42, clamped);
        }

        let backing_ptr = read_unaligned_at::<u64>(tex_obj, 0x18).unwrap_or(0);
        let local_init: [u64; 5] = [0, 0, backing_ptr, budget_bytes as u64, 0];
        if FUN_14193de10::place_resource(tex_obj, local_init.as_ptr()) == 0 {
            return core::ptr::null_mut();
        }

        let mut srv_ptr = read_unaligned_at::<u64>(tex_obj, 0x28).unwrap_or(0) as *mut u8;
        if srv_ptr.is_null() {
            let mut alloc = crate::overrides::memory::global_allocator();
            if let Ok(addr) =
                alloc.alloc_ram(0x20, 8, OwnerKind::CpuHeap, VA, "FUN_140325090_srv_ram")
            {
                srv_ptr = addr as *mut u8;
                let _ = zero_mem(srv_ptr, 0x20);
                let _ = write_unaligned_at::<u64>(tex_obj, 0x28, addr as u64);
            }
        }

        if !srv_ptr.is_null() {
            let encoded = encode_view_type(
                TextureDim::from_raw(dim),
                array_or_depth,
                ms_flag,
                signed_flag,
            );
            let gpu_res = read_unaligned_at::<u64>(tex_obj, 0x20).unwrap_or(0);
            let _ = write_unaligned_at::<u64>(srv_ptr, 0x08, tex_obj as u64);
            let _ = write_unaligned_at::<u8>(srv_ptr, 0x10, encoded);
            let _ = write_unaligned_at::<u32>(srv_ptr, 0x12, u32::MAX);
            let _ = write_unaligned_at::<u16>(srv_ptr, 0x16, u16::MAX);
            let _ = write_unaligned_at::<u64>(srv_ptr, 0x18, gpu_res);
        }
    }

    tex_obj
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebinds_texture_clamps_mips_and_populates_srv() {
        let mut tex_obj = [0u8; 0x60];
        // SAFETY: `tex_obj` is valid for 0x60 bytes.
        unsafe {
            let _ = write_unaligned_at::<u32>(tex_obj.as_mut_ptr(), 0x08, 64);
            let _ = write_unaligned_at::<u16>(tex_obj.as_mut_ptr(), 0x0c, 16); // budget = 1024B
            let _ = write_unaligned_at::<u16>(tex_obj.as_mut_ptr(), 0x38, 64);
            let _ = write_unaligned_at::<u16>(tex_obj.as_mut_ptr(), 0x3a, 64);
            let _ = write_unaligned_at::<u16>(tex_obj.as_mut_ptr(), 0x3c, 1);
            let _ = write_unaligned_at::<u8>(tex_obj.as_mut_ptr(), 0x3e, 1);
            let _ = write_unaligned_at::<u8>(tex_obj.as_mut_ptr(), 0x42, 5);
        }
        let ret = override_entry(tex_obj.as_mut_ptr());
        assert_eq!(ret, tex_obj.as_mut_ptr());
        // SAFETY: `tex_obj` holds updated fields.
        unsafe {
            assert_eq!(read_unaligned_at::<u8>(tex_obj.as_ptr(), 0x42), Some(1));
            let srv = read_unaligned_at::<u64>(tex_obj.as_ptr(), 0x28).unwrap() as *const u8;
            assert!(!srv.is_null());
            assert_eq!(read_unaligned_at::<u8>(srv, 0x10), Some(0x41));
        }
    }
}
