//! Override for `FUN_14193de10` (`game.exe` VA `0x14193de10`, RVA `0x193de10`).
//!
//! Ghidra evidence:
//! - Size: 1472 bytes, 3 callers (`FUN_14131a270`, `FUN_14034beb0`, `FUN_140325090`).
//! - Allocates texture/buffer VRAM backing via `XMemVirtualAlloc(0, size, 0x20003000, 0x283, 0x2004)`
//!   or `FUN_142474690` (128-byte aligned GPU heap), stages initial bytes (`*param_2`) into
//!   the GPU buffer (`FUN_1416f7100`), translates CPU->GPU alias `(uVar9 - DAT_149e1dac0) + DAT_149e1dad0`,
//!   and creates the placed D3D12 resource (`*DAT_1475df048 + 0x428`).
//!
//! PC override:
//! - Allocates explicit VRAM for the texture/resource and explicit RAM staging when initial
//!   upload bytes exist (`init_desc[0]`), writing the placed pointer to `resource + 0x18` and
//!   `resource + 0x20` without Xbox UMA alias arithmetic.

use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, read_unaligned_at, write_unaligned_at,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator, align_up};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x14193de10;
pub const RVA: u32 = 0x193de10;
pub const NAME: &str = "FUN_14193de10";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Texture VRAM placement and explicit RAM-to-VRAM staging upload",
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextureResourceAlloc {
    pub vram_address: usize,
    pub ram_staging: Option<usize>,
    pub aligned_size: usize,
    pub alignment: usize,
}

/// Allocates VRAM for a texture resource and stages initial RAM bytes if provided.
pub fn allocate_texture_resource(
    alloc: &mut OverrideAllocator,
    byte_size: usize,
    alignment: usize,
    require_128_align: bool,
    initial_ram_data: Option<&[u8]>,
) -> Result<TextureResourceAlloc, AllocError> {
    if byte_size == 0 {
        return Err(AllocError::ZeroSize);
    }
    let align = if require_128_align {
        alignment.max(128)
    } else {
        alignment.max(64)
    };
    let aligned_size = if require_128_align {
        align_up(byte_size, 128).ok_or(AllocError::Overflow)?
    } else {
        byte_size
    };

    if let Some(src) = initial_ram_data {
        let copy_len = src.len().min(aligned_size);
        let (ram_staging, vram_address) = alloc_staged_vram_pair(
            alloc,
            aligned_size,
            align,
            OwnerKind::Texture,
            VA,
            "FUN_14193de10_texture_staged",
        )?;
        // SAFETY: `ram_staging` was allocated for `aligned_size` >= `copy_len` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), ram_staging as *mut u8, copy_len);
            alloc.stage_ram_to_vram(
                ram_staging as *const u8,
                vram_address as *mut u8,
                copy_len,
            )?;
        }
        Ok(TextureResourceAlloc {
            vram_address,
            ram_staging: Some(ram_staging),
            aligned_size,
            alignment: align,
        })
    } else {
        let vram_address = alloc.alloc_vram(
            aligned_size,
            align,
            0,
            0x283,
            0x2004,
            OwnerKind::Texture,
            VA,
            "FUN_14193de10_texture_vram",
        )?;
        Ok(TextureResourceAlloc {
            vram_address,
            ram_staging: None,
            aligned_size,
            alignment: align,
        })
    }
}

fn estimate_bytes_from_resource(resource: *const u8) -> usize {
    // SAFETY: Caller supplies readable `resource` (`>= 0x48` bytes).
    unsafe {
        let w = usize::from(read_unaligned_at::<u16>(resource, 0x38).unwrap_or(1).max(1));
        let h = usize::from(read_unaligned_at::<u16>(resource, 0x3a).unwrap_or(1).max(1));
        let d = usize::from(read_unaligned_at::<u16>(resource, 0x3c).unwrap_or(1).max(1));
        let fmt = read_unaligned_at::<u8>(resource, 0x3f).unwrap_or(0x5b);
        let mips = read_unaligned_at::<u8>(resource, 0x42).unwrap_or(1);
        let bpp = match fmt {
            0x47..=0x50 => 1usize,
            0x39..=0x42 => 2usize,
            _ => 4usize,
        };
        let raw = w.saturating_mul(h).saturating_mul(d).saturating_mul(bpp);
        let with_mips = if mips > 1 { raw.saturating_mul(4) / 3 } else { raw };
        with_mips.clamp(256, 256 * 1024 * 1024)
    }
}

/// Places VRAM resource backing and populates `resource + 0x18` / `resource + 0x20`.
///
/// # Safety
/// `resource` must point to a writable texture resource (`>= 0x50` bytes); `init_desc`, when
/// non-null, must point to at least 5 readable `u64` words.
pub unsafe fn place_resource(resource: *mut u8, init_desc: *const u64) -> u8 {
    if resource.is_null() {
        return 0;
    }

    // SAFETY: `resource` (and `init_desc` when non-null) are valid pointers from the caller.
    unsafe {
        let flags_10 = read_unaligned_at::<u16>(resource, 0x10).unwrap_or(0);
        let flags_45 = read_unaligned_at::<u8>(resource, 0x45).unwrap_or(0);

        let (src_ptr, preplaced, desc_bytes, direct_flag) = if init_desc.is_null() {
            (0u64, 0u64, 0u64, 0u32)
        } else {
            let iptr = init_desc.cast::<u8>();
            (
                read_unaligned_at::<u64>(iptr, 0x00).unwrap_or(0),
                read_unaligned_at::<u64>(iptr, 0x10).unwrap_or(0),
                read_unaligned_at::<u64>(iptr, 0x18).unwrap_or(0),
                read_unaligned_at::<u64>(iptr, 0x20).unwrap_or(0) as u32,
            )
        };

        let saved_18 = if preplaced != 0 && desc_bytes != 0 && (flags_10 & 0x10) != 0 {
            preplaced
        } else {
            0
        };
        let _ = write_unaligned_at::<u64>(resource, 0x18, saved_18);

        if direct_flag != 0 && preplaced != 0 {
            let _ = write_unaligned_at::<u64>(resource, 0x20, preplaced);
            return 1;
        }

        if preplaced != 0 && desc_bytes != 0 && src_ptr == 0 {
            let _ = write_unaligned_at::<u64>(resource, 0x18, preplaced);
            let _ = write_unaligned_at::<u64>(resource, 0x20, preplaced);
            return 1;
        }

        let requested = if desc_bytes > 0 {
            (desc_bytes as usize).clamp(64, 256 * 1024 * 1024)
        } else {
            estimate_bytes_from_resource(resource)
        };
        let require_128 = ((flags_10 >> 3) & 1) != 0 || (flags_45 & 4) != 0;

        let initial_slice = if src_ptr != 0 && desc_bytes > 0 {
            let len = (desc_bytes as usize).min(requested);
            Some(core::slice::from_raw_parts(src_ptr as *const u8, len))
        } else {
            None
        };

        let mut alloc = crate::overrides::memory::global_allocator();
        let Ok(placed) =
            allocate_texture_resource(&mut alloc, requested, 64, require_128, initial_slice)
        else {
            return 0;
        };

        let _ = write_unaligned_at::<u64>(resource, 0x18, placed.vram_address as u64);
        let _ = write_unaligned_at::<u64>(resource, 0x20, placed.vram_address as u64);
        let _ = write_unaligned_at::<u16>(resource, 0x10, flags_10 | 4);
        if read_unaligned_at::<u32>(resource, 0x08).unwrap_or(0) == 0 {
            let _ = write_unaligned_at::<u32>(
                resource,
                0x08,
                (placed.aligned_size >> 10).max(1) as u32,
            );
        }
    }

    1
}

/// C ABI override entry point matching `bool FUN_14193de10(void *resource, void *init_desc)`.
pub extern "system" fn override_entry(resource: *mut u8, init_desc: *const u64) -> u8 {
    // SAFETY: Caller forwards valid Win64 texture resource and optional init descriptor pointers.
    unsafe { place_resource(resource, init_desc) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stages_ram_data_into_separate_vram_allocation() {
        let mut alloc = OverrideAllocator::new();
        let payload = [0xAAu8; 200];
        let res = allocate_texture_resource(&mut alloc, 200, 64, true, Some(&payload)).unwrap();
        assert_eq!(res.aligned_size, 256);
        assert_eq!(res.alignment, 128);
        assert!(res.ram_staging.is_some());
        assert_ne!(res.ram_staging.unwrap(), res.vram_address);

        // SAFETY: `vram_address` is backed by at least 200 bytes.
        let vram_slice = unsafe { core::slice::from_raw_parts(res.vram_address as *const u8, 200) };
        assert_eq!(vram_slice, &payload);
        alloc.release_all();
    }

    #[test]
    fn places_resource_struct_from_init_descriptor() {
        let mut resource = [0u8; 0x50];
        let payload = [0x5Au8; 128];
        let init_desc: [u64; 5] = [payload.as_ptr() as u64, 0, 0, payload.len() as u64, 0];
        assert_eq!(override_entry(resource.as_mut_ptr(), init_desc.as_ptr()), 1);
        // SAFETY: `resource` holds populated placement pointers.
        unsafe {
            let vram = read_unaligned_at::<u64>(resource.as_ptr(), 0x20).unwrap();
            assert_ne!(vram, 0);
            assert_eq!(
                read_unaligned_at::<u64>(resource.as_ptr(), 0x18),
                Some(vram)
            );
            assert_eq!(
                core::slice::from_raw_parts(vram as *const u8, 128),
                &payload
            );
        }
    }
}
