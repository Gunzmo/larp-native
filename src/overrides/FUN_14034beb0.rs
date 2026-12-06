//! Override for `FUN_14034beb0` (`game.exe` VA `0x14034beb0`, RVA `0x34beb0`).
//!
//! Ghidra evidence:
//! - Size: 660 bytes, 0 direct callers (vtable/thunk target via `thunk_FUN_14034beb0`).
//! - Exact 10-arg Win64 C signature:
//!   `(u64 a1, const u8 *tex_desc, u32 a3, u32 a4, const u64 *init_desc, u32 flags, u8 a7,
//!     const u64 *border_color, const u32 *param_9, u8 *tex_obj) -> *mut u8`
//! - Validates `tex_desc`, allocates (`0x90` bytes) or reuses `tex_obj`, copies metadata
//!   (`FUN_140164db0`), places backing VRAM via `FUN_14193de10`, and when `(flags & 8) != 0`
//!   populates the `0x20`-byte SRV descriptor at `tex_obj + 0x28` with `bVar5 | bVar6`.
//!
//! PC override:
//! - Allocates/populates the `0x90`-byte texture object + optional `0x20`-byte SRV descriptor in
//!   CPU RAM and delegates backing storage to `FUN_14193de10::place_resource`.

use crate::overrides::FUN_14193de10::{self, TextureResourceAlloc};
use crate::overrides::helpers::{
    FunctionOverride, copy_mem, read_unaligned_at, write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x14034beb0;
pub const RVA: u32 = 0x34beb0;
pub const NAME: &str = "FUN_14034beb0";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "10-arg texture object & SRV descriptor builder in RAM with VRAM placement",
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextureDim {
    Tex1D = 0,
    Tex2D = 1,
    TexCube = 2,
    Tex3D = 3,
    Unknown = 4,
}

impl TextureDim {
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Tex1D,
            1 => Self::Tex2D,
            2 => Self::TexCube,
            3 => Self::Tex3D,
            _ => Self::Unknown,
        }
    }
}

/// Encodes the packed view byte (`bVar5 | bVar6`) observed in `FUN_14034beb0`.
pub const fn encode_view_type(
    dim: TextureDim,
    array_or_depth: u16,
    multisampled: bool,
    signed_flag: i8,
) -> u8 {
    match dim {
        TextureDim::Tex2D => {
            let base = if multisampled {
                if array_or_depth < 2 && signed_flag >= 0 {
                    0x50
                } else {
                    0x70
                }
            } else if array_or_depth < 2 && signed_flag >= 0 {
                0x40
            } else {
                0x60
            };
            base | 1
        }
        TextureDim::Tex1D => {
            if array_or_depth < 2 && signed_flag >= 0 {
                0x20
            } else {
                0x30
            }
        }
        TextureDim::TexCube => {
            let base = if array_or_depth < 7 && signed_flag >= 0 {
                0x80
            } else {
                0x90
            };
            base | 2
        }
        TextureDim::Tex3D => 0xa0 | 3,
        TextureDim::Unknown => 0x10 | 4,
    }
}

/// Allocates a RAM descriptor and VRAM texture resource for `FUN_14034beb0`.
pub fn create_texture_with_view(
    alloc: &mut OverrideAllocator,
    vram_bytes: usize,
    initial_data: Option<&[u8]>,
) -> Result<(usize, TextureResourceAlloc), AllocError> {
    let ram_desc = alloc.alloc_ram(0x90, 16, OwnerKind::CpuHeap, VA, "FUN_14034beb0_desc_ram")?;
    match FUN_14193de10::allocate_texture_resource(alloc, vram_bytes, 64, false, initial_data) {
        Ok(tex) => Ok((ram_desc, tex)),
        Err(err) => {
            let _ = alloc.free_ram(ram_desc);
            Err(err)
        }
    }
}

/// C ABI override entry point matching the 10-arg `FUN_14034beb0` signature.
pub extern "system" fn override_entry(
    a1: u64,
    tex_desc: *const u8,
    a3: u32,
    a4: u32,
    init_desc: *const u64,
    flags: u32,
    a7: u8,
    _border_color: *const u64,
    param_9: *const u32,
    mut tex_obj: *mut u8,
) -> *mut u8 {
    if tex_desc.is_null() {
        return core::ptr::null_mut();
    }

    let mut owned_obj = false;
    // SAFETY: Caller passes a valid `tex_desc` (`>= 0x10` bytes) and optional writable `tex_obj`.
    unsafe {
        if tex_obj.is_null() {
            let mut alloc = crate::overrides::memory::global_allocator();
            let Ok(addr) =
                alloc.alloc_ram(0x90, 16, OwnerKind::CpuHeap, VA, "FUN_14034beb0_obj_ram")
            else {
                return core::ptr::null_mut();
            };
            tex_obj = addr as *mut u8;
            let _ = zero_mem(tex_obj, 0x90);
            owned_obj = true;

            let tag = if param_9.is_null() {
                0
            } else {
                read_unaligned_at::<u32>(param_9.cast::<u8>(), 0).unwrap_or(0)
            };
            let _ = write_unaligned_at::<u32>(tex_obj, 0x48, tag);
            let _ = write_unaligned_at::<u64>(tex_obj, 0x00, a1);
            let _ = write_unaligned_at::<u32>(tex_obj, 0x04, a3);
        }

        let old_46 = read_unaligned_at::<u16>(tex_obj, 0x46).unwrap_or(1);
        let _ = copy_mem(tex_obj.add(0x38), tex_desc, 0x0e);
        let _ = write_unaligned_at::<u16>(tex_obj, 0x0e, flags as u16);
        let cur_10 = read_unaligned_at::<u16>(tex_obj, 0x10).unwrap_or(0);
        let _ = write_unaligned_at::<u16>(tex_obj, 0x10, (cur_10 & 0xfe00) | 0x0010);
        let _ = write_unaligned_at::<u16>(tex_obj, 0x4c, a4 as u16);
        let _ = write_unaligned_at::<u16>(tex_obj, 0x46, if owned_obj { 1 } else { old_46 });
        let cur_4f = read_unaligned_at::<u8>(tex_obj, 0x4f).unwrap_or(0);
        let _ = write_unaligned_at::<u8>(tex_obj, 0x4f, (cur_4f & 0xf0) | ((a7 >> 1) & 1));

        if FUN_14193de10::place_resource(tex_obj, init_desc) == 0 {
            if owned_obj {
                let mut alloc = crate::overrides::memory::global_allocator();
                let _ = alloc.free_ram(tex_obj as usize);
            }
            return core::ptr::null_mut();
        }

        if (flags & 8) != 0 {
            let mut srv_ptr = read_unaligned_at::<u64>(tex_obj, 0x28).unwrap_or(0) as *mut u8;
            if srv_ptr.is_null() {
                let mut alloc = crate::overrides::memory::global_allocator();
                if let Ok(addr) =
                    alloc.alloc_ram(0x20, 8, OwnerKind::CpuHeap, VA, "FUN_14034beb0_srv_ram")
                {
                    srv_ptr = addr as *mut u8;
                    let _ = zero_mem(srv_ptr, 0x20);
                    let _ = write_unaligned_at::<u64>(tex_obj, 0x28, addr as u64);
                }
            }
            if !srv_ptr.is_null() {
                let array_or_depth = read_unaligned_at::<u16>(tex_desc, 4).unwrap_or(1);
                let dim = read_unaligned_at::<u8>(tex_desc, 6).unwrap_or(1);
                let ms = read_unaligned_at::<u8>(tex_desc, 9).unwrap_or(0) != 0;
                let signed_flag = read_unaligned_at::<i8>(tex_desc, 0x0d).unwrap_or(0);
                let encoded =
                    encode_view_type(TextureDim::from_raw(dim), array_or_depth, ms, signed_flag);
                let gpu_res = read_unaligned_at::<u64>(tex_obj, 0x20).unwrap_or(0);
                let _ = write_unaligned_at::<u64>(srv_ptr, 0x08, tex_obj as u64);
                let _ = write_unaligned_at::<u8>(srv_ptr, 0x10, encoded);
                let _ = write_unaligned_at::<u32>(srv_ptr, 0x12, u32::MAX);
                let _ = write_unaligned_at::<u16>(srv_ptr, 0x16, u16::MAX);
                let _ = write_unaligned_at::<u64>(srv_ptr, 0x18, gpu_res);
            }
        }
    }

    tex_obj
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_texture_object_and_encoded_srv() {
        let mut tex_desc = [0u8; 0x10];
        // SAFETY: `tex_desc` owns 16 valid bytes.
        unsafe {
            let _ = write_unaligned_at::<u16>(tex_desc.as_mut_ptr(), 0, 128);
            let _ = write_unaligned_at::<u16>(tex_desc.as_mut_ptr(), 2, 128);
            let _ = write_unaligned_at::<u16>(tex_desc.as_mut_ptr(), 4, 6);
            let _ = write_unaligned_at::<u8>(tex_desc.as_mut_ptr(), 6, 2); // TexCube
            let _ = write_unaligned_at::<u8>(tex_desc.as_mut_ptr(), 7, 0x5b);
            let _ = write_unaligned_at::<u8>(tex_desc.as_mut_ptr(), 10, 1);
        }
        let obj = override_entry(
            0x1234,
            tex_desc.as_ptr(),
            1,
            2,
            core::ptr::null(),
            8,
            0,
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null_mut(),
        );
        assert!(!obj.is_null());
        // SAFETY: `obj` was allocated for 0x90 bytes.
        unsafe {
            assert_ne!(read_unaligned_at::<u64>(obj, 0x20).unwrap_or(0), 0);
            let srv = read_unaligned_at::<u64>(obj, 0x28).unwrap() as *const u8;
            assert!(!srv.is_null());
            assert_eq!(read_unaligned_at::<u8>(srv, 0x10), Some(0x82));
        }
    }
}
