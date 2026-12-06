//! Override for `FUN_141d40f90` (`game.exe` VA `0x141d40f90`, RVA `0x1d40f90`).
//!
//! Ghidra evidence:
//! - Size: 502 bytes, 19 callers (`FUN_145af6ba0`, `FUN_141d1d310`, `FUN_1432860d0`, `FUN_1457010f0`, etc.).
//! - Exact Win64 C signature:
//!   `longlong * FUN_141d40f90(longlong *block, u32 kind, u32 width, u32 height, u8 dim,
//!                             u64 init_desc, u8 fmt_a, u8 fmt_b, u8 usage, u32 flags)`
//! - Releases prior slots via `FUN_14236ed60`, encodes flags (`flags | 0x88`) and dimensions,
//!   allocates backing resource (`FUN_141adc2c0`), and populates up to 3 GPU resource views at
//!   `block[0xb..=0xd]` (`+0x58..+0x70`) from `block[0..=2]`.
//!
//! PC override:
//! - Releases existing view/resource slots on `block`, allocates VRAM backing paired with RAM
//!   staging/descriptor metadata, warms DXBC shaders through `victory_gpu::shader_cache` if an
//!   inline DXBC container is referenced, populates `block[0..=2]` and `block[0xb..=0xd]`, and
//!   returns `block`.

use crate::overrides::FUN_14236ed60;
use crate::overrides::helpers::{
    FunctionOverride, alloc_shader_binding_block, copy_mem, read_unaligned_at,
    warm_shader_container, write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x141d40f90;
pub const RVA: u32 = 0x1d40f90;
pub const NAME: &str = "FUN_141d40f90";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "10-arg GPU resource/view binding builder populating 0x78B descriptor and VRAM views",
};

pub fn initialize_binding(
    alloc: &mut OverrideAllocator,
    vram_bytes: usize,
) -> Result<(usize, Option<usize>), AllocError> {
    alloc_shader_binding_block(alloc, vram_bytes, VA, OwnerKind::Texture, "FUN_141d40f90_binding")
}

/// Populates a caller-supplied `0x78`-byte (`15 * u64`) descriptor block from the exact
/// 10-parameter `FUN_141d40f90` arguments.
///
/// # Safety
/// `block` must either be null or point to 15 writable `u64` slots (`0x78` bytes).
#[allow(clippy::too_many_arguments)]
pub unsafe fn bind_block(
    block: *mut u64,
    kind: u32,
    width: u32,
    height: u32,
    dim: u8,
    init_desc: *const u64,
    _fmt_a: u8,
    fmt_b: u8,
    usage: u8,
    flags: u32,
) -> *mut u64 {
    if block.is_null() {
        return block;
    }
    FUN_14236ed60::override_entry(block);

    let elem_bytes = (width.max(1) as usize).saturating_mul(height.max(1) as usize);
    let alloc_bytes = elem_bytes.clamp(16, 64 * 1024 * 1024);
    let mut alloc = crate::overrides::memory::global_allocator();
    let vram_owner = if kind == 2 || (usage & 2) != 0 {
        OwnerKind::ComputeDispatch
    } else {
        OwnerKind::Texture
    };
    let Ok(vram) = alloc.alloc_vram(
        alloc_bytes,
        256,
        0,
        u64::from(flags | 0x88),
        0,
        vram_owner,
        VA,
        "FUN_141d40f90_vram_view",
    ) else {
        return block;
    };

    // If `init_desc` points to `[src_ptr, byte_len]` with inline DXBC payload, warm the shader cache.
    if !init_desc.is_null() {
        // SAFETY: `init_desc` is non-null two-qword slice descriptor `[ptr, len]`.
        unsafe {
            let src_ptr = read_unaligned_at::<u64>(init_desc.cast::<u8>(), 0).unwrap_or(0) as *const u8;
            let src_len = read_unaligned_at::<u64>(init_desc.cast::<u8>(), 8).unwrap_or(0) as usize;
            if !src_ptr.is_null() && src_len >= 4 && src_len <= alloc_bytes {
                let first4 = core::slice::from_raw_parts(src_ptr, 4);
                if first4 == b"DXBC" {
                    let container = core::slice::from_raw_parts(src_ptr, src_len);
                    let _ = warm_shader_container(container, false);
                }
                if !cfg!(windows) {
                    let _ = copy_mem(vram as *mut u8, src_ptr, src_len);
                }
            }
        }
    } else if !cfg!(windows) {
        // SAFETY: Non-Windows host test backing is mapped in CPU address space.
        unsafe {
            let _ = zero_mem(vram as *mut u8, alloc_bytes);
        }
    }

    // Populate resource pointer (`block[0]`), metadata, and view handles (`block[0xb..=0xd]`).
    // SAFETY: Caller supplies writable `0x78`-byte descriptor (`15 * u64`).
    unsafe {
        let bptr = block.cast::<u8>();
        let _ = write_unaligned_at::<u64>(bptr, 0x00, vram as u64);
        let _ = write_unaligned_at::<u32>(bptr, 0x18, kind);
        let _ = write_unaligned_at::<u32>(bptr, 0x1c, width);
        let _ = write_unaligned_at::<u32>(bptr, 0x20, height);
        let _ = write_unaligned_at::<u8>(bptr, 0x24, dim);
        let _ = write_unaligned_at::<u8>(bptr, 0x25, fmt_b);
        let _ = write_unaligned_at::<u8>(bptr, 0x26, usage);
        let _ = write_unaligned_at::<u32>(bptr, 0x28, flags | 0x88);
        let _ = write_unaligned_at::<u64>(bptr, 0x58, vram as u64);
        let _ = write_unaligned_at::<u64>(bptr, 0x60, 0);
        let _ = write_unaligned_at::<u64>(bptr, 0x68, 0);
    }

    block
}

/// C ABI override entry point matching `FUN_141d40f90(block, kind, width, height, dim, init, fmt_a, fmt_b, usage, flags)`.
pub extern "system" fn override_entry(
    block: *mut u64,
    kind: u32,
    width: u32,
    height: u32,
    dim: u8,
    init_desc: *const u64,
    fmt_a: u8,
    fmt_b: u8,
    usage: u8,
    flags: u32,
) -> *mut u64 {
    // SAFETY: Forward validated Win64 arguments to `bind_block`.
    unsafe { bind_block(block, kind, width, height, dim, init_desc, fmt_a, fmt_b, usage, flags) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_vram_view_and_writes_descriptor_slots() {
        let mut block = [0u64; 15];
        let payload = [0xAAu8; 16];
        let init_desc = [payload.as_ptr() as u64, payload.len() as u64];
        let ret = override_entry(
            block.as_mut_ptr(),
            2,
            1,
            0x10,
            2,
            init_desc.as_ptr(),
            2,
            0x2d,
            0,
            0,
        );
        assert_eq!(ret, block.as_mut_ptr());
        assert_ne!(block[0], 0);
        assert_eq!(block[0], block[0xb]);
        assert_eq!(block[5] as u32, 0x88);
        FUN_14236ed60::override_entry(block.as_mut_ptr());
        assert_eq!(block[0], 0);
        assert_eq!(block[0xb], 0);
    }
}
