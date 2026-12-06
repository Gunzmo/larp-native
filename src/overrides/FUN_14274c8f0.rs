//! Override for `FUN_14274c8f0` (`game.exe` VA `0x14274c8f0`, RVA `0x274c8f0`).
//!
//! Ghidra evidence:
//! - Size: 2348 bytes, 1 caller (`FUN_14274c890`).
//! - Handles texture decode tags `1..=4` populated by `FUN_14274c250` on `ctx`: checks `ctx + 0x104`
//!   cancellation byte, clears `*out_tex`, optionally invokes format callback (`ctx + 0x80` for
//!   tag `4`), and calls `thunk_FUN_14034beb0` to create the placed GPU texture and SRV.
//!
//! PC override:
//! - Extracts dimensions/format/buffers from `ctx`, delegates texture creation and SRV encoding
//!   to [`crate::overrides::FUN_14034beb0::override_entry`], stores `*out_tex`, and returns `1`/`0`.

use crate::overrides::FUN_14034beb0;
use crate::overrides::FUN_14193de10::TextureResourceAlloc;
use crate::overrides::helpers::{FunctionOverride, read_unaligned_at, write_unaligned_at};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::FunctionFamily;

pub const VA: u64 = 0x14274c8f0;
pub const RVA: u32 = 0x274c8f0;
pub const NAME: &str = "FUN_14274c8f0";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Streaming texture creation via FUN_14034beb0 VRAM/RAM placement",
};

pub fn create_streaming_texture(
    alloc: &mut OverrideAllocator,
    vram_bytes: usize,
    initial_data: Option<&[u8]>,
) -> Result<(usize, TextureResourceAlloc), AllocError> {
    FUN_14034beb0::create_texture_with_view(alloc, vram_bytes, initial_data)
}

/// C ABI override entry point matching `uint64_t FUN_14274c8f0(void *ctx, void **out_tex)`.
pub extern "system" fn override_entry(ctx: *mut u8, out_tex: *mut *mut u8) -> u64 {
    if ctx.is_null() || out_tex.is_null() {
        return 0;
    }

    // SAFETY: Caller supplies readable `ctx` (`>= 0x108` bytes) and writable `out_tex`.
    unsafe {
        *out_tex = core::ptr::null_mut();
        let kind = read_unaligned_at::<i32>(ctx, 0x04).unwrap_or(0);
        let cancelled = read_unaligned_at::<u8>(ctx, 0x104).unwrap_or(0);
        if !(1..=4).contains(&kind) || cancelled == 1 {
            return 0;
        }

        let src_ptr = read_unaligned_at::<u64>(ctx, 0x98).unwrap_or(0) as *const u8;
        let src_len = read_unaligned_at::<u32>(ctx, 0xa0).unwrap_or(0);
        let buf_a = read_unaligned_at::<u64>(ctx, 0xa8).unwrap_or(0);
        let size_a = read_unaligned_at::<u32>(ctx, 0xb0).unwrap_or(0);
        let scratch = read_unaligned_at::<u64>(ctx, 0xc8).unwrap_or(0);
        let scratch_len = read_unaligned_at::<u32>(ctx, 0xd0).unwrap_or(0);
        let fmt = read_unaligned_at::<u8>(ctx, 0xe0).unwrap_or(0x5b);
        let width = read_unaligned_at::<u32>(ctx, 0xe4).unwrap_or(1).max(1);
        let height = read_unaligned_at::<u32>(ctx, 0xe8).unwrap_or(1).max(1);
        let mips = read_unaligned_at::<u32>(ctx, 0xec).unwrap_or(1).clamp(1, 15) as u8;

        if buf_a == 0 || size_a == 0 {
            return 0;
        }
        if kind == 4 {
            let cb_addr = read_unaligned_at::<u64>(ctx, 0x80).unwrap_or(0);
            if cb_addr != 0 {
                let cb: extern "system" fn(u32, u32, *const u8, u32, u64, u32) -> u8 =
                    core::mem::transmute(cb_addr as usize);
                if cb(width, height, src_ptr, src_len, buf_a, size_a) == 0 {
                    return 0;
                }
            }
        } else if (kind == 1 || kind == 3) && (scratch == 0 || scratch_len == 0) {
            return 0;
        }

        let mut tex_desc = [0u8; 0x10];
        let _ = write_unaligned_at::<u16>(tex_desc.as_mut_ptr(), 0x00, width.min(u16::MAX as u32) as u16);
        let _ = write_unaligned_at::<u16>(tex_desc.as_mut_ptr(), 0x02, height.min(u16::MAX as u32) as u16);
        let _ = write_unaligned_at::<u16>(tex_desc.as_mut_ptr(), 0x04, 1);
        let _ = write_unaligned_at::<u8>(tex_desc.as_mut_ptr(), 0x06, 1); // 2D
        let _ = write_unaligned_at::<u8>(tex_desc.as_mut_ptr(), 0x07, fmt);
        let _ = write_unaligned_at::<u8>(tex_desc.as_mut_ptr(), 0x08, 0xff);
        let _ = write_unaligned_at::<u8>(tex_desc.as_mut_ptr(), 0x09, 0);
        let _ = write_unaligned_at::<u8>(tex_desc.as_mut_ptr(), 0x0a, mips);

        let init_desc: [u64; 5] = [0, 0, buf_a, u64::from(size_a), 0];
        let border = [0u64; 2];
        let tex_obj = FUN_14034beb0::override_entry(
            0,
            tex_desc.as_ptr(),
            1,
            2,
            init_desc.as_ptr(),
            8,
            0,
            border.as_ptr(),
            core::ptr::null(),
            core::ptr::null_mut(),
        );
        if tex_obj.is_null() {
            return 0;
        }
        *out_tex = tex_obj;
    }

    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::FUN_14274c250;

    #[test]
    fn builds_texture_object_from_parsed_stream_context() {
        let mut png = [0u8; 32];
        png[0..8].copy_from_slice(&0x0a1a_0a0d_474e_5089u64.to_le_bytes());
        png[0x0c..0x10].copy_from_slice(b"IHDR");
        png[0x10..0x14].copy_from_slice(&64u32.to_be_bytes());
        png[0x14..0x18].copy_from_slice(&64u32.to_be_bytes());

        let mut ctx = [0u8; 0x110];
        // SAFETY: `ctx` is 0x110 bytes.
        unsafe {
            let _ = write_unaligned_at::<u64>(ctx.as_mut_ptr(), 0x98, png.as_ptr() as u64);
            let _ = write_unaligned_at::<u32>(ctx.as_mut_ptr(), 0xa0, png.len() as u32);
            assert_eq!(FUN_14274c250::override_entry(ctx.as_mut_ptr()), 1);
            let mut out_tex: *mut u8 = core::ptr::null_mut();
            assert_eq!(override_entry(ctx.as_mut_ptr(), &mut out_tex), 1);
            assert!(!out_tex.is_null());
            assert_ne!(read_unaligned_at::<u64>(out_tex, 0x20).unwrap_or(0), 0);
        }
    }
}
