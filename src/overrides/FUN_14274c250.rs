//! Override for `FUN_14274c250` (`game.exe` VA `0x14274c250`, RVA `0x274c250`).
//!
//! Ghidra evidence:
//! - Size: 1208 bytes, 2 callers (`FUN_14274bf50`, `FUN_14274e630`).
//! - Inspects downloaded texture payload (`ctx + 0x98`, size `ctx + 0xa0`):
//!   - Custom decoder (`ctx + 0x75 == 1`) -> `tag = 4`
//!   - `DDS ` (`0x20534444`) -> `tag = 2`
//!   - JPEG/compressed (`-0x2701` & `0xe0ff0000`) -> `tag = 1`
//!   - PNG (`0xa1a0a0d474e5089` + `IHDR`) -> `tag = 3`
//!   - Fallback (`len >= 16`) -> `tag = 5`
//! - Writes parsed format/dimensions (`ctx + 0xe0..+0xf4`) and allocates streaming buffers
//!   (`ctx + 0xa8` size `+0xb0`, optional `+0xb8` size `+0xc0`, and `+0xc8` size `+0xd0`).
//!
//! PC override:
//! - Parses the container header cleanly, fills `ctx + 4` and `ctx + 0xe0..+0xf4`, allocates
//!   explicit RAM/VRAM streaming buffers (`OwnerKind::Texture`), and returns `1` on success.

use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, copy_mem, read_unaligned_at, write_unaligned_at,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x14274c250;
pub const RVA: u32 = 0x274c250;
pub const NAME: &str = "FUN_14274c250";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Downloaded texture header parser and VRAM/RAM streaming buffer allocator",
};

pub fn acquire_streaming_block(
    alloc: &mut OverrideAllocator,
    bytes: usize,
) -> Result<(usize, usize), AllocError> {
    alloc_staged_vram_pair(
        alloc,
        bytes.max(4096),
        4096,
        OwnerKind::Texture,
        VA,
        "FUN_14274c250_tex",
    )
}

fn parse_jpeg_dimensions(src: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2usize;
    while i + 8 < src.len() {
        if src[i] != 0xff {
            i += 1;
            continue;
        }
        let marker = src[i + 1];
        if (0xc0..=0xc3).contains(&marker) {
            let h = u16::from_be_bytes([src[i + 5], src[i + 6]]) as u32;
            let w = u16::from_be_bytes([src[i + 7], src[i + 8]]) as u32;
            return Some((w.max(1), h.max(1)));
        }
        if marker == 0xd8 || marker == 0xd9 || marker == 0x00 {
            i += 2;
            continue;
        }
        let seg_len = u16::from_be_bytes([src[i + 2], src[i + 3]]) as usize;
        if seg_len < 2 {
            break;
        }
        i += 2 + seg_len;
    }
    None
}

/// C ABI override entry point matching `uint64_t FUN_14274c250(void *ctx)`.
pub extern "system" fn override_entry(ctx: *mut u8) -> u64 {
    if ctx.is_null() {
        return 0;
    }

    // SAFETY: Caller supplies a valid downloaded texture context (`>= 0x100` bytes).
    unsafe {
        let src_len = read_unaligned_at::<u32>(ctx, 0xa0).unwrap_or(0) as usize;
        if src_len < 4 {
            return 0;
        }
        let src_ptr = read_unaligned_at::<u64>(ctx, 0x98).unwrap_or(0) as *const u8;
        if src_ptr.is_null() {
            return 0;
        }
        let src = core::slice::from_raw_parts(src_ptr, src_len);

        let custom_mode = read_unaligned_at::<u8>(ctx, 0x75).unwrap_or(0) == 1;
        let magic32 = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
        let mut parsed = false;
        let mut extra_bytes = 0usize;
        let extra_flag = read_unaligned_at::<u8>(ctx, 0x74).unwrap_or(0);

        if custom_mode {
            let cb_addr = read_unaligned_at::<u64>(ctx, 0x78).unwrap_or(0);
            if cb_addr == 0 {
                return 0;
            }
            let cb: extern "system" fn(
                *const u8,
                u32,
                *mut u32,
                *mut u32,
                *mut u32,
                *mut u32,
            ) -> u8 = core::mem::transmute(cb_addr as usize);
            let mut fmt = 0u32;
            let mut w = 0u32;
            let mut h = 0u32;
            let mut m = 0u32;
            if cb(src_ptr, src_len as u32, &mut w, &mut h, &mut m, &mut fmt) == 0 {
                return 0;
            }
            let _ = write_unaligned_at::<u32>(ctx, 0xe0, fmt);
            let _ = write_unaligned_at::<u32>(ctx, 0xe4, w.max(1));
            let _ = write_unaligned_at::<u32>(ctx, 0xe8, h.max(1));
            let _ = write_unaligned_at::<u32>(ctx, 0xec, m.max(1));
            let _ = write_unaligned_at::<u32>(ctx, 0xf0, src_len as u32);
            let _ = write_unaligned_at::<u32>(ctx, 0xf4, 0);
            let _ = write_unaligned_at::<u32>(ctx, 0x04, 4);
            parsed = true;
        } else if magic32 == 0x2053_4444 && src_len >= 0x80 {
            let h = u32::from_le_bytes(src[0x0c..0x10].try_into().unwrap_or([1, 0, 0, 0])).max(1);
            let w = u32::from_le_bytes(src[0x10..0x14].try_into().unwrap_or([1, 0, 0, 0])).max(1);
            let m = u32::from_le_bytes(src[0x1c..0x20].try_into().unwrap_or([1, 0, 0, 0])).max(1);
            let fourcc = u32::from_le_bytes(src[0x54..0x58].try_into().unwrap_or([0; 4]));
            let (fmt, data_off) = if fourcc == u32::from_le_bytes(*b"DX10") && src_len >= 0x94 {
                let dxgi = u32::from_le_bytes(src[0x80..0x84].try_into().unwrap_or([0x1c, 0, 0, 0]));
                (dxgi, 0x94u32)
            } else {
                let fmt_guess = match &src[0x54..0x58] {
                    b"DXT1" => 0x47,
                    b"DXT3" => 0x4a,
                    b"DXT5" => 0x4d,
                    _ => 0x5b,
                };
                (fmt_guess, 0x80u32)
            };
            let _ = write_unaligned_at::<u32>(ctx, 0xe0, fmt);
            let _ = write_unaligned_at::<u32>(ctx, 0xe4, w);
            let _ = write_unaligned_at::<u32>(ctx, 0xe8, h);
            let _ = write_unaligned_at::<u32>(ctx, 0xec, m);
            let _ = write_unaligned_at::<u32>(ctx, 0xf0, (src_len as u32).saturating_sub(data_off));
            let _ = write_unaligned_at::<u32>(ctx, 0xf4, data_off);
            let _ = write_unaligned_at::<u32>(ctx, 0x04, 2);
            parsed = true;
        } else if (magic32 & 0xffff) == 0xd8ff && (magic32 & 0xe0ff_0000) == 0xe0ff_0000 {
            let Some((w, h)) = parse_jpeg_dimensions(src) else {
                return 0;
            };
            let div = read_unaligned_at::<u32>(ctx, 0x70).unwrap_or(1).max(1);
            let qw = (w / div).max(1);
            let qh = (h / div).max(1);
            let fmt = if extra_flag != 0 {
                extra_bytes = (qw as usize) << 4;
                0x48u32
            } else {
                0x5bu32
            };
            let _ = write_unaligned_at::<u32>(ctx, 0xe0, fmt);
            let _ = write_unaligned_at::<u32>(ctx, 0xe4, qw);
            let _ = write_unaligned_at::<u32>(ctx, 0xe8, qh);
            let _ = write_unaligned_at::<u32>(ctx, 0xec, 1);
            let _ = write_unaligned_at::<u32>(ctx, 0xf0, 0);
            let _ = write_unaligned_at::<u32>(ctx, 0xf4, 0);
            let _ = write_unaligned_at::<u32>(ctx, 0x04, 1);
            parsed = true;
        } else if src_len >= 0x18 {
            let sig64 = u64::from_le_bytes(src[0..8].try_into().unwrap_or([0; 8]));
            let ihdr = u32::from_le_bytes(src[0x0c..0x10].try_into().unwrap_or([0; 4]));
            if sig64 == 0x0a1a_0a0d_474e_5089 && ihdr == 0x5244_4849 {
                let w = u32::from_be_bytes(src[0x10..0x14].try_into().unwrap_or([1, 0, 0, 0])).max(1);
                let h = u32::from_be_bytes(src[0x14..0x18].try_into().unwrap_or([1, 0, 0, 0])).max(1);
                let _ = write_unaligned_at::<u32>(ctx, 0xe0, 0x5b);
                let _ = write_unaligned_at::<u32>(ctx, 0xe4, w);
                let _ = write_unaligned_at::<u32>(ctx, 0xe8, h);
                let _ = write_unaligned_at::<u32>(ctx, 0xec, 1);
                let _ = write_unaligned_at::<u32>(ctx, 0xf0, 0);
                let _ = write_unaligned_at::<u32>(ctx, 0xf4, 0);
                let _ = write_unaligned_at::<u32>(ctx, 0x04, 3);
                parsed = true;
            }
        }

        let fmt = read_unaligned_at::<u32>(ctx, 0xe0).unwrap_or(0);
        if !parsed || fmt == 0 {
            if src_len < 0x10 {
                return 0;
            }
            let _ = write_unaligned_at::<u32>(ctx, 0x04, 5);
            return 1;
        }

        let w = read_unaligned_at::<u32>(ctx, 0xe4).unwrap_or(1).max(1) as usize;
        let h = read_unaligned_at::<u32>(ctx, 0xe8).unwrap_or(1).max(1) as usize;
        let vram_need = w.saturating_mul(h).saturating_mul(4).max(src_len).clamp(4096, 64 * 1024 * 1024);
        let mut alloc = crate::overrides::memory::global_allocator();
        let Ok((ram_a, vram_a)) = acquire_streaming_block(&mut alloc, vram_need) else {
            return 0;
        };
        let copy_len = src_len.min(vram_need);
        let _ = copy_mem(ram_a as *mut u8, src_ptr, copy_len);
        let _ = alloc.stage_ram_to_vram(ram_a as *const u8, vram_a as *mut u8, copy_len);
        let _ = write_unaligned_at::<u64>(ctx, 0xa8, vram_a as u64);
        let _ = write_unaligned_at::<u32>(ctx, 0xb0, vram_need as u32);

        if extra_flag != 0
            && extra_bytes != 0
            && let Ok(extra_ram) = alloc.alloc_ram(
                extra_bytes,
                16,
                OwnerKind::CpuHeap,
                VA,
                "FUN_14274c250_extra_ram",
            )
        {
            let _ = write_unaligned_at::<u64>(ctx, 0xb8, extra_ram as u64);
            let _ = write_unaligned_at::<u32>(ctx, 0xc0, extra_bytes as u32);
        }

        let tag = read_unaligned_at::<u32>(ctx, 0x04).unwrap_or(0);
        if tag == 2 {
            let _ = write_unaligned_at::<u64>(ctx, 0xc8, 0);
            let _ = write_unaligned_at::<u32>(ctx, 0xd0, 0);
        } else {
            let decode_bytes = w.saturating_mul(h).saturating_mul(4).max(4096);
            if let Ok(scratch) = alloc.alloc_ram(
                decode_bytes,
                16,
                OwnerKind::CpuHeap,
                VA,
                "FUN_14274c250_scratch_ram",
            ) {
                let _ = write_unaligned_at::<u64>(ctx, 0xc8, scratch as u64);
                let _ = write_unaligned_at::<u32>(ctx, 0xd0, decode_bytes as u32);
            }
        }
    }

    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_png_header_and_populates_streaming_fields() {
        let mut png = [0u8; 32];
        png[0..8].copy_from_slice(&0x0a1a_0a0d_474e_5089u64.to_le_bytes());
        png[0x0c..0x10].copy_from_slice(b"IHDR");
        png[0x10..0x14].copy_from_slice(&256u32.to_be_bytes());
        png[0x14..0x18].copy_from_slice(&128u32.to_be_bytes());

        let mut ctx = [0u8; 0x100];
        // SAFETY: `ctx` owns 0x100 valid bytes.
        unsafe {
            let _ = write_unaligned_at::<u64>(ctx.as_mut_ptr(), 0x98, png.as_ptr() as u64);
            let _ = write_unaligned_at::<u32>(ctx.as_mut_ptr(), 0xa0, png.len() as u32);
            assert_eq!(override_entry(ctx.as_mut_ptr()), 1);
            assert_eq!(read_unaligned_at::<u32>(ctx.as_ptr(), 0x04), Some(3));
            assert_eq!(read_unaligned_at::<u32>(ctx.as_ptr(), 0xe4), Some(256));
            assert_eq!(read_unaligned_at::<u32>(ctx.as_ptr(), 0xe8), Some(128));
            assert_ne!(read_unaligned_at::<u64>(ctx.as_ptr(), 0xa8).unwrap_or(0), 0);
            assert_ne!(read_unaligned_at::<u64>(ctx.as_ptr(), 0xc8).unwrap_or(0), 0);
        }
    }
}
