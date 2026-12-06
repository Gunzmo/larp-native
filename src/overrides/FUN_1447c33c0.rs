//! Override for `FUN_1447c33c0` (`game.exe` VA `0x1447c33c0`, RVA `0x47c33c0`).
//!
//! Ghidra evidence:
//! - Size: 208 bytes, 0 direct callers (vtable entry).
//! - Calls `FUN_1447c3b90`, scans text stream (`param_2`) until `"verts:"`, `"bound:"`,
//!   `"matrix:"`, or `"position:"` token or EOF, then calls `FUN_1447c5a30(param_1)` which
//!   allocates a `0x70`-byte quantization header at `param_1 + 0x130` populated with
//!   `[min, max, center, 65534 / extent, extent / 65534]`.
//!
//! PC override:
//! - Pure CPU/RAM mesh/skeleton token scan delegating to [`crate::overrides::FUN_1447c3b90`]
//!   and populating the `0x70`-byte quantization block at `dst + 0x130`.

use crate::overrides::FUN_1447c3b90;
use crate::overrides::helpers::{FunctionOverride, read_unaligned_at, write_unaligned_at};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x1447c33c0;
pub const RVA: u32 = 0x47c33c0;
pub const NAME: &str = "FUN_1447c33c0";
pub const FAMILY: FunctionFamily = FunctionFamily::Matrix;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const STOP_TOKENS: [&str; 4] = ["verts:", "bound:", "matrix:", "position:"];
pub const QUANT_HEADER_BYTES: usize = 0x70;
const QUANT_MAX_U16: f32 = 65534.0;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Geometry section scanner and 0x70B quantization header builder",
};

pub fn is_section_header(line: &str) -> bool {
    let trimmed = line.trim_start();
    STOP_TOKENS.iter().any(|tok| trimmed.starts_with(tok))
}

/// Scans `text` line by line until one of `STOP_TOKENS` or EOF, returning the stopped line index.
pub fn scan_until_section(text: &str) -> Option<usize> {
    for (idx, line) in text.lines().enumerate() {
        if is_section_header(line) {
            return Some(idx);
        }
    }
    None
}

/// Allocates and initializes the `0x70`-byte quantization block at `dst + 0x130` (`FUN_1447c5a30`).
///
/// # Safety
/// Caller must ensure `dst` points to a writable geometry header covering at least `0x138` bytes.
pub unsafe fn populate_quant_header(
    dst: *mut u8,
    alloc: &mut OverrideAllocator,
) -> Result<usize, AllocError> {
    if dst.is_null() {
        return Err(AllocError::ZeroSize);
    }
    let hdr = alloc.alloc_ram(
        QUANT_HEADER_BYTES,
        16,
        OwnerKind::CpuHeap,
        VA,
        "FUN_1447c5a30_quant_hdr",
    )?;
    // SAFETY: `hdr` is `0x70` writable bytes and `dst` covers `0x20..0x40` and `0x130`.
    unsafe {
        core::ptr::write_bytes(hdr as *mut u8, 0, QUANT_HEADER_BYTES);
        let _ = write_unaligned_at(dst, 0x130, hdr as u64);

        let aabb_max = read_unaligned_at::<[f32; 4]>(dst, 0x20).unwrap_or([0.0; 4]);
        let aabb_min = read_unaligned_at::<[f32; 4]>(dst, 0x30).unwrap_or([0.0; 4]);
        let extent = [
            aabb_max[0] - aabb_min[0],
            aabb_max[1] - aabb_min[1],
            aabb_max[2] - aabb_min[2],
            aabb_max[3] - aabb_min[3],
        ];
        let center = [
            (aabb_max[0] + aabb_min[0]) * 0.5,
            (aabb_max[1] + aabb_min[1]) * 0.5,
            (aabb_max[2] + aabb_min[2]) * 0.5,
            (aabb_max[3] + aabb_min[3]) * 0.5,
        ];
        let mut rcp = [0.0f32; 4];
        let mut step = [0.0f32; 4];
        for k in 0..4 {
            rcp[k] = if extent[k].abs() > 1e-20 {
                QUANT_MAX_U16 / extent[k]
            } else {
                0.0
            };
            step[k] = extent[k] / QUANT_MAX_U16;
        }
        let q = hdr as *mut [f32; 4];
        q.add(0).write_unaligned(aabb_min);
        q.add(1).write_unaligned(aabb_max);
        q.add(2).write_unaligned(center);
        q.add(3).write_unaligned(rcp);
        q.add(4).write_unaligned(step);
    }
    Ok(hdr)
}

/// C ABI override entry point matching `uint32_t FUN_1447c33c0(void *dst, void *stream)`.
pub extern "system" fn override_entry(dst: *mut u8, stream: *mut u8) -> u32 {
    if dst.is_null() {
        return 0;
    }
    let ok = FUN_1447c3b90::override_entry(dst, stream) as u32;
    if (ok & 0xff) != 0 {
        let mut alloc = crate::overrides::memory::global_allocator();
        let _ = unsafe { populate_quant_header(dst, &mut alloc) };
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_stop_tokens_and_populates_quant_header() {
        let sample = "numverts: 3\nfoo bar\nbound: 1\n";
        assert_eq!(scan_until_section(sample), Some(2));
        assert!(is_section_header("  verts: 4"));
        assert!(!is_section_header("tri 0 1 2"));

        let mut alloc = OverrideAllocator::new();
        let mut dst = vec![0u8; 0x150];
        // SAFETY: `dst` covers `0x20..0x40` and `0x130..0x138`.
        unsafe {
            write_unaligned_at(dst.as_mut_ptr(), 0x20, [10.0f32, 20.0, 30.0, 0.0]);
            write_unaligned_at(dst.as_mut_ptr(), 0x30, [-10.0f32, 0.0, -30.0, 0.0]);
            let hdr = populate_quant_header(dst.as_mut_ptr(), &mut alloc).unwrap();
            let q = hdr as *const [f32; 4];
            assert_eq!(q.add(2).read_unaligned(), [0.0, 10.0, 0.0, 0.0]);
        }
        alloc.release_all();
    }
}
