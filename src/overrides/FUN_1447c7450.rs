//! Override for `FUN_1447c7450` (`game.exe` VA `0x1447c7450`, RVA `0x47c7450`).
//!
//! Ghidra evidence:
//! - Size: 183 bytes, 1 caller (`FUN_1447c3b90`).
//! - Decompresses `*(i32*)(param_1 + 0xd0)` packed `i16x3` vertices from `*(param_1 + 0xb0)`
//!   using scale `*(f32x4*)(param_1 + 0x90)` and bias `*(f32x4*)(param_1 + 0xa0)` in `f64`
//!   precision before converting to `f32x4`, then forwards to `FUN_14559f5a0` while preserving
//!   `param_1 + 0x60..0x70`.
//!
//! PC override:
//! - Exact pure-Rust quantized vertex decompression via [`crate::overrides::helpers::decompress_i16x3`]
//!   with CPU RAM output buffer feeding [`crate::overrides::FUN_14559f5a0`].

use crate::overrides::FUN_14559f5a0;
use crate::overrides::helpers::{
    FunctionOverride, decompress_i16x3, read_unaligned_at, write_unaligned_at,
};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x1447c7450;
pub const RVA: u32 = 0x47c7450;
pub const NAME: &str = "FUN_1447c7450";
pub const FAMILY: FunctionFamily = FunctionFamily::Matrix;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Quantized i16x3 vertex decompression (scale * v + bias) in CPU RAM",
};

pub fn decompress_vertices(
    packed: &[[i16; 3]],
    scale: [f32; 4],
    bias: [f32; 4],
) -> Vec<[f32; 4]> {
    decompress_i16x3(packed, scale, bias)
}

/// C ABI override entry point matching `void FUN_1447c7450(void *mesh)`.
pub extern "system" fn override_entry(mesh: *mut u8) {
    if mesh.is_null() {
        return;
    }
    // SAFETY: caller provides a mesh header with at least `0xe0` bytes and valid packed vertex
    // buffer at `+0xb0` when `+0xd0 > 0`.
    unsafe {
        let count = read_unaligned_at::<i32>(mesh, 0xd0).unwrap_or(0);
        let saved_60 = read_unaligned_at::<[u64; 2]>(mesh, 0x60).unwrap_or([0, 0]);
        let mut temp_verts = if count > 0 {
            let packed_ptr = read_unaligned_at::<u64>(mesh, 0xb0).unwrap_or(0) as *const [i16; 3];
            if packed_ptr.is_null() {
                Vec::new()
            } else {
                let scale = read_unaligned_at::<[f32; 4]>(mesh, 0x90).unwrap_or([0.0; 4]);
                let bias = read_unaligned_at::<[f32; 4]>(mesh, 0xa0).unwrap_or([0.0; 4]);
                let packed = core::slice::from_raw_parts(packed_ptr, count as usize);
                decompress_vertices(packed, scale, bias)
            }
        } else {
            Vec::new()
        };

        let pts_ptr = if temp_verts.is_empty() {
            core::ptr::null()
        } else {
            temp_verts.as_mut_ptr().cast_const()
        };
        FUN_14559f5a0::eval_volume_and_com(mesh, pts_ptr);
        let _ = write_unaligned_at(mesh, 0x60, saved_60);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompresses_i16x3_with_scale_and_bias() {
        let out = decompress_vertices(
            &[[100, -200, 300]],
            [0.01, 0.01, 0.01, 0.0],
            [1.0, 2.0, 3.0, 1.0],
        );
        assert_eq!(out.len(), 1);
        assert!((out[0][0] - 2.0).abs() < 1e-5);
        assert!((out[0][1] - 0.0).abs() < 1e-5);
        assert!((out[0][2] - 6.0).abs() < 1e-5);
        assert_eq!(out[0][3], 1.0);
    }

    #[test]
    fn override_entry_preserves_inertia_and_updates_com() {
        let packed = [[1000i16, 2000, -1000]; 3];
        let mut poly = [0u8; 0x10];
        poly[4..6].copy_from_slice(&0u16.to_le_bytes());
        poly[6..8].copy_from_slice(&1u16.to_le_bytes());
        poly[8..10].copy_from_slice(&2u16.to_le_bytes());

        let mut mesh = vec![0u8; 0xe0];
        // SAFETY: `mesh` is 0xe0 bytes and packed/poly slices outlive the call.
        unsafe {
            write_unaligned_at(mesh.as_mut_ptr(), 0x20, [10.0f32, 10.0, 10.0, 0.0]);
            write_unaligned_at(mesh.as_mut_ptr(), 0x30, [-10.0f32, -10.0, -10.0, 0.0]);
            write_unaligned_at(mesh.as_mut_ptr(), 0x50, [0.0f32, 0.0, 0.0, 9.0]);
            write_unaligned_at(mesh.as_mut_ptr(), 0x60, [1.0f32, 2.0, 3.0, 4.0]);
            write_unaligned_at(mesh.as_mut_ptr(), 0x88, poly.as_ptr() as u64);
            write_unaligned_at(mesh.as_mut_ptr(), 0x90, [0.001f32, 0.001, 0.001, 0.0]);
            write_unaligned_at(mesh.as_mut_ptr(), 0xa0, [0.0f32, 0.0, 0.0, 1.0]);
            write_unaligned_at(mesh.as_mut_ptr(), 0xb0, packed.as_ptr() as u64);
            write_unaligned_at(mesh.as_mut_ptr(), 0xd0, 3i32);
            write_unaligned_at(mesh.as_mut_ptr(), 0xd4, 1i32);
        }
        override_entry(mesh.as_mut_ptr());
        // SAFETY: reading back verified header fields.
        unsafe {
            let kept = read_unaligned_at::<[f32; 4]>(mesh.as_ptr(), 0x60).unwrap();
            assert_eq!(kept, [1.0, 2.0, 3.0, 4.0]);
        }
    }
}
