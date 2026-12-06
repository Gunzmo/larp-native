//! Override for `FUN_1447f71a0` (`game.exe` VA `0x1447f71a0`, RVA `0x47f71a0`).
//!
//! Ghidra evidence:
//! - Size: 745 bytes, 1 caller (`FUN_140491ec0`).
//! - Calls `FUN_14551a5f0` to recompute AABB `min` (`+0x30`) and `max` (`+0x20`), updates
//!   quantization center (`0.5 * (max + min)` at `+0xa0`) and scale (`(max - center) * 3.051851e-5`
//!   at `+0x90`), quantizes `verts_a` into `*(u64*)(param_1 + 0xb0)` (`i16x3`) and BVH child `+8`
//!   when `*(u8*)(param_1 + 0x10) == 4`, quantizes `verts_b` into `+0x78` / BVH child `+0x18`,
//!   and calls `FUN_14559f5a0` when `compute_mass != 0`.
//!
//! PC override:
//! - Pure CPU/RAM quantization, AABB recomputation, and mass update.

use crate::overrides::FUN_14559f5a0;
use crate::overrides::helpers::{FunctionOverride, read_unaligned_at, write_unaligned_at};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x1447f71a0;
pub const RVA: u32 = 0x47f71a0;
pub const NAME: &str = "FUN_1447f71a0";
pub const FAMILY: FunctionFamily = FunctionFamily::Matrix;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const INV_I16_MAX: f32 = 3.051851e-5; // 1.0 / 32767.0
const AABB_PAD: f32 = 0.001;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Hierarchical AABB, i16x3 vertex quantization, and mass/CoM evaluation in CPU RAM",
};

/// Recomputes AABB bounds matching `FUN_14551a5f0(obj, verts_a, verts_b)` and updates
/// `obj + 0x20` (`max`, keeping `+0x2c` margin) and `obj + 0x30..+0x3c` (`min`).
///
/// # Safety
/// Caller must ensure `obj` covers at least `0xe0` bytes and non-null vertex pointers cover `*(u32*)(obj + 0xd0)` elements.
pub unsafe fn update_aabb_bounds(
    obj: *mut u8,
    verts_a: *const [f32; 4],
    verts_b: *const [f32; 4],
) {
    if obj.is_null() {
        return;
    }
    // SAFETY: caller guarantees `obj` and non-null vertex slices are valid.
    unsafe {
        let margin = read_unaligned_at::<f32>(obj, 0x2c).unwrap_or(0.0);
        let count = read_unaligned_at::<i32>(obj, 0xd0).unwrap_or(0);
        if count <= 0 || (verts_a.is_null() && verts_b.is_null()) {
            let _ = write_unaligned_at(obj, 0x20, [margin; 4]);
            let _ = write_unaligned_at(obj, 0x30, [-margin, -margin, -margin]);
            return;
        }

        let mut max_v = [f32::NEG_INFINITY; 3];
        let mut min_v = [f32::INFINITY; 3];
        let n = count as usize;

        if !verts_a.is_null() {
            for i in 0..n {
                let p = verts_a.add(i).read_unaligned();
                for k in 0..3 {
                    max_v[k] = max_v[k].max(p[k]);
                    min_v[k] = min_v[k].min(p[k]);
                }
            }
        }
        if !verts_b.is_null() {
            let mut b_max = [f32::NEG_INFINITY; 3];
            let mut b_min = [f32::INFINITY; 3];
            for i in 0..n {
                let p = verts_b.add(i).read_unaligned();
                for k in 0..3 {
                    b_max[k] = b_max[k].max(p[k]);
                    b_min[k] = b_min[k].min(p[k]);
                }
            }
            for k in 0..3 {
                max_v[k] = max_v[k].max(b_max[k] + margin);
                min_v[k] = min_v[k].min(b_min[k] - margin);
            }
        }

        let old_w = read_unaligned_at::<f32>(obj, 0x2c).unwrap_or(margin);
        let _ = write_unaligned_at(
            obj,
            0x20,
            [max_v[0] + AABB_PAD, max_v[1] + AABB_PAD, max_v[2] + AABB_PAD, old_w],
        );
        let _ = write_unaligned_at(
            obj,
            0x30,
            [min_v[0] - AABB_PAD, min_v[1] - AABB_PAD, min_v[2] - AABB_PAD],
        );
    }
}

/// Quantizes `verts[0..count]` against `(center, scale)` into packed `[i16; 3]`.
#[inline]
unsafe fn quantize_points_into(
    verts: *const [f32; 4],
    count: usize,
    center: [f32; 4],
    scale: [f32; 4],
    dst_packed: *mut [i16; 3],
) {
    if verts.is_null() || dst_packed.is_null() || count == 0 {
        return;
    }
    let inv = [
        if scale[0].abs() > 1e-20 { 1.0 / scale[0] } else { 0.0 },
        if scale[1].abs() > 1e-20 { 1.0 / scale[1] } else { 0.0 },
        if scale[2].abs() > 1e-20 { 1.0 / scale[2] } else { 0.0 },
    ];
    // SAFETY: caller guarantees `verts` and `dst_packed` cover `count` elements.
    unsafe {
        for i in 0..count {
            let p = verts.add(i).read_unaligned();
            let q = [
                ((p[0] - center[0]) * inv[0] + 0.5).clamp(-32767.0, 32767.0) as i16,
                ((p[1] - center[1]) * inv[1] + 0.5).clamp(-32767.0, 32767.0) as i16,
                ((p[2] - center[2]) * inv[2] + 0.5).clamp(-32767.0, 32767.0) as i16,
            ];
            dst_packed.add(i).write_unaligned(q);
        }
    }
}

/// Core typed helper for `FUN_1447f71a0`.
///
/// # Safety
/// Caller guarantees `obj` and any non-null vertex/output buffers match `game.exe` geometry layout.
pub unsafe fn quantize_and_update_bounds(
    obj: *mut u8,
    verts_a: *const [f32; 4],
    verts_b: *const [f32; 4],
    _param_4: u32,
    compute_mass: u8,
    _param_6: u8,
) -> u32 {
    if obj.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees valid struct pointers in CPU RAM.
    unsafe {
        let kind = read_unaligned_at::<u8>(obj, 0x10).unwrap_or(0);
        let vert_count = read_unaligned_at::<u32>(obj, 0xd0).unwrap_or(0) as usize;
        update_aabb_bounds(obj, verts_a, verts_b);

        let aabb_max = read_unaligned_at::<[f32; 4]>(obj, 0x20).unwrap_or([0.0; 4]);
        let aabb_min = read_unaligned_at::<[f32; 4]>(obj, 0x30).unwrap_or([0.0; 4]);
        let center = [
            (aabb_max[0] + aabb_min[0]) * 0.5,
            (aabb_max[1] + aabb_min[1]) * 0.5,
            (aabb_max[2] + aabb_min[2]) * 0.5,
            (aabb_max[3] + aabb_min[3]) * 0.5,
        ];
        let scale = [
            (aabb_max[0] - center[0]) * INV_I16_MAX,
            (aabb_max[1] - center[1]) * INV_I16_MAX,
            (aabb_max[2] - center[2]) * INV_I16_MAX,
            (aabb_max[3] - center[3]) * INV_I16_MAX,
        ];
        let _ = write_unaligned_at(obj, 0xa0, center);
        let _ = write_unaligned_at(obj, 0x90, scale);

        let bvh_ptr = read_unaligned_at::<u64>(obj, 0xf8).unwrap_or(0) as *const u8;

        if !verts_a.is_null() && vert_count > 0 {
            let dst_a = read_unaligned_at::<u64>(obj, 0xb0).unwrap_or(0) as *mut [i16; 3];
            quantize_points_into(verts_a, vert_count, center, scale, dst_a);

            if kind == 4 && !bvh_ptr.is_null() {
                let child_a = read_unaligned_at::<u64>(bvh_ptr, 0x08).unwrap_or(0) as *mut [i16; 3];
                let qhdr = read_unaligned_at::<u64>(bvh_ptr, 0x28).unwrap_or(0) as *const u8;
                if !child_a.is_null() && !qhdr.is_null() {
                    let c_scale = read_unaligned_at::<[f32; 4]>(qhdr, 0x90).unwrap_or(scale);
                    let c_center = read_unaligned_at::<[f32; 4]>(qhdr, 0xa0).unwrap_or(center);
                    quantize_points_into(verts_a, vert_count, c_center, c_scale, child_a);
                }
            }
        }

        if !verts_b.is_null() && vert_count > 0 {
            let dst_b = read_unaligned_at::<u64>(obj, 0x78).unwrap_or(0) as *mut [i16; 3];
            quantize_points_into(verts_b, vert_count, center, scale, dst_b);

            if kind == 4 && !bvh_ptr.is_null() {
                let child_b = read_unaligned_at::<u64>(bvh_ptr, 0x18).unwrap_or(0) as *mut [i16; 3];
                let qhdr = read_unaligned_at::<u64>(bvh_ptr, 0x28).unwrap_or(0) as *const u8;
                if !child_b.is_null() && !qhdr.is_null() {
                    let c_scale = read_unaligned_at::<[f32; 4]>(qhdr, 0x90).unwrap_or(scale);
                    let c_center = read_unaligned_at::<[f32; 4]>(qhdr, 0xa0).unwrap_or(center);
                    quantize_points_into(verts_b, vert_count, c_center, c_scale, child_b);
                }
            }
        }

        if compute_mass != 0 && !verts_a.is_null() {
            FUN_14559f5a0::eval_volume_and_com(obj, verts_a);
        }
        u32::from(kind == 4 && !bvh_ptr.is_null() && (verts_a.is_null() || verts_b.is_null()))
    }
}

/// C ABI override entry point matching `uint32_t FUN_1447f71a0(...)`.
pub extern "system" fn override_entry(
    obj: *mut u8,
    verts_a: *const u8,
    verts_b: *const u8,
    param_4: u32,
    compute_mass: u8,
    param_6: u8,
) -> u32 {
    // SAFETY: caller guarantees valid CPU RAM geometry struct and vertex buffers.
    unsafe {
        quantize_and_update_bounds(obj, verts_a.cast(), verts_b.cast(), param_4, compute_mass, param_6)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::decompress_i16x3;

    #[test]
    fn updates_aabb_and_roundtrips_i16x3_quantization() {
        let verts: [[f32; 4]; 3] = [
            [-2.0, 0.0, 1.0, 1.0],
            [4.0, 2.0, -3.0, 1.0],
            [1.0, 6.0, 5.0, 1.0],
        ];
        let mut packed = [[0i16; 3]; 3];
        let mut obj = vec![0u8; 0x100];
        // SAFETY: `obj` is 0x100 bytes; buffers outlive call.
        unsafe {
            write_unaligned_at(obj.as_mut_ptr(), 0xb0, packed.as_mut_ptr() as u64);
            write_unaligned_at(obj.as_mut_ptr(), 0xd0, 3u32);
        }
        let ret = override_entry(obj.as_mut_ptr(), verts.as_ptr().cast(), core::ptr::null(), 0, 0, 0);
        assert_eq!(ret, 0);
        // SAFETY: reading back populated quantization header.
        let (center, scale) = unsafe {
            (
                read_unaligned_at::<[f32; 4]>(obj.as_ptr(), 0xa0).unwrap(),
                read_unaligned_at::<[f32; 4]>(obj.as_ptr(), 0x90).unwrap(),
            )
        };
        let restored = decompress_i16x3(&packed, scale, center);
        for i in 0..3 {
            for k in 0..3 {
                assert!((restored[i][k] - verts[i][k]).abs() < 0.01);
            }
        }
    }
}
