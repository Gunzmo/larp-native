//! Override for `FUN_14559f5a0` (`game.exe` VA `0x14559f5a0`, RVA `0x559f5a0`).
//!
//! Ghidra evidence:
//! - Size: 972 bytes, 3 callers (`FUN_1447c7450`, `FUN_1447d2e80`, `FUN_1447f71a0`).
//! - Integrates signed triangle/tetrahedron volume and area- or volume-weighted center of mass
//!   across `*(i32*)(param_1 + 0xd4)` triangles from `*(u64*)(param_1 + 0x88)`, writes
//!   signed volume into `*(f32*)(param_1 + 0x6c)` preserving `xyz`, clamps/validates CoM
//!   against AABB `(+0x20, +0x30)`, and stores CoM xyz into `param_1 + 0x50` (`FUN_144ee47b0`).
//!
//! PC override:
//! - Pure CPU/RAM AABB, area/volume, and center-of-mass evaluation.

use crate::overrides::helpers::{FunctionOverride, read_unaligned_at, write_unaligned_at};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x14559f5a0;
pub const RVA: u32 = 0x559f5a0;
pub const NAME: &str = "FUN_14559f5a0";
pub const FAMILY: FunctionFamily = FunctionFamily::Matrix;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

const POLY_STRIDE: usize = 0x10;
const MIN_AREA_SQ: f32 = f32::from_bits(0x0080_0000);

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "CPU-side AABB, signed volume, and center-of-mass integration over mesh triangles",
};

/// Computes `(min_xyz, max_xyz)` over `points`.
pub fn compute_aabb(points: &[[f32; 3]]) -> Option<([f32; 3], [f32; 3])> {
    let first = *points.first()?;
    let (mut min, mut max) = (first, first);
    for &p in &points[1..] {
        for i in 0..3 {
            min[i] = min[i].min(p[i]);
            max[i] = max[i].max(p[i]);
        }
    }
    Some((min, max))
}

#[inline]
pub(crate) fn cross3(a: [f32; 3], b: [f32; 3]) -> [f32; 3] {
    [
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    ]
}

#[inline]
pub(crate) fn dot3(a: [f32; 3], b: [f32; 3]) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

#[inline]
pub(crate) fn sub3(a: [f32; 3], b: [f32; 3]) -> [f32; 3] {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}

#[inline]
pub(crate) fn clamp_or_midpoint_com(com: [f32; 3], max: [f32; 4], min: [f32; 4]) -> [f32; 3] {
    let all_finite = com.iter().all(|v| v.is_finite());
    let mut out = [0.0f32; 3];
    for k in 0..3 {
        let mid = (max[k] + min[k]) * 0.5;
        if !all_finite || com[k] < min[k] || com[k] > max[k] {
            out[k] = mid;
        } else {
            out[k] = com[k];
        }
    }
    out
}

/// Evaluates mesh volume and center of mass on CPU RAM struct `obj` using vertex array `pts`.
///
/// # Safety
/// Caller must guarantee `obj` points to at least `0xe0` readable/writable bytes and `pts` covers
/// all vertex indices referenced by `*(obj + 0x88)` (`0..*(i32*)(obj + 0xd4)`).
pub unsafe fn eval_volume_and_com(obj: *mut u8, pts: *const [f32; 4]) {
    if obj.is_null() {
        return;
    }
    // SAFETY: caller guarantees `obj` covers geometry header fields.
    unsafe {
        let poly_count = read_unaligned_at::<i32>(obj, 0xd4).unwrap_or(0);
        let surface_flag = read_unaligned_at::<u8>(obj, 0xd9).unwrap_or(0);
        let polys_ptr = read_unaligned_at::<u64>(obj, 0x88).unwrap_or(0) as *const u8;

        let mut com_num = [0.0f32; 3];
        let mut total_weight = 0.0f32;
        let mut vol6_sum = 0.0f32;

        if poly_count > 0 && !polys_ptr.is_null() && !pts.is_null() {
            for idx in 0..(poly_count as usize) {
                let poly = polys_ptr.add(idx * POLY_STRIDE);
                let i0 = read_unaligned_at::<u16>(poly, 4).unwrap_or(0) as usize;
                let i1 = read_unaligned_at::<u16>(poly, 6).unwrap_or(0) as usize;
                let i2 = read_unaligned_at::<u16>(poly, 8).unwrap_or(0) as usize;

                let v0 = pts.add(i0).read_unaligned();
                let v1 = pts.add(i1).read_unaligned();
                let v2 = pts.add(i2).read_unaligned();
                let p0 = [v0[0], v0[1], v0[2]];
                let p1 = [v1[0], v1[1], v1[2]];
                let p2 = [v2[0], v2[1], v2[2]];

                // Matches `vsubps(v0, v1)` and `vsubps(v2, v1)` cross order `(v2 - v1) x (v0 - v1)`.
                let e0 = sub3(p0, p1);
                let e2 = sub3(p2, p1);
                let n = cross3(e2, e0);
                let signed_vol6 = dot3(n, p0);
                vol6_sum += signed_vol6;

                if surface_flag == 0 {
                    let len_sq = dot3(n, n);
                    let area = if len_sq >= MIN_AREA_SQ {
                        0.5 * len_sq.sqrt()
                    } else {
                        0.0
                    };
                    let centroid_w = area * (1.0f32 / 3.0);
                    for k in 0..3 {
                        com_num[k] += centroid_w * (p0[k] + p1[k] + p2[k]);
                    }
                    total_weight += area;
                } else {
                    let centroid_w = signed_vol6 * 0.25;
                    for k in 0..3 {
                        com_num[k] += centroid_w * (p0[k] + p1[k] + p2[k]);
                    }
                    total_weight += signed_vol6;
                }
            }
        }

        let volume = vol6_sum / 6.0;
        let existing_60 = read_unaligned_at::<[f32; 4]>(obj, 0x60).unwrap_or([0.0; 4]);
        let _ = write_unaligned_at(
            obj,
            0x60,
            [existing_60[0], existing_60[1], existing_60[2], volume],
        );

        let aabb_max = read_unaligned_at::<[f32; 4]>(obj, 0x20).unwrap_or([0.0; 4]);
        let aabb_min = read_unaligned_at::<[f32; 4]>(obj, 0x30).unwrap_or([0.0; 4]);
        let inv_w = if total_weight != 0.0 {
            1.0 / total_weight
        } else {
            f32::INFINITY
        };
        let raw_com = [com_num[0] * inv_w, com_num[1] * inv_w, com_num[2] * inv_w];
        let clamped = clamp_or_midpoint_com(raw_com, aabb_max, aabb_min);
        let existing_50 = read_unaligned_at::<[f32; 4]>(obj, 0x50).unwrap_or([0.0; 4]);
        let _ = write_unaligned_at(obj, 0x50, [clamped[0], clamped[1], clamped[2], existing_50[3]]);
    }
}

/// C ABI override entry point matching `void FUN_14559f5a0(void *obj, void *pts)`.
pub extern "system" fn override_entry(obj: *mut u8, pts: *const u8) {
    // SAFETY: caller provides valid geometry header `obj` and aligned/unaligned vec4 buffer `pts`.
    unsafe { eval_volume_and_com(obj, pts.cast()) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(16))]
    struct TestPoly {
        _pad: [u8; 4],
        i0: u16,
        i1: u16,
        i2: u16,
        _tail: [u8; 6],
    }

    #[test]
    fn integrates_cube_volume_and_center_of_mass() {
        // Unit cube [0,1]^3 centered at (0.5, 0.5, 0.5) using inward-consistent CW/CCW tris
        // Matching game's `(v2 - v1) x (v0 - v1) . v0` convention.
        let verts: [[f32; 4]; 8] = [
            [0.0, 0.0, 0.0, 1.0],
            [1.0, 0.0, 0.0, 1.0],
            [1.0, 1.0, 0.0, 1.0],
            [0.0, 1.0, 0.0, 1.0],
            [0.0, 0.0, 1.0, 1.0],
            [1.0, 0.0, 1.0, 1.0],
            [1.0, 1.0, 1.0, 1.0],
            [0.0, 1.0, 1.0, 1.0],
        ];
        // Reverse outward winding so `(v2 - v1) x (v0 - v1)` points outward (positive volume).
        let tris = [
            (0u16, 2u16, 1u16), (0, 3, 2),
            (4, 5, 6), (4, 6, 7),
            (0, 1, 5), (0, 5, 4),
            (3, 6, 2), (3, 7, 6),
            (0, 7, 3), (0, 4, 7),
            (1, 2, 6), (1, 6, 5),
        ];
        let polys: Vec<TestPoly> = tris
            .iter()
            .map(|&(a, b, c)| TestPoly {
                _pad: [0; 4],
                i0: a,
                i1: b,
                i2: c,
                _tail: [0; 6],
            })
            .collect();

        let mut obj = vec![0u8; 0xf0];
        // SAFETY: `obj` is 0xf0 bytes; offsets are within bounds.
        unsafe {
            write_unaligned_at(obj.as_mut_ptr(), 0x20, [1.0f32, 1.0, 1.0, 0.0]);
            write_unaligned_at(obj.as_mut_ptr(), 0x30, [0.0f32, 0.0, 0.0, 0.0]);
            write_unaligned_at(obj.as_mut_ptr(), 0x50, [0.0f32, 0.0, 0.0, 42.0]);
            write_unaligned_at(obj.as_mut_ptr(), 0x60, [7.0f32, 8.0, 9.0, 0.0]);
            write_unaligned_at(obj.as_mut_ptr(), 0x88, polys.as_ptr() as u64);
            write_unaligned_at(obj.as_mut_ptr(), 0xd4, polys.len() as i32);
            write_unaligned_at(obj.as_mut_ptr(), 0xd9, 1u8);
        }
        override_entry(obj.as_mut_ptr(), verts.as_ptr().cast());

        // SAFETY: reading initialized test fields back.
        unsafe {
            let com = read_unaligned_at::<[f32; 4]>(obj.as_ptr(), 0x50).unwrap();
            let inertia = read_unaligned_at::<[f32; 4]>(obj.as_ptr(), 0x60).unwrap();
            assert!((com[0] - 0.5).abs() < 1e-5);
            assert!((com[1] - 0.5).abs() < 1e-5);
            assert!((com[2] - 0.5).abs() < 1e-5);
            assert_eq!(com[3], 42.0);
            assert!((inertia[3] - 1.0).abs() < 1e-5);
            assert_eq!([inertia[0], inertia[1], inertia[2]], [7.0, 8.0, 9.0]);
        }
    }
}
