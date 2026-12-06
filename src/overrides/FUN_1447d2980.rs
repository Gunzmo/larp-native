//! Override for `FUN_1447d2980` (`game.exe` VA `0x1447d2980`, RVA `0x47d2980`).
//!
//! Ghidra evidence:
//! - Size: 1271 bytes, 1 caller (`FUN_1447d28e0`).
//! - When `*(u8*)(param_1 + 0xd9) != 1`, delegates to `FUN_1447d2e80(param_1, param_2)`.
//! - Otherwise integrates signed tetrahedron volume, center of mass (`+0x50` via `FUN_144ee47b0`),
//!   and diagonal specific inertia tensor (`FUN_14516fd70` + parallel-axis theorem shift to CoM)
//!   across `*(i32*)(param_1 + 0xd4)` triangles, writing `[Ix, Iy, Iz, volume]` into `param_1 + 0x60`.
//!
//! PC override:
//! - Exact pure-CPU/RAM triangle-mesh volume, CoM, and inertia tensor computation.

use crate::overrides::FUN_1447d2e80;
use crate::overrides::FUN_14559f5a0::{clamp_or_midpoint_com, cross3, dot3, sub3};
use crate::overrides::helpers::{FunctionOverride, read_unaligned_at, write_unaligned_at};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x1447d2980;
pub const RVA: u32 = 0x47d2980;
pub const NAME: &str = "FUN_1447d2980";
pub const FAMILY: FunctionFamily = FunctionFamily::Matrix;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Closed triangle-mesh signed volume, CoM, and diagonal inertia tensor in CPU RAM",
};

/// Transforms a 3D point by a row-major `4x4` matrix (`[row0, row1, row2, row3]`).
pub fn transform_point(m: &[[f32; 4]; 4], p: [f32; 3]) -> [f32; 3] {
    [
        m[0][0] * p[0] + m[1][0] * p[1] + m[2][0] * p[2] + m[3][0],
        m[0][1] * p[0] + m[1][1] * p[1] + m[2][1] * p[2] + m[3][1],
        m[0][2] * p[0] + m[1][2] * p[1] + m[2][2] * p[2] + m[3][2],
    ]
}

/// Computes signed volume, clamped CoM, and specific inertia diagonal (`[Ix, Iy, Iz, volume]`).
pub fn integrate_mesh_inertia(
    verts: &[[f32; 4]],
    tris: &[[u16; 3]],
    aabb_min: [f32; 4],
    aabb_max: [f32; 4],
) -> ([f32; 3], [f32; 4]) {
    let mut com_num = [0.0f32; 3];
    let mut vol6_sum = 0.0f32;
    let mut i_xx = 0.0f32;
    let mut i_yy = 0.0f32;
    let mut i_zz = 0.0f32;

    for &[i0, i1, i2] in tris {
        let (Some(v0), Some(v1), Some(v2)) = (
            verts.get(i0 as usize),
            verts.get(i1 as usize),
            verts.get(i2 as usize),
        ) else {
            continue;
        };
        let p0 = [v0[0], v0[1], v0[2]];
        let p1 = [v1[0], v1[1], v1[2]];
        let p2 = [v2[0], v2[1], v2[2]];
        let n = cross3(sub3(p2, p1), sub3(p0, p1));
        let vol6 = dot3(n, p0);
        vol6_sum += vol6;
        let w = vol6 * 0.25;
        for k in 0..3 {
            com_num[k] += w * (p0[k] + p1[k] + p2[k]);
        }

        // Exact `FUN_14516fd70` tetrahedron second moments scaled by `vol6 / 60`.
        let scale60 = vol6 * (1.0f32 / 60.0);
        let sum_xy_z = [
            p0[0] * p0[0] + p1[0] * p1[0] + p2[0] * p2[0] + p0[0] * p1[0] + p0[0] * p2[0] + p1[0] * p2[0],
            p0[1] * p0[1] + p1[1] * p1[1] + p2[1] * p2[1] + p0[1] * p1[1] + p0[1] * p2[1] + p1[1] * p2[1],
            p0[2] * p0[2] + p1[2] * p1[2] + p2[2] * p2[2] + p0[2] * p1[2] + p0[2] * p2[2] + p1[2] * p2[2],
        ];
        i_xx += scale60 * (sum_xy_z[1] + sum_xy_z[2]);
        i_yy += scale60 * (sum_xy_z[0] + sum_xy_z[2]);
        i_zz += scale60 * (sum_xy_z[0] + sum_xy_z[1]);
    }

    let inv_vol6 = if vol6_sum != 0.0 { 1.0 / vol6_sum } else { f32::INFINITY };
    let raw_com = [com_num[0] * inv_vol6, com_num[1] * inv_vol6, com_num[2] * inv_vol6];
    let com = clamp_or_midpoint_com(raw_com, aabb_max, aabb_min);

    let mass = vol6_sum / 6.0;
    let inv_mass = 1.0 / mass;
    let c2_sum = com[0] * com[0] + com[1] * com[1] + com[2] * com[2];
    let diag_x = ((mass * (com[0] * com[0] - c2_sum) + i_xx) * inv_mass).abs();
    let diag_y = ((i_yy - (c2_sum - com[1] * com[1]) * mass) * inv_mass).abs();
    let diag_z = ((i_zz - (c2_sum - com[2] * com[2]) * mass) * inv_mass).abs();

    (com, [diag_x, diag_y, diag_z, mass])
}

/// C ABI override entry point matching `void FUN_1447d2980(void *obj, const void *verts)`.
pub extern "system" fn override_entry(obj: *mut u8, verts: *const u8) {
    if obj.is_null() {
        return;
    }
    // SAFETY: caller provides valid geometry header `obj` and optional vertex pointer `verts`.
    unsafe {
        if read_unaligned_at::<u8>(obj, 0xd9).unwrap_or(0) != 1 {
            FUN_1447d2e80::override_entry(obj, verts);
            return;
        }
        let poly_count = read_unaligned_at::<i32>(obj, 0xd4).unwrap_or(0);
        let polys_ptr = read_unaligned_at::<u64>(obj, 0x88).unwrap_or(0) as *const u8;
        let aabb_max = read_unaligned_at::<[f32; 4]>(obj, 0x20).unwrap_or([0.0; 4]);
        let aabb_min = read_unaligned_at::<[f32; 4]>(obj, 0x30).unwrap_or([0.0; 4]);

        let mut com_num = [0.0f32; 3];
        let mut vol6_sum = 0.0f32;
        let mut i_xx = 0.0f32;
        let mut i_yy = 0.0f32;
        let mut i_zz = 0.0f32;

        if poly_count > 0 && !polys_ptr.is_null() && !verts.is_null() {
            let v_ptr = verts.cast::<[f32; 4]>();
            for idx in 0..(poly_count as usize) {
                let poly = polys_ptr.add(idx * 0x10);
                let i0 = read_unaligned_at::<u16>(poly, 4).unwrap_or(0) as usize;
                let i1 = read_unaligned_at::<u16>(poly, 6).unwrap_or(0) as usize;
                let i2 = read_unaligned_at::<u16>(poly, 8).unwrap_or(0) as usize;
                let v0 = v_ptr.add(i0).read_unaligned();
                let v1 = v_ptr.add(i1).read_unaligned();
                let v2 = v_ptr.add(i2).read_unaligned();
                let p0 = [v0[0], v0[1], v0[2]];
                let p1 = [v1[0], v1[1], v1[2]];
                let p2 = [v2[0], v2[1], v2[2]];
                let n = cross3(sub3(p2, p1), sub3(p0, p1));
                let vol6 = dot3(n, p0);
                vol6_sum += vol6;
                let w = vol6 * 0.25;
                for k in 0..3 {
                    com_num[k] += w * (p0[k] + p1[k] + p2[k]);
                }
                let scale60 = vol6 * (1.0f32 / 60.0);
                let sx = p0[0] * p0[0] + p1[0] * p1[0] + p2[0] * p2[0] + p0[0] * p1[0] + p0[0] * p2[0] + p1[0] * p2[0];
                let sy = p0[1] * p0[1] + p1[1] * p1[1] + p2[1] * p2[1] + p0[1] * p1[1] + p0[1] * p2[1] + p1[1] * p2[1];
                let sz = p0[2] * p0[2] + p1[2] * p1[2] + p2[2] * p2[2] + p0[2] * p1[2] + p0[2] * p2[2] + p1[2] * p2[2];
                i_xx += scale60 * (sy + sz);
                i_yy += scale60 * (sx + sz);
                i_zz += scale60 * (sx + sy);
            }
        }

        let inv_vol6 = if vol6_sum != 0.0 { 1.0 / vol6_sum } else { f32::INFINITY };
        let com = clamp_or_midpoint_com(
            [com_num[0] * inv_vol6, com_num[1] * inv_vol6, com_num[2] * inv_vol6],
            aabb_max,
            aabb_min,
        );
        let existing_50 = read_unaligned_at::<[f32; 4]>(obj, 0x50).unwrap_or([0.0; 4]);
        let _ = write_unaligned_at(obj, 0x50, [com[0], com[1], com[2], existing_50[3]]);

        let mass = vol6_sum / 6.0;
        let inv_mass = 1.0 / mass;
        let c2_sum = com[0] * com[0] + com[1] * com[1] + com[2] * com[2];
        let diag_x = ((mass * (com[0] * com[0] - c2_sum) + i_xx) * inv_mass).abs();
        let diag_y = ((i_yy - (c2_sum - com[1] * com[1]) * mass) * inv_mass).abs();
        let diag_z = ((i_zz - (c2_sum - com[2] * com[2]) * mass) * inv_mass).abs();
        let _ = write_unaligned_at(obj, 0x60, [diag_x, diag_y, diag_z, mass]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_unit_cube_inertia_and_volume() {
        let verts: [[f32; 4]; 8] = [
            [-0.5, -0.5, -0.5, 1.0],
            [0.5, -0.5, -0.5, 1.0],
            [0.5, 0.5, -0.5, 1.0],
            [-0.5, 0.5, -0.5, 1.0],
            [-0.5, -0.5, 0.5, 1.0],
            [0.5, -0.5, 0.5, 1.0],
            [0.5, 0.5, 0.5, 1.0],
            [-0.5, 0.5, 0.5, 1.0],
        ];
        let tris = [
            [0u16, 2, 1], [0, 3, 2],
            [4, 5, 6], [4, 6, 7],
            [0, 1, 5], [0, 5, 4],
            [3, 6, 2], [3, 7, 6],
            [0, 7, 3], [0, 4, 7],
            [1, 2, 6], [1, 6, 5],
        ];
        let (com, inertia) = integrate_mesh_inertia(
            &verts,
            &tris,
            [-0.5, -0.5, -0.5, 0.0],
            [0.5, 0.5, 0.5, 0.0],
        );
        assert!(com.iter().all(|v| v.abs() < 1e-5));
        // Unit cube specific inertia = (w^2 + h^2)/12 = 1/6 ~= 0.166667, volume = 1.0
        assert!((inertia[0] - (1.0 / 6.0)).abs() < 1e-4);
        assert!((inertia[1] - (1.0 / 6.0)).abs() < 1e-4);
        assert!((inertia[2] - (1.0 / 6.0)).abs() < 1e-4);
        assert!((inertia[3] - 1.0).abs() < 1e-5);
    }
}
