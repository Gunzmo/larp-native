//! Override for `FUN_140491ec0` (`game.exe` VA `0x140491ec0`, RVA `0x491ec0`).
//!
//! Ghidra evidence:
//! - Size: 3948 bytes, 2 callers (`FUN_14048ff70`, `FUN_141dc1fd0`).
//! - 14-arg Win64 C ABI:
//!   `(skin_state, instance_idx, skeleton_desc, inst_entry, do_skin, root_mat, base_bones,
//!     update_xform, flag_9, param_10, param_11, out_dirty, out_updated, out_bounds_flag)`
//! - When `update_xform != 0`, converts quaternion `inst_entry[1]` + translation `inst_entry[0]`
//!   multiplied by `root_mat` into a `4x4` matrix at `*(skin_state + 0x78) + (idx & 0xffff) * 0x40`.
//! - When `do_skin == 1 && (inst_entry[0xf] & 4) != 0`, performs 8-point trilinear cage skinning
//!   (rigid or delta-pose) in CPU RAM staging and updates mesh quantization/bounds via `FUN_1447f71a0`.
//!
//! PC override:
//! - Evaluates bone transforms and trilinear skinning strictly in CPU RAM staging and pairs
//!   VRAM matrix buffers for explicit staged uploads.

use crate::overrides::FUN_1447f71a0;
use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, read_unaligned_at, write_unaligned_at,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x140491ec0;
pub const RVA: u32 = 0x491ec0;
pub const NAME: &str = "FUN_140491ec0";
pub const FAMILY: FunctionFamily = FunctionFamily::Matrix;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

const INV_U16_MAX: f32 = 1.5259022e-05; // 1.0 / 65535.0

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Per-frame skeletal transform and trilinear cage skinning in RAM with VRAM staging target",
};

pub fn allocate_bone_matrix_buffers(
    alloc: &mut OverrideAllocator,
    bone_count: usize,
) -> Result<(usize, usize), AllocError> {
    let bytes = bone_count.max(1).checked_mul(64).ok_or(AllocError::Overflow)?;
    alloc_staged_vram_pair(alloc, bytes, 64, OwnerKind::Matrix, VA, "FUN_140491ec0_bones")
}

/// Converts a quaternion `[x, y, z, w]` and translation `[tx, ty, tz, tw]` into a
/// row-major `4x4` rigid transform matching `game.exe` SSE math.
pub fn quat_to_mat4(q: [f32; 4], t: [f32; 4]) -> [[f32; 4]; 4] {
    let (x, y, z, w) = (q[0], q[1], q[2], q[3]);
    let (x2, y2, z2) = (x + x, y + y, z + z);
    let (xx, yy, zz) = (x * x2, y * y2, z * z2);
    let (xy, xz, yz) = (x * y2, x * z2, y * z2);
    let (wx, wy, wz) = (w * x2, w * y2, w * z2);
    [
        [1.0 - (yy + zz), xy + wz, xz - wy, 0.0],
        [xy - wz, 1.0 - (xx + zz), yz + wx, 0.0],
        [xz + wy, yz - wx, 1.0 - (xx + yy), 0.0],
        [t[0], t[1], t[2], 1.0],
    ]
}

/// Multiplies a row-major `4x4` instance matrix (`q, t`) by `root` (`inst * root`).
pub fn mul_quat_mat4(q: [f32; 4], t: [f32; 4], root: &[[f32; 4]; 4]) -> [[f32; 4]; 4] {
    let local = quat_to_mat4(q, t);
    let mut out = [[0.0f32; 4]; 4];
    for r in 0..3 {
        for c in 0..4 {
            out[r][c] = local[r][0] * root[0][c] + local[r][1] * root[1][c] + local[r][2] * root[2][c];
        }
    }
    for c in 0..4 {
        out[3][c] = t[0] * root[0][c] + t[1] * root[1][c] + t[2] * root[2][c] + root[3][c];
    }
    out
}

/// Evaluates rigid-body inverse transform `inv = (local * root)^-1` matching lines 392-546.
fn compute_inv_skin_mat(q: [f32; 4], t_inst: [f32; 4], root: &[[f32; 4]; 4]) -> [[f32; 4]; 4] {
    let world = mul_quat_mat4(q, t_inst, root);
    let mut inv = [[0.0f32; 4]; 4];
    for r in 0..3 {
        for c in 0..3 {
            inv[r][c] = world[c][r];
        }
    }
    let tw = world[3];
    for c in 0..3 {
        inv[3][c] = -(tw[0] * inv[0][c] + tw[1] * inv[1][c] + tw[2] * inv[2][c]);
    }
    inv[3][3] = 1.0;
    inv
}

#[inline]
fn xform_point_4x4(p: [f32; 4], m: &[[f32; 4]; 4]) -> [f32; 4] {
    [
        p[0] * m[0][0] + p[1] * m[1][0] + p[2] * m[2][0] + m[3][0],
        p[0] * m[0][1] + p[1] * m[1][1] + p[2] * m[2][1] + m[3][1],
        p[0] * m[0][2] + p[1] * m[1][2] + p[2] * m[2][2] + m[3][2],
        p[0] * m[0][3] + p[1] * m[1][3] + p[2] * m[2][3] + m[3][3],
    ]
}

/// Evaluates trilinear cage interpolation for 8 corners `c[0..8]` and packed weights `(wt, wu, wv)`.
#[inline]
fn trilinear_eval(c: &[[f32; 4]; 8], wt_u16: u16, wu_u16: u16, wv_u16: u16) -> [f32; 4] {
    let t = f32::from(wt_u16) * INV_U16_MAX;
    let u = f32::from(wu_u16) * INV_U16_MAX;
    let v = f32::from(wv_u16) * INV_U16_MAX;
    let (nt, nu, nv) = (1.0 - t, 1.0 - u, 1.0 - v);
    let weights = [
        nt * nu * nv,
        nt * u * nv,
        t * nu * nv,
        t * u * nv,
        nt * nu * v,
        nt * u * v,
        t * nu * v,
        t * u * v,
    ];
    let mut acc = [0.0f32; 4];
    for (corner, &w) in c.iter().zip(weights.iter()) {
        for k in 0..4 {
            acc[k] += corner[k] * w;
        }
    }
    acc
}

#[allow(clippy::too_many_arguments)]
unsafe fn evaluate_cage_stream(
    cage_table: *const u8,
    weight_stream: *const u8,
    rest_bones: *const u8,
    delta_rest_verts: *const [f32; 4],
    base_bones: *const [f32; 4],
    inv_mat: &[[f32; 4]; 4],
    delta_mode: bool,
    start_vert: usize,
    out_verts: &mut [[f32; 4]],
) {
    let mut cached_cage = u16::MAX;
    let mut corners = [[0.0f32; 4]; 8];
    // SAFETY: caller guarantees stream and bone arrays cover accessed indices.
    unsafe {
        let stream = weight_stream.add(start_vert * 8);
        for (idx, dst) in out_verts.iter_mut().enumerate() {
            let rec = stream.add(idx * 8);
            let cage_id = read_unaligned_at::<u16>(rec, 0).unwrap_or(0);
            if cage_id != cached_cage {
                let cage_ptr = cage_table.add((cage_id as usize) * 0x20);
                for b in 0..8 {
                    let bone_id = read_unaligned_at::<u16>(cage_ptr, b * 2).unwrap_or(0) as usize;
                    let bp = base_bones.add(bone_id).read_unaligned();
                    if delta_mode && !rest_bones.is_null() {
                        let rb_ptr = rest_bones.add(bone_id * 0x0c);
                        let rx = read_unaligned_at::<f32>(rb_ptr, 0).unwrap_or(0.0);
                        let ry = read_unaligned_at::<f32>(rb_ptr, 4).unwrap_or(0.0);
                        let rz = read_unaligned_at::<f32>(rb_ptr, 8).unwrap_or(0.0);
                        corners[b] = [bp[0] - rx, bp[1] - ry, bp[2] - rz, bp[3]];
                    } else {
                        corners[b] = bp;
                    }
                }
                cached_cage = cage_id;
            }
            let wt = read_unaligned_at::<u16>(rec, 2).unwrap_or(0);
            let wu = read_unaligned_at::<u16>(rec, 4).unwrap_or(0);
            let wv = read_unaligned_at::<u16>(rec, 6).unwrap_or(0);
            let mut local_p = trilinear_eval(&corners, wt, wu, wv);
            if delta_mode && !delta_rest_verts.is_null() {
                let rest_v = delta_rest_verts.add(idx).read_unaligned();
                for k in 0..4 {
                    local_p[k] += rest_v[k];
                }
            }
            *dst = xform_point_4x4(local_p, inv_mat);
        }
    }
}

/// Core 14-argument implementation of `FUN_140491ec0`.
///
/// # Safety
/// Caller guarantees valid pointers matching `game.exe` skeleton/instance memory layouts.
#[allow(clippy::too_many_arguments)]
pub unsafe fn skin_instance(
    skin_state: *mut u8,
    instance_idx: u64,
    skeleton_desc: *const u8,
    inst_entry: *const u8,
    do_skin: u8,
    root_mat: *const [[f32; 4]; 4],
    base_bones: *const u8,
    update_xform: u8,
    flag_9: u8,
    param_10: u8,
    param_11: u8,
    out_dirty: *mut u8,
    out_updated: *mut u8,
    out_bounds_flag: *mut u8,
) {
    if skin_state.is_null() || inst_entry.is_null() || root_mat.is_null() {
        return;
    }
    // SAFETY: caller ensures valid instance/skin_state pointers for the duration of this call.
    unsafe {
        let root = root_mat.read_unaligned();
        let t_inst = read_unaligned_at::<[f32; 4]>(inst_entry, 0x00).unwrap_or([0.0; 4]);
        let q_inst = read_unaligned_at::<[f32; 4]>(inst_entry, 0x10).unwrap_or([0.0, 0.0, 0.0, 1.0]);
        let slot_idx = (instance_idx as usize) & 0xffff;

        if update_xform != 0 {
            let flags = read_unaligned_at::<u8>(skin_state, 0x9c).unwrap_or(0);
            let _ = write_unaligned_at(skin_state, 0x9c, flags | 4);
            let mat_array = read_unaligned_at::<u64>(skin_state, 0x78).unwrap_or(0) as *mut [[f32; 4]; 4];
            if !mat_array.is_null() {
                let composed = mul_quat_mat4(q_inst, t_inst, &root);
                mat_array.add(slot_idx).write_unaligned(composed);
            }
            if !out_dirty.is_null() {
                out_dirty.write_unaligned(1);
            }
        }

        let inst_flags = read_unaligned_at::<u8>(inst_entry, 0x0f).unwrap_or(0);
        if do_skin != 1 || (inst_flags & 4) == 0 || skeleton_desc.is_null() || base_bones.is_null() {
            return;
        }

        let vert_count = read_unaligned_at::<u16>(inst_entry, 0x20).unwrap_or(0) as usize;
        let mesh_table = read_unaligned_at::<u64>(skin_state, 0x70).unwrap_or(0) as *const u64;
        if mesh_table.is_null() {
            return;
        }
        let mesh_obj = mesh_table.add(slot_idx).read_unaligned() as *mut u8;
        if mesh_obj.is_null() {
            return;
        }
        if read_unaligned_at::<u32>(mesh_obj, 0xd0).unwrap_or(u32::MAX) != vert_count as u32 {
            return;
        }

        let has_secondary_src = read_unaligned_at::<u64>(mesh_obj, 0x78).unwrap_or(0) != 0;
        let mesh_kind = read_unaligned_at::<u8>(mesh_obj, 0x10).unwrap_or(0);
        let need_a = !(has_secondary_src && flag_9 == 0);
        let need_b = mesh_kind == 4 && has_secondary_src;

        let start_vert = read_unaligned_at::<u16>(inst_entry, 0x22).unwrap_or(0) as usize;
        let delta_mode = (read_unaligned_at::<u8>(skeleton_desc, 2).unwrap_or(0) & 2) != 0;
        let inv_mat = compute_inv_skin_mat(q_inst, t_inst, &root);

        let cage_table = read_unaligned_at::<u64>(skeleton_desc, 0x60).unwrap_or(0) as *const u8;
        let stream_a = read_unaligned_at::<u64>(skeleton_desc, 0xa0).unwrap_or(0) as *const u8;
        let stream_b = read_unaligned_at::<u64>(skeleton_desc, 0xb0).unwrap_or(0) as *const u8;
        let rest_bones = read_unaligned_at::<u64>(skeleton_desc, 0x40).unwrap_or(0) as *const u8;
        let rest_base_off = start_vert * 0x10;
        let delta_holder = read_unaligned_at::<u64>(skeleton_desc, 0x138).unwrap_or(0) as *const u8;

        let mut verts_a = if need_a && vert_count > 0 {
            vec![[0.0f32; 4]; vert_count]
        } else {
            Vec::new()
        };
        let mut verts_b = if need_b && vert_count > 0 {
            vec![[0.0f32; 4]; vert_count]
        } else {
            Vec::new()
        };

        if vert_count > 0 && !cage_table.is_null() {
            if need_a && !stream_a.is_null() {
                let delta_a = if delta_mode && !delta_holder.is_null() {
                    let ptr = read_unaligned_at::<u64>(delta_holder, 8).unwrap_or(0) as *const u8;
                    if ptr.is_null() { core::ptr::null() } else { ptr.add(rest_base_off).cast() }
                } else {
                    core::ptr::null()
                };
                evaluate_cage_stream(
                    cage_table,
                    stream_a,
                    rest_bones,
                    delta_a,
                    base_bones.cast(),
                    &inv_mat,
                    delta_mode,
                    start_vert,
                    &mut verts_a,
                );
            }
            if need_b && !stream_b.is_null() {
                let secondary_cap = if !delta_holder.is_null() {
                    read_unaligned_at::<u16>(delta_holder, 0x20).unwrap_or(u16::MAX) as usize
                } else {
                    usize::MAX
                };
                if start_vert < secondary_cap {
                    let delta_b = if delta_mode && !delta_holder.is_null() {
                        let ptr = read_unaligned_at::<u64>(delta_holder, 0x18).unwrap_or(0) as *const u8;
                        if ptr.is_null() { core::ptr::null() } else { ptr.add(rest_base_off).cast() }
                    } else {
                        core::ptr::null()
                    };
                    evaluate_cage_stream(
                        cage_table,
                        stream_b,
                        rest_bones,
                        delta_b,
                        base_bones.cast(),
                        &inv_mat,
                        delta_mode,
                        start_vert,
                        &mut verts_b,
                    );
                } else if !verts_a.is_empty() {
                    verts_b.copy_from_slice(&verts_a);
                }
            }
        }

        let ptr_a = if verts_a.is_empty() { core::ptr::null() } else { verts_a.as_ptr() };
        let ptr_b = if verts_b.is_empty() { core::ptr::null() } else { verts_b.as_ptr() };
        let bounds_flag = FUN_1447f71a0::quantize_and_update_bounds(
            mesh_obj,
            ptr_a,
            ptr_b,
            u32::from(param_10),
            flag_9,
            param_11,
        );
        if !out_bounds_flag.is_null() {
            out_bounds_flag.write_unaligned(bounds_flag as u8);
        }
        if !out_updated.is_null() {
            out_updated.write_unaligned(1);
        }
    }
}

/// C ABI override entry point matching `FUN_140491ec0` (14 arguments).
#[allow(clippy::too_many_arguments)]
pub extern "system" fn override_entry(
    skin_state: *mut u8,
    instance_idx: u64,
    skeleton_desc: *const u8,
    inst_entry: *const u8,
    do_skin: u8,
    root_mat: *const [[f32; 4]; 4],
    base_bones: *const u8,
    update_xform: u8,
    flag_9: u8,
    param_10: u8,
    param_11: u8,
    out_dirty: *mut u8,
    out_updated: *mut u8,
    out_bounds_flag: *mut u8,
) {
    // SAFETY: caller guarantees valid Win64 arguments matching `FUN_140491ec0`.
    unsafe {
        skin_instance(
            skin_state,
            instance_idx,
            skeleton_desc,
            inst_entry,
            do_skin,
            root_mat,
            base_bones,
            update_xform,
            flag_9,
            param_10,
            param_11,
            out_dirty,
            out_updated,
            out_bounds_flag,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_quat_with_translation_composes_correctly() {
        let root = [
            [1.0, 0.0, 0.0, 0.0],
            [0.0, 1.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
            [10.0, 20.0, 30.0, 1.0],
        ];
        let mut mat_array = [[[0.0f32; 4]; 4]; 2];
        let mut skin_state = vec![0u8; 0xa0];
        let mut inst_entry = [0u8; 0x30];
        let mut dirty = 0u8;
        // SAFETY: local test structs are sized for the fields written and read.
        unsafe {
            write_unaligned_at(skin_state.as_mut_ptr(), 0x78, mat_array.as_mut_ptr() as u64);
            write_unaligned_at(inst_entry.as_mut_ptr(), 0x00, [1.0f32, 2.0, 3.0, 1.0]);
            write_unaligned_at(inst_entry.as_mut_ptr(), 0x10, [0.0f32, 0.0, 0.0, 1.0]);
            override_entry(
                skin_state.as_mut_ptr(),
                1,
                core::ptr::null(),
                inst_entry.as_ptr(),
                0,
                &raw const root,
                core::ptr::null(),
                1,
                0,
                0,
                0,
                &raw mut dirty,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            );
        }
        assert_eq!(dirty, 1);
        assert_eq!(mat_array[1][3], [11.0, 22.0, 33.0, 1.0]);
        assert_eq!(skin_state[0x9c] & 4, 4);
    }
}
