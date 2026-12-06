//! Override for `FUN_141dc1fd0` (`game.exe` VA `0x141dc1fd0`, RVA `0x1dc1fd0`).
//!
//! Ghidra evidence:
//! - Size: 730 bytes, 2 callers (`PER_FRAME_OWNERS` in `classifier.rs`).
//! - Iterates `*(u32*)(a1 + 0x84)` `[inst_idx, entry_idx]` pairs at `*(a1 + 0x88)`, extracts
//!   bone quaternion/translation (`quat_to_mat4`), calls `FUN_140491ec0` with `do_skin = 1`,
//!   updates sphere/quant bounds when dirty (`FUN_1450354d0`, `FUN_145035af0`), and when
//!   `mat_block + 0x80 != mat_block + 0x78`, copies `*(u16*)(mat_block + 0x9a) << 6` bytes from
//!   `mat_block + 0x78` (CPU RAM matrix array) to `mat_block + 0x80` (GPU VRAM matrix buffer).
//!
//! PC override:
//! - Evaluates slot matrices via [`crate::overrides::FUN_140491ec0`], updates CPU bounding sphere
//!   and parent quantization block, and replaces the raw `memcpy` with [`OverrideAllocator::stage_ram_to_vram`].

use crate::overrides::FUN_140491ec0::{quat_to_mat4, skin_instance};
use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, read_unaligned_at, write_unaligned_at,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x141dc1fd0;
pub const RVA: u32 = 0x1dc1fd0;
pub const NAME: &str = "FUN_141dc1fd0";
pub const FAMILY: FunctionFamily = FunctionFamily::Matrix;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const MATRIX_STRIDE_BYTES: usize = 64;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Per-frame matrix batch evaluation and RAM->VRAM matrix buffer upload",
};

/// Allocates a paired `(ram_matrices, vram_matrices)` buffer for `matrix_count` 4x4 matrices.
pub fn allocate_matrix_pair(
    alloc: &mut OverrideAllocator,
    matrix_count: usize,
) -> Result<(usize, usize), AllocError> {
    let bytes = matrix_count
        .max(1)
        .checked_mul(MATRIX_STRIDE_BYTES)
        .ok_or(AllocError::Overflow)?;
    alloc_staged_vram_pair(alloc, bytes, 64, OwnerKind::Matrix, VA, "FUN_141dc1fd0_matrices")
}

/// Copies `matrix_count * 64` bytes from `ram_src` to `vram_dst` when distinct.
///
/// # Safety
/// Caller must ensure `ram_src` and `vram_dst` are valid for `matrix_count * 64` bytes.
pub unsafe fn upload_matrices(
    alloc: &OverrideAllocator,
    ram_src: *const u8,
    vram_dst: *mut u8,
    matrix_count: u16,
) -> Result<usize, AllocError> {
    let bytes = usize::from(matrix_count) * MATRIX_STRIDE_BYTES;
    if bytes == 0 || core::ptr::eq(ram_src, vram_dst) {
        return Ok(0);
    }
    // SAFETY: caller guarantees valid non-overlapping buffers for `bytes`.
    unsafe { alloc.stage_ram_to_vram(ram_src, vram_dst, bytes)? };
    Ok(bytes)
}

/// Updates `mat_block` bounding sphere (`+0x14`, `+0x40`) and parent quantization header (`*(+0xa0)`)
/// matching `FUN_1450354d0` + `FUN_145035af0`.
unsafe fn update_matrix_block_bounds(mat_block: *mut u8) {
    // SAFETY: caller ensures `mat_block` is a valid matrix block header (>= 0xa8 bytes).
    unsafe {
        let count = read_unaligned_at::<u16>(mat_block, 0x9a).unwrap_or(0);
        let cpu_mats = read_unaligned_at::<u64>(mat_block, 0x78).unwrap_or(0) as *const [[f32; 4]; 4];
        let mesh_ptr = read_unaligned_at::<u64>(mat_block, 0x70).unwrap_or(0) as *const u64;
        if count == 1 && !cpu_mats.is_null() && !mesh_ptr.is_null() {
            let mesh0 = mesh_ptr.read_unaligned() as *const u8;
            if !mesh0.is_null() {
                let rad = read_unaligned_at::<u32>(mesh0, 0x14).unwrap_or(0);
                let _ = write_unaligned_at(mat_block, 0x14, rad);
                let c = read_unaligned_at::<[f32; 4]>(mesh0, 0x40).unwrap_or([0.0; 4]);
                let m = cpu_mats.read_unaligned();
                let old_40 = read_unaligned_at::<[f32; 4]>(mat_block, 0x40).unwrap_or([0.0; 4]);
                let tx = c[2] * m[2][0] + c[1] * m[1][0] + c[0] * m[0][0] + m[3][0];
                let ty = c[2] * m[2][1] + c[1] * m[1][1] + c[0] * m[0][1] + m[3][1];
                let tz = c[2] * m[2][2] + c[1] * m[1][2] + c[0] * m[0][2] + m[3][2];
                let _ = write_unaligned_at(mat_block, 0x40, [tx, ty, tz, old_40[3]]);
            }
        } else {
            let a = read_unaligned_at::<[f32; 4]>(mat_block, 0x20).unwrap_or([0.0; 4]);
            let b = read_unaligned_at::<[f32; 4]>(mat_block, 0x40).unwrap_or([0.0; 4]);
            let dx = a[0] - b[0];
            let dy = a[1] - b[1];
            let dz = a[2] - b[2];
            let d = (dx * dx + dy * dy + dz * dz).sqrt();
            let _ = write_unaligned_at(mat_block, 0x14, if d.is_finite() { d } else { 0.0f32 });
        }

        let qhdr = read_unaligned_at::<u64>(mat_block, 0xa0).unwrap_or(0) as *mut [f32; 4];
        if !qhdr.is_null() {
            let aabb_max = read_unaligned_at::<[f32; 4]>(mat_block, 0x20).unwrap_or([0.0; 4]);
            let aabb_min = read_unaligned_at::<[f32; 4]>(mat_block, 0x30).unwrap_or([0.0; 4]);
            let center = [
                (aabb_max[0] + aabb_min[0]) * 0.5,
                (aabb_max[1] + aabb_min[1]) * 0.5,
                (aabb_max[2] + aabb_min[2]) * 0.5,
                (aabb_max[3] + aabb_min[3]) * 0.5,
            ];
            let mut rcp = [0.0f32; 4];
            let mut step = [0.0f32; 4];
            for k in 0..4 {
                let span = aabb_max[k] - aabb_min[k];
                rcp[k] = if span.abs() > 1e-20 { 65534.0 / span } else { 0.0 };
                step[k] = span / 65534.0;
            }
            qhdr.add(0).write_unaligned(aabb_min);
            qhdr.add(1).write_unaligned(aabb_max);
            qhdr.add(2).write_unaligned(center);
            qhdr.add(3).write_unaligned(rcp);
            qhdr.add(4).write_unaligned(step);
        }
    }
}

/// C ABI override entry point matching `void FUN_141dc1fd0(void *a1, void *mat_block, void *a3)`.
pub extern "system" fn override_entry(a1: *mut u8, mat_block: *mut u8, _a3: *mut u8) {
    if mat_block.is_null() {
        return;
    }
    // SAFETY: caller supplies valid `mat_block` and optional `a1` skinning driver block.
    unsafe {
        let mut dirty_a = 0u8;
        let mut dirty_b = 0u8;
        let mut bounds_flag = 0u8;

        if !a1.is_null() {
            let slot_count = read_unaligned_at::<u32>(a1, 0x84).unwrap_or(0);
            let slots_ptr = read_unaligned_at::<u64>(a1, 0x88).unwrap_or(0) as *const u16;
            let sk_desc = read_unaligned_at::<u64>(a1, 0x18).unwrap_or(0) as *const u8;
            if slot_count != 0 && !slots_ptr.is_null() && !sk_desc.is_null() {
                let bone_src_base = read_unaligned_at::<u64>(a1, 0x78).unwrap_or(0) as *const u8;
                let base_bones_raw = read_unaligned_at::<u64>(a1, 0x68).unwrap_or(0);
                let bone_bias = read_unaligned_at::<u16>(a1, 0x28).unwrap_or(0) as usize * 0x10;
                let base_bones = if base_bones_raw >= bone_bias as u64 && base_bones_raw != 0 {
                    (base_bones_raw - bone_bias as u64) as *const u8
                } else {
                    core::ptr::null()
                };
                let delta_mode = (read_unaligned_at::<u8>(sk_desc, 2).unwrap_or(0) & 2) != 0;
                let inst_array = read_unaligned_at::<u64>(sk_desc, 0x90).unwrap_or(0) as *const u8;
                let bone_map = read_unaligned_at::<u64>(sk_desc, 0x80).unwrap_or(0) as *const u8;

                if !inst_array.is_null() && !bone_src_base.is_null() {
                    for s in 0..(slot_count as usize) {
                        let inst_idx = slots_ptr.add(s * 2).read_unaligned();
                        let entry_idx = slots_ptr.add(s * 2 + 1).read_unaligned() as usize;
                        let inst_entry = inst_array.add(entry_idx * 0x30);
                        let xf_ptr = if !delta_mode || bone_map.is_null() {
                            bone_src_base
                        } else {
                            let key = ((read_unaligned_at::<u32>(inst_entry, 0x0c).unwrap_or(0) >> 16)
                                & 0x3ff) as usize;
                            let b_idx =
                                read_unaligned_at::<u16>(bone_map, 4 + key * 0x0c).unwrap_or(0) as usize;
                            bone_src_base.add(b_idx * 0x80)
                        };
                        let t = read_unaligned_at::<[f32; 4]>(xf_ptr, 0x60)
                            .unwrap_or([0.0, 0.0, 0.0, 1.0]);
                        let q = read_unaligned_at::<[f32; 4]>(xf_ptr, 0x70)
                            .unwrap_or([0.0, 0.0, 0.0, 1.0]);
                        let local_mat = quat_to_mat4(q, t);
                        skin_instance(
                            mat_block,
                            u64::from(inst_idx),
                            sk_desc,
                            inst_entry,
                            1,
                            &raw const local_mat,
                            base_bones,
                            1,
                            1,
                            0,
                            0,
                            &raw mut dirty_a,
                            &raw mut dirty_b,
                            &raw mut bounds_flag,
                        );
                    }
                }
            }
        }

        if ((dirty_a & 1) != 0 || (dirty_b & 1) != 0) || a1.is_null() {
            update_matrix_block_bounds(mat_block);
            let cpu_ptr = read_unaligned_at::<u64>(mat_block, 0x78).unwrap_or(0) as *const u8;
            let gpu_ptr = read_unaligned_at::<u64>(mat_block, 0x80).unwrap_or(0) as *mut u8;
            let count = read_unaligned_at::<u16>(mat_block, 0x9a).unwrap_or(0);
            if !cpu_ptr.is_null() && !gpu_ptr.is_null() && count != 0 {
                let alloc = crate::overrides::memory::global_allocator();
                let _ = upload_matrices(&alloc, cpu_ptr, gpu_ptr, count);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stages_64_byte_matrices_from_ram_to_vram() {
        let mut alloc = OverrideAllocator::new();
        let (ram, vram) = allocate_matrix_pair(&mut alloc, 2).unwrap();
        // SAFETY: `ram` and `vram` each hold 128 bytes.
        unsafe {
            core::ptr::write_bytes(ram as *mut u8, 0x3f, 128);
            let copied = upload_matrices(&alloc, ram as *const u8, vram as *mut u8, 2).unwrap();
            assert_eq!(copied, 128);
            assert!(core::slice::from_raw_parts(vram as *const u8, 128).iter().all(|&b| b == 0x3f));
        }
        alloc.release_all();
    }
}
