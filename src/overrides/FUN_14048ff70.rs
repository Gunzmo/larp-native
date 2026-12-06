//! Override for `FUN_14048ff70` (`game.exe` VA `0x14048ff70`, RVA `0x48ff70`).
//!
//! Ghidra evidence:
//! - Size: 566 bytes, 1 caller (`FUN_1452a7f20`).
//! - Uses `LOCK XADD` on `*(u32*)(work_ctx + 0x28)` up to `*(u32*)(work_ctx[1] + 4)` to claim
//!   bone/instance jobs across worker threads, converts quaternion `+0x70`/`+0x7c` and translation
//!   `+0x60` into a row-major `4x4` transform, invokes `FUN_140491ec0`, and atomically marks the
//!   remapped bit (`FUN_140492e30`) in `work_ctx[3]` when bounds dirtied (`bounds_flag == 1`).
//!
//! PC override:
//! - Thread-safe CPU/RAM matrix hierarchy work-stealing loop driving [`crate::overrides::FUN_140491ec0`].

use core::sync::atomic::{AtomicU32, Ordering};

use crate::overrides::FUN_140491ec0::{quat_to_mat4, skin_instance};
use crate::overrides::helpers::{FunctionOverride, read_unaligned_at, write_unaligned_at};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x14048ff70;
pub const RVA: u32 = 0x48ff70;
pub const NAME: &str = "FUN_14048ff70";
pub const FAMILY: FunctionFamily = FunctionFamily::Matrix;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Thread-safe skeletal hierarchy job loop driving FUN_140491ec0",
};

/// Reimplementation of `FUN_140492e30(count, map_table, index)`.
///
/// # Safety
/// Caller guarantees `map_table` is readable for `count` `u16` entries when non-null.
pub unsafe fn remap_bone_dirty_index(count: u32, map_table: *const u16, index: u16) -> u16 {
    if !map_table.is_null() && u32::from(index) < count && index != u16::MAX {
        // SAFETY: `index < count` verified above.
        unsafe { map_table.add(index as usize).read_unaligned() }
    } else {
        u16::MAX
    }
}

/// C ABI override entry point matching `void FUN_14048ff70(void *work_ctx)`.
pub extern "system" fn override_entry(work_ctx: *mut u8) {
    if work_ctx.is_null() {
        return;
    }
    // SAFETY: caller passes `work_ctx` with valid layout (`[0]=ctrl, [1]=jobs, [2]=skin, [3]=dirty, [4]=mask, [5]=cursor`).
    unsafe {
        let ctrl = read_unaligned_at::<u64>(work_ctx, 0x00).unwrap_or(0) as *const u8;
        let jobs = read_unaligned_at::<u64>(work_ctx, 0x08).unwrap_or(0) as *const u8;
        let skin_state = read_unaligned_at::<u64>(work_ctx, 0x10).unwrap_or(0) as *mut u8;
        let dirty_bitset = read_unaligned_at::<u64>(work_ctx, 0x18).unwrap_or(0) as *mut u32;
        let skin_mask = read_unaligned_at::<u64>(work_ctx, 0x20).unwrap_or(0) as *const u32;
        if ctrl.is_null() || jobs.is_null() || skin_state.is_null() {
            return;
        }

        let job_count = read_unaligned_at::<u32>(jobs, 0x04).unwrap_or(0);
        let job_ptrs = read_unaligned_at::<u64>(jobs, 0x08).unwrap_or(0) as *const *const u16;
        if job_count == 0 || job_ptrs.is_null() {
            return;
        }

        let sk_desc = read_unaligned_at::<u64>(ctrl, 0x78).unwrap_or(0) as *const u8;
        let xform_base = read_unaligned_at::<u64>(ctrl, 0x110).unwrap_or(0) as *const u8;
        let base_bones = read_unaligned_at::<u64>(ctrl, 0x140).unwrap_or(0) as *const u8;
        if sk_desc.is_null() || xform_base.is_null() {
            return;
        }
        let bone_map = read_unaligned_at::<u64>(sk_desc, 0x80).unwrap_or(0) as *const u8;
        let inst_array = read_unaligned_at::<u64>(sk_desc, 0x90).unwrap_or(0) as *const u8;
        if bone_map.is_null() || inst_array.is_null() {
            return;
        }

        let flag8 = read_unaligned_at::<u8>(work_ctx, 0x2c).unwrap_or(0);
        let flag9 = read_unaligned_at::<u8>(work_ctx, 0x2d).unwrap_or(0);
        let param10 = read_unaligned_at::<u8>(work_ctx, 0x2e).unwrap_or(0);
        let param11 = read_unaligned_at::<u8>(work_ctx, 0x2f).unwrap_or(0);
        let out_dirty = work_ctx.add(0x30);
        let out_updated = work_ctx.add(0x31);

        let remap_count = read_unaligned_at::<u32>(ctrl, 0x17c).unwrap_or(0);
        let remap_table = read_unaligned_at::<u64>(ctrl, 0x180).unwrap_or(0) as *const u16;

        let cursor = &*(work_ctx.add(0x28) as *const AtomicU32);
        loop {
            let idx = cursor.fetch_add(1, Ordering::AcqRel);
            if idx >= job_count {
                break;
            }
            let pair = job_ptrs.add(idx as usize).read_unaligned();
            if pair.is_null() {
                continue;
            }
            let inst_idx = pair.read_unaligned();
            let entry_idx = pair.add(1).read_unaligned() as usize;
            let inst_entry = inst_array.add(entry_idx * 0x30);
            let raw_slot = (read_unaligned_at::<u16>(inst_entry, 0x0e).unwrap_or(0) & 0x3ff) as usize;
            let bone_idx = read_unaligned_at::<u16>(bone_map, 4 + raw_slot * 0x0c).unwrap_or(0) as usize;

            let xform_ptr = xform_base.add(bone_idx * 0x80);
            let t = read_unaligned_at::<[f32; 4]>(xform_ptr, 0x60).unwrap_or([0.0, 0.0, 0.0, 1.0]);
            let q = read_unaligned_at::<[f32; 4]>(xform_ptr, 0x70).unwrap_or([0.0, 0.0, 0.0, 1.0]);
            let local_mat = quat_to_mat4(q, t);

            let do_skin = if skin_mask.is_null() {
                0u8
            } else {
                let word = skin_mask.add((inst_idx >> 5) as usize).read_unaligned();
                u8::from(((word >> (inst_idx & 0x1f)) & 1) != 0)
            };

            let mut bounds_flag = 0u8;
            skin_instance(
                skin_state,
                u64::from(inst_idx),
                sk_desc,
                inst_entry,
                do_skin,
                &raw const local_mat,
                base_bones,
                flag8,
                flag9,
                param10,
                param11,
                out_dirty,
                out_updated,
                &raw mut bounds_flag,
            );

            if bounds_flag == 1 && !dirty_bitset.is_null() {
                let mapped = remap_bone_dirty_index(remap_count, remap_table, inst_idx);
                if mapped != u16::MAX {
                    let slot = &*(dirty_bitset.add((mapped >> 5) as usize) as *const AtomicU32);
                    slot.fetch_or(1u32 << (mapped & 0x1f), Ordering::AcqRel);
                }
                let _ = write_unaligned_at(work_ctx, 0x32, 1u8);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumes_job_queue_and_updates_skin_matrix() {
        let mut mat_array = [[[0.0f32; 4]; 4]; 2];
        let mut skin_state = vec![0u8; 0xa0];
        let mut sk_desc = vec![0u8; 0xa0];
        let mut bone_map = [0u16; 16];
        bone_map[2] = 0; // offset 4 -> bone index 0
        let mut inst_array = [0u8; 0x30];
        inst_array[0x0e..0x10].copy_from_slice(&0u16.to_le_bytes());

        let mut xform_base = [0u8; 0x80];
        // SAFETY: initializing local test buffers within array bounds.
        unsafe {
            write_unaligned_at(xform_base.as_mut_ptr(), 0x60, [5.0f32, 6.0, 7.0, 1.0]);
            write_unaligned_at(xform_base.as_mut_ptr(), 0x70, [0.0f32, 0.0, 0.0, 1.0]);
            write_unaligned_at(inst_array.as_mut_ptr(), 0x00, [1.0f32, 1.0, 1.0, 1.0]);
            write_unaligned_at(inst_array.as_mut_ptr(), 0x10, [0.0f32, 0.0, 0.0, 1.0]);
            write_unaligned_at(sk_desc.as_mut_ptr(), 0x80, bone_map.as_ptr() as u64);
            write_unaligned_at(sk_desc.as_mut_ptr(), 0x90, inst_array.as_ptr() as u64);
            write_unaligned_at(skin_state.as_mut_ptr(), 0x78, mat_array.as_mut_ptr() as u64);
        }

        let mut ctrl = vec![0u8; 0x190];
        // SAFETY: `ctrl` holds 0x190 bytes.
        unsafe {
            write_unaligned_at(ctrl.as_mut_ptr(), 0x78, sk_desc.as_ptr() as u64);
            write_unaligned_at(ctrl.as_mut_ptr(), 0x110, xform_base.as_ptr() as u64);
        }

        let job0 = [0u16, 0u16];
        let job_ptrs = [job0.as_ptr()];
        let mut jobs = [0u8; 0x10];
        // SAFETY: `jobs` holds 0x10 bytes.
        unsafe {
            write_unaligned_at(jobs.as_mut_ptr(), 0x04, 1u32);
            write_unaligned_at(jobs.as_mut_ptr(), 0x08, job_ptrs.as_ptr() as u64);
        }

        let mut work_ctx = vec![0u8; 0x40];
        // SAFETY: `work_ctx` holds 0x40 bytes.
        unsafe {
            write_unaligned_at(work_ctx.as_mut_ptr(), 0x00, ctrl.as_ptr() as u64);
            write_unaligned_at(work_ctx.as_mut_ptr(), 0x08, jobs.as_ptr() as u64);
            write_unaligned_at(work_ctx.as_mut_ptr(), 0x10, skin_state.as_mut_ptr() as u64);
            write_unaligned_at(work_ctx.as_mut_ptr(), 0x2c, 1u8); // update_xform
        }

        override_entry(work_ctx.as_mut_ptr());
        assert_eq!(mat_array[0][3], [6.0, 7.0, 8.0, 1.0]);
        assert_eq!(work_ctx[0x30], 1);
    }
}
