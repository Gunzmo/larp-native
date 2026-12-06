//! Override for `FUN_1447d2e80` (`game.exe` VA `0x1447d2e80`, RVA `0x47d2e80`).
//!
//! Ghidra evidence:
//! - Size: 114 bytes, 1 caller (`FUN_1447d2980`).
//! - Calls `FUN_14559f5a0`, evaluates box/shell inertia around `param_1 + 0x50` with padding
//!   `2 * *(f32*)(param_1 + 0x2c)`, and blends `[Ix, Iy, Iz]` into `param_1 + 0x60` (`vblendps(..., 8)`
//!   preserving the `w` component).
//!
//! PC override:
//! - Pure CPU/RAM bounding inertia and sphere/CoM update preserving the `w` component.

use crate::overrides::FUN_14559f5a0;
use crate::overrides::helpers::{FunctionOverride, read_unaligned_at, write_unaligned_at};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x1447d2e80;
pub const RVA: u32 = 0x47d2e80;
pub const NAME: &str = "FUN_1447d2e80";
pub const FAMILY: FunctionFamily = FunctionFamily::Matrix;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Open-mesh / primitive inertia update preserving volume w component in RAM",
};

/// Blends new `[x, y, z]` into `existing[0..3]` while keeping `existing[3]`.
pub const fn blend_xyz_preserve_w(new_xyz: [f32; 4], existing: [f32; 4]) -> [f32; 4] {
    [new_xyz[0], new_xyz[1], new_xyz[2], existing[3]]
}

/// Estimates specific inertia moments from `(aabb_max - aabb_min)` and margin/radius, normalized.
pub fn estimate_normalized_extents_inertia(
    aabb_max: [f32; 4],
    aabb_min: [f32; 4],
    diameter_pad: f32,
) -> [f32; 4] {
    let sx = (aabb_max[0] - aabb_min[0]).abs().max(diameter_pad.abs());
    let sy = (aabb_max[1] - aabb_min[1]).abs().max(diameter_pad.abs());
    let sz = (aabb_max[2] - aabb_min[2]).abs().max(diameter_pad.abs());
    let ix = (sy * sy + sz * sz) * (1.0 / 12.0);
    let iy = (sx * sx + sz * sz) * (1.0 / 12.0);
    let iz = (sx * sx + sy * sy) * (1.0 / 12.0);
    let len = (ix * ix + iy * iy + iz * iz).sqrt();
    if len < 1e-6 {
        [1.0, 1.0, 1.0, 1.0]
    } else {
        let inv = 1.0 / len;
        [ix * inv, iy * inv, iz * inv, 1.0]
    }
}

/// C ABI override entry point matching `void FUN_1447d2e80(void *obj, const void *verts)`.
pub extern "system" fn override_entry(obj: *mut u8, verts: *const u8) {
    if obj.is_null() {
        return;
    }
    // SAFETY: caller supplies `obj` (>= 0xe0 bytes) and optional vertex pointer `verts`.
    unsafe {
        if !verts.is_null() {
            FUN_14559f5a0::eval_volume_and_com(obj, verts.cast());
        }
        let aabb_max = read_unaligned_at::<[f32; 4]>(obj, 0x20).unwrap_or([0.0; 4]);
        let aabb_min = read_unaligned_at::<[f32; 4]>(obj, 0x30).unwrap_or([0.0; 4]);
        let margin = read_unaligned_at::<f32>(obj, 0x2c).unwrap_or(0.0);
        let existing = read_unaligned_at::<[f32; 4]>(obj, 0x60).unwrap_or([0.0; 4]);
        let est = estimate_normalized_extents_inertia(aabb_max, aabb_min, margin * 2.0);
        let blended = blend_xyz_preserve_w(est, existing);
        let _ = write_unaligned_at(obj, 0x60, blended);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blends_moment_preserving_existing_volume_w() {
        let mut obj = vec![0u8; 0xe0];
        // SAFETY: `obj` is 0xe0 bytes.
        unsafe {
            write_unaligned_at(obj.as_mut_ptr(), 0x20, [2.0f32, 2.0, 2.0, 0.05]);
            write_unaligned_at(obj.as_mut_ptr(), 0x30, [-2.0f32, -2.0, -2.0, 0.0]);
            write_unaligned_at(obj.as_mut_ptr(), 0x60, [0.0f32, 0.0, 0.0, 7.5]);
        }
        override_entry(obj.as_mut_ptr(), core::ptr::null());
        // SAFETY: reading back initialized header fields.
        let res = unsafe { read_unaligned_at::<[f32; 4]>(obj.as_ptr(), 0x60).unwrap() };
        assert_eq!(res[3], 7.5);
        assert!(res[0] > 0.5 && (res[0] - res[1]).abs() < 1e-5);
    }
}
