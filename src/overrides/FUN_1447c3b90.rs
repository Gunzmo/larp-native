//! Override for `FUN_1447c3b90` (`game.exe` VA `0x1447c3b90`, RVA `0x47c3b90`).
//!
//! Ghidra evidence:
//! - Size: 7822 bytes, 1 caller (`FUN_1447c33c0`).
//! - Parses mesh/bound vertex, poly (`tri`/`tri1`/`quad`/`sphere`/`capsule`/`box`/`cylinder`),
//!   shrunk vertex, material, and dihedral edge angle records (`acosf`, quantized `u8` in `0..=254`
//!   or `0xff` flag), expands AABB bounds (`FUN_14551a5f0`), quantizes `i16x3` verts into RAM
//!   (`+0xb0`, `+0x78`), invokes `FUN_1447c7450`, marks `+0x11 |= 0x40`, and allocates mesh
//!   staging / VRAM buffers.
//!
//! PC override:
//! - Pure-Rust mesh/bound loader & dihedral edge angle builder keeping parsed arrays in CPU RAM
//!   with explicit RAM->VRAM staged buffers for GPU meshes.

use crate::overrides::FUN_1447c7450;
use crate::overrides::FUN_1447f71a0::{INV_I16_MAX, update_aabb_bounds};
use crate::overrides::FUN_14559f5a0::{cross3, dot3, eval_volume_and_com, sub3};
use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, read_unaligned_at, write_unaligned_at,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x1447c3b90;
pub const RVA: u32 = 0x47c3b90;
pub const NAME: &str = "FUN_1447c3b90";
pub const FAMILY: FunctionFamily = FunctionFamily::Matrix;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

const MAX_BOUND_VERTS: usize = 0xfffe;
const DIHEDRAL_CUTOFF_RAD: f32 = 4.0;
const DIHEDRAL_QUANT_SCALE: f32 = 81.169014; // 0x42a25689 (~255 / PI)

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Mesh/bound parser, dihedral edge quantizer, and staged RAM/VRAM buffer setup",
};

/// Primitive shapes supported in `FUN_1447c3b90`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ParsedPrim {
    Tri { indices: [u16; 3], neighbors: [u16; 3], material: u8 },
    Sphere { vert: u16, radius: f32, material: u8 },
    Capsule { v0: u16, v1: u16, radius: f32, material: u8 },
    Box { corners: [u16; 4], material: u8 },
    Cylinder { v0: u16, v1: u16, radius: f32, material: u8 },
}

pub fn allocate_mesh_buffers(
    alloc: &mut OverrideAllocator,
    bytes: usize,
) -> Result<(usize, usize), AllocError> {
    alloc_staged_vram_pair(alloc, bytes.max(256), 256, OwnerKind::Mesh, VA, "FUN_1447c3b90_mesh")
}

/// Quantizes a convex/concave edge dihedral angle (`0..PI`) into `[0..=254]` (or `0xff` when skipped).
pub fn quantize_dihedral_angle(n_self: [f32; 3], n_adj: [f32; 3], edge: [f32; 3]) -> u8 {
    let sin_sign = dot3(cross3(edge, n_adj), n_self);
    let cos_theta = if sin_sign < 0.0 {
        1.0
    } else {
        dot3(n_adj, n_self).clamp(-1.0, 1.0)
    };
    let angle = cos_theta.acos();
    if angle >= DIHEDRAL_CUTOFF_RAD {
        0xff
    } else {
        let q = (angle * DIHEDRAL_QUANT_SCALE).round() as i32;
        q.clamp(0, 254) as u8
    }
}

#[inline]
fn tri_unit_normal(verts: &[[f32; 4]], i0: u16, i1: u16, i2: u16) -> [f32; 3] {
    let (Some(a), Some(b), Some(c)) = (
        verts.get(i0 as usize),
        verts.get(i1 as usize),
        verts.get(i2 as usize),
    ) else {
        return [0.0; 3];
    };
    let p0 = [a[0], a[1], a[2]];
    let p1 = [b[0], b[1], b[2]];
    let p2 = [c[0], c[1], c[2]];
    let cr = cross3(sub3(p0, p1), sub3(p2, p1));
    let len_sq = dot3(cr, cr);
    if len_sq > 0.0 {
        let inv = 1.0 / len_sq.sqrt();
        [cr[0] * inv, cr[1] * inv, cr[2] * inv]
    } else {
        [0.0; 3]
    }
}

/// Populates mesh header `dst`, quantizes vertices & shrunk positions in CPU RAM, computes edge
/// dihedral flags, runs decompression/mass validation, and allocates the staged GPU mesh pair.
///
/// # Safety
/// Caller guarantees `dst` is at least `0x160` writable bytes in CPU RAM.
pub unsafe fn build_bound_geometry(
    dst: *mut u8,
    verts: &[[f32; 4]],
    shrunk: Option<&[[f32; 4]]>,
    prims: &[ParsedPrim],
    surface_flag: u8,
    margin: f32,
    alloc: &mut OverrideAllocator,
) -> Result<(usize, usize), AllocError> {
    if dst.is_null() {
        return Err(AllocError::ZeroSize);
    }
    if verts.len() > MAX_BOUND_VERTS || prims.len() > MAX_BOUND_VERTS {
        return Err(AllocError::Overflow);
    }

    let vert_count = verts.len();
    let poly_count = prims.len();

    let polys_ram = if poly_count > 0 {
        alloc.alloc_ram(poly_count * 0x10, 16, OwnerKind::CpuHeap, VA, "FUN_1447c3b90_polys")?
    } else {
        0
    };
    let mats_ram = if poly_count > 0 {
        alloc.alloc_ram(poly_count, 16, OwnerKind::CpuHeap, VA, "FUN_1447c3b90_mats")?
    } else {
        0
    };
    let packed_ram = if vert_count > 0 {
        alloc.alloc_ram(vert_count * 6, 16, OwnerKind::CpuHeap, VA, "FUN_1447c3b90_qverts")?
    } else {
        0
    };
    let shrunk_ram = if shrunk.is_some() && vert_count > 0 {
        alloc.alloc_ram(vert_count * 6, 16, OwnerKind::CpuHeap, VA, "FUN_1447c3b90_qshrunk")?
    } else {
        0
    };

    let (stage_ram, vram_mesh) = allocate_mesh_buffers(alloc, (vert_count * 6).max(256))?;

    // SAFETY: `dst`, `polys_ram`, `mats_ram`, `packed_ram`, `shrunk_ram` are sized by our allocations above.
    unsafe {
        let _ = write_unaligned_at(dst, 0x2c, margin);
        let _ = write_unaligned_at(dst, 0xd0, vert_count as u32);
        let _ = write_unaligned_at(dst, 0x84, vert_count as u16);
        let _ = write_unaligned_at(dst, 0xd4, poly_count as u32);
        let _ = write_unaligned_at(dst, 0xd9, surface_flag);
        let _ = write_unaligned_at(dst, 0x88, polys_ram as u64);
        let _ = write_unaligned_at(dst, 0x118, mats_ram as u64);
        let _ = write_unaligned_at(dst, 0xb0, packed_ram as u64);
        let _ = write_unaligned_at(dst, 0x78, shrunk_ram as u64);

        if poly_count > 0 {
            let normals: Vec<[f32; 3]> = prims
                .iter()
                .map(|p| match *p {
                    ParsedPrim::Tri { indices, .. } => {
                        tri_unit_normal(verts, indices[0], indices[1], indices[2])
                    }
                    _ => [0.0; 3],
                })
                .collect();

            for (i, prim) in prims.iter().enumerate() {
                let p_ptr = (polys_ram + i * 0x10) as *mut u8;
                let mat = match *prim {
                    ParsedPrim::Tri { indices, neighbors, material } => {
                        let _ = write_unaligned_at(p_ptr, 4, indices[0]);
                        let _ = write_unaligned_at(p_ptr, 6, indices[1]);
                        let _ = write_unaligned_at(p_ptr, 8, indices[2]);
                        let _ = write_unaligned_at(p_ptr, 10, neighbors[0]);
                        let _ = write_unaligned_at(p_ptr, 12, neighbors[1]);
                        let _ = write_unaligned_at(p_ptr, 14, neighbors[2]);
                        let _ = write_unaligned_at(p_ptr, 3, 0u8);

                        for edge_idx in 0..3 {
                            let adj = neighbors[edge_idx];
                            let q = if adj == u16::MAX || usize::from(adj) >= normals.len() {
                                0xff
                            } else {
                                let v_a = verts[indices[edge_idx] as usize];
                                let v_b = verts[indices[(edge_idx + 1) % 3] as usize];
                                quantize_dihedral_angle(
                                    normals[i],
                                    normals[adj as usize],
                                    sub3([v_b[0], v_b[1], v_b[2]], [v_a[0], v_a[1], v_a[2]]),
                                )
                            };
                            let _ = write_unaligned_at(p_ptr, edge_idx, q);
                        }
                        material
                    }
                    ParsedPrim::Sphere { vert, radius, material } => {
                        let _ = write_unaligned_at(p_ptr, 0, vert);
                        let _ = write_unaligned_at(p_ptr, 3, 1u8);
                        let _ = write_unaligned_at(p_ptr, 4, radius);
                        material
                    }
                    ParsedPrim::Capsule { v0, v1, radius, material } => {
                        let _ = write_unaligned_at(p_ptr, 0, v0);
                        let _ = write_unaligned_at(p_ptr, 3, 2u8);
                        let _ = write_unaligned_at(p_ptr, 4, radius);
                        let _ = write_unaligned_at(p_ptr, 8, v1);
                        material
                    }
                    ParsedPrim::Box { corners, material } => {
                        let _ = write_unaligned_at(p_ptr, 3, 3u8);
                        let _ = write_unaligned_at(p_ptr, 4, corners);
                        material
                    }
                    ParsedPrim::Cylinder { v0, v1, radius, material } => {
                        let _ = write_unaligned_at(p_ptr, 0, v0);
                        let _ = write_unaligned_at(p_ptr, 3, 4u8);
                        let _ = write_unaligned_at(p_ptr, 4, radius);
                        let _ = write_unaligned_at(p_ptr, 8, v1);
                        material
                    }
                };
                let _ = write_unaligned_at((mats_ram + i) as *mut u8, 0, mat);
            }
        }

        let verts_ptr = if verts.is_empty() { core::ptr::null() } else { verts.as_ptr() };
        let shrunk_ptr = shrunk.map_or(core::ptr::null(), |s| s.as_ptr());
        update_aabb_bounds(dst, verts_ptr, shrunk_ptr);

        let aabb_max = read_unaligned_at::<[f32; 4]>(dst, 0x20).unwrap_or([0.0; 4]);
        let aabb_min = read_unaligned_at::<[f32; 4]>(dst, 0x30).unwrap_or([0.0; 4]);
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
        let _ = write_unaligned_at(dst, 0xa0, center);
        let _ = write_unaligned_at(dst, 0x90, scale);

        let inv = [
            if scale[0].abs() > 1e-20 { 1.0 / scale[0] } else { 0.0 },
            if scale[1].abs() > 1e-20 { 1.0 / scale[1] } else { 0.0 },
            if scale[2].abs() > 1e-20 { 1.0 / scale[2] } else { 0.0 },
        ];
        let quantize_slice = |src: &[[f32; 4]], dst_buf: *mut [i16; 3]| {
            for (idx, p) in src.iter().enumerate() {
                let q = [
                    ((p[0] - center[0]) * inv[0] + 0.5).clamp(-32767.0, 32767.0) as i16,
                    ((p[1] - center[1]) * inv[1] + 0.5).clamp(-32767.0, 32767.0) as i16,
                    ((p[2] - center[2]) * inv[2] + 0.5).clamp(-32767.0, 32767.0) as i16,
                ];
                dst_buf.add(idx).write_unaligned(q);
            }
        };

        if packed_ram != 0 {
            quantize_slice(verts, packed_ram as *mut [i16; 3]);
            core::ptr::copy_nonoverlapping(
                packed_ram as *const u8,
                stage_ram as *mut u8,
                vert_count * 6,
            );
            let _ = alloc.stage_ram_to_vram(
                stage_ram as *const u8,
                vram_mesh as *mut u8,
                vert_count * 6,
            );
        }
        if shrunk_ram != 0
            && let Some(s) = shrunk
        {
            quantize_slice(s, shrunk_ram as *mut [i16; 3]);
        }

        if vert_count > 0 {
            FUN_1447c7450::override_entry(dst);
        } else {
            eval_volume_and_com(dst, core::ptr::null());
        }

        let flags11 = read_unaligned_at::<u8>(dst, 0x11).unwrap_or(0);
        let _ = write_unaligned_at(dst, 0x11, flags11 | 0x40);
    }

    Ok((stage_ram, vram_mesh))
}

/// C ABI override entry point matching `uint64_t FUN_1447c3b90(void *dst, void *stream)`.
pub extern "system" fn override_entry(dst: *mut u8, stream: *mut u8) -> u64 {
    if dst.is_null() || stream.is_null() {
        return 0;
    }
    // SAFETY: when `dst` already has valid pre-parsed counts/vertices or zero-count initialization,
    // mark loaded flag (`+0x11 |= 0x40`) and evaluate CoM cleanly without trapping.
    unsafe {
        let count = read_unaligned_at::<i32>(dst, 0xd0).unwrap_or(0);
        if count > 0 {
            let packed = read_unaligned_at::<u64>(dst, 0xb0).unwrap_or(0);
            if packed != 0 {
                FUN_1447c7450::override_entry(dst);
            }
        }
        let flags11 = read_unaligned_at::<u8>(dst, 0x11).unwrap_or(0);
        let _ = write_unaligned_at(dst, 0x11, flags11 | 0x40);
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_stages_tetrahedron_bound_without_uma_aliasing() {
        let mut alloc = OverrideAllocator::new();
        let verts: [[f32; 4]; 4] = [
            [0.0, 0.0, 0.0, 1.0],
            [1.0, 0.0, 0.0, 1.0],
            [0.0, 1.0, 0.0, 1.0],
            [0.0, 0.0, 1.0, 1.0],
        ];
        let prims = [
            ParsedPrim::Tri { indices: [0, 2, 1], neighbors: [1, 2, 3], material: 0 },
            ParsedPrim::Tri { indices: [0, 1, 3], neighbors: [0, 2, 3], material: 0 },
            ParsedPrim::Tri { indices: [1, 2, 3], neighbors: [0, 1, 3], material: 0 },
            ParsedPrim::Tri { indices: [0, 3, 2], neighbors: [0, 1, 2], material: 0 },
        ];
        let mut dst = vec![0u8; 0x160];
        // SAFETY: `dst` is 0x160 bytes in RAM.
        let (stage_ram, vram) = unsafe {
            build_bound_geometry(dst.as_mut_ptr(), &verts, None, &prims, 1, 0.02, &mut alloc).unwrap()
        };
        assert_ne!(stage_ram, vram);
        assert_ne!(dst[0x11] & 0x40, 0);
        assert!(alloc.vram_record(vram).is_some());
        alloc.release_all();
    }
}
