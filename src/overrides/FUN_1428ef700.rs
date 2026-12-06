//! Override for `FUN_1428ef700` (`game.exe` VA `0x1428ef700`, RVA `0x28ef700`).
//!
//! Ghidra evidence:
//! - Size: 3850 bytes, 0 direct callers (dispatch callback).
//! - Configures FidelityFX (`ffxDispatch`) frame parameters on `ctx + 0x158..+0x1b8` (render and
//!   display `[w, h, 1.0/w, 1.0/h]` floats, active jitter `[jx, jy]`, motion vector flag, frame
//!   history index `% *(u32*)(ctx + 0x10c)`), prepares constant/history dispatch buffers, and
//!   populates the `0x38`-byte (`7 * u64`) output summary descriptor in `out`.
//!
//! PC override:
//! - Ensures host-arch shader/pipeline caches are active for `"ffxDispatch"`, writes render and
//!   display resolution + inverse floats + jitter + frame index into `ctx`, allocates dispatch
//!   staging (RAM) & CB (VRAM), and fills `out`.

use crate::overrides::helpers::{
    FunctionOverride, alloc_staged_vram_pair, ensure_arch_caches, fnv1a_64, read_unaligned_at,
    register_pipeline_entry, write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x1428ef700;
pub const RVA: u32 = 0x28ef700;
pub const NAME: &str = "FUN_1428ef700";
pub const FAMILY: FunctionFamily = FunctionFamily::ShaderDispatch;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "FidelityFX dispatch parameter staging (RAM) and GPU compute binding (VRAM)",
};

pub fn prepare_ffx_dispatch(alloc: &mut OverrideAllocator) -> Result<(usize, usize), AllocError> {
    alloc_staged_vram_pair(
        alloc,
        0x200,
        256,
        OwnerKind::ComputeDispatch,
        VA,
        "FUN_1428ef700_ffx",
    )
}

/// C ABI override entry point matching `void* FUN_1428ef700(void *ctx, void *out, void *params)`.
pub extern "system" fn override_entry(
    ctx: *mut u8,
    out: *mut u8,
    params: *const u64,
) -> *mut u8 {
    let _ = ensure_arch_caches(None);
    let ffx_hash = fnv1a_64(b"ffxDispatch");
    register_pipeline_entry(ffx_hash, VA, 0, true, "ffxDispatch");

    if ctx.is_null() {
        return out;
    }

    let mut alloc = crate::overrides::memory::global_allocator();
    let cb_pair = prepare_ffx_dispatch(&mut alloc).ok();

    // SAFETY: Caller passes readable/writable `ctx` (`>= 0x1c0` bytes) and optional `out`/`params`.
    unsafe {
        let render_w = read_unaligned_at::<u32>(ctx, 0xf8).unwrap_or(1920).max(1) as f32;
        let render_h = read_unaligned_at::<u32>(ctx, 0xfc).unwrap_or(1080).max(1) as f32;
        let disp_w = read_unaligned_at::<u32>(ctx, 0x100).unwrap_or(1920).max(1) as f32;
        let disp_h = read_unaligned_at::<u32>(ctx, 0x104).unwrap_or(1080).max(1) as f32;

        let jitter_x = read_unaligned_at::<f32>(ctx, 0x118).unwrap_or(0.0);
        let jitter_y = read_unaligned_at::<f32>(ctx, 0x120).unwrap_or(0.0);

        let frame_idx = read_unaligned_at::<u32>(ctx, 0x108).unwrap_or(0);
        let history_len = read_unaligned_at::<u32>(ctx, 0x10c).unwrap_or(0);
        if history_len != 0 {
            let _ = write_unaligned_at::<u32>(ctx, 0x110, frame_idx % history_len);
        }
        let _ = write_unaligned_at::<u32>(ctx, 0x108, frame_idx.wrapping_add(1));

        if read_unaligned_at::<u8>(ctx, 0x14b).unwrap_or(0) == 1 {
            // Render resolution vector: [w, h, 1.0/w, 1.0/h] at ctx + 0x158
            let _ = write_unaligned_at::<f32>(ctx, 0x158, render_w);
            let _ = write_unaligned_at::<f32>(ctx, 0x15c, render_h);
            let _ = write_unaligned_at::<f32>(ctx, 0x160, 1.0 / render_w);
            let _ = write_unaligned_at::<f32>(ctx, 0x164, 1.0 / render_h);

            // Display resolution vector: [w, h, 1.0/w, 1.0/h] at ctx + 0x178
            let _ = write_unaligned_at::<f32>(ctx, 0x178, disp_w);
            let _ = write_unaligned_at::<f32>(ctx, 0x17c, disp_h);
            let _ = write_unaligned_at::<f32>(ctx, 0x180, 1.0 / disp_w);
            let _ = write_unaligned_at::<f32>(ctx, 0x184, 1.0 / disp_h);

            let _ = write_unaligned_at::<f32>(ctx, 0x198, jitter_x);
            let _ = write_unaligned_at::<f32>(ctx, 0x19c, jitter_y);

            if !params.is_null() {
                let pbytes = params.cast::<u8>();
                let reset_flag = read_unaligned_at::<u8>(pbytes, 0x60).unwrap_or(0);
                let quality_flag = read_unaligned_at::<u8>(pbytes, 0x3e).unwrap_or(0);
                let _ = write_unaligned_at::<u32>(ctx, 0x1a0, u32::from(reset_flag));
                let _ = write_unaligned_at::<u32>(ctx, 0x1b8, u32::from(quality_flag));
            }
        }

        if let Some((ram_cb, vram_cb)) = cb_pair {
            let rptr = ram_cb as *mut u8;
            let _ = zero_mem(rptr, 0x200);
            let _ = write_unaligned_at::<f32>(rptr, 0x00, render_w);
            let _ = write_unaligned_at::<f32>(rptr, 0x04, render_h);
            let _ = write_unaligned_at::<f32>(rptr, 0x08, 1.0 / render_w);
            let _ = write_unaligned_at::<f32>(rptr, 0x0c, 1.0 / render_h);
            let _ = write_unaligned_at::<f32>(rptr, 0x10, disp_w);
            let _ = write_unaligned_at::<f32>(rptr, 0x14, disp_h);
            let _ = write_unaligned_at::<f32>(rptr, 0x18, jitter_x);
            let _ = write_unaligned_at::<f32>(rptr, 0x1c, jitter_y);
            let _ = write_unaligned_at::<u32>(rptr, 0x20, frame_idx);
            let _ = write_unaligned_at::<u64>(rptr, 0x28, vram_cb as u64);
            let _ = alloc.stage_ram_to_vram(rptr, vram_cb as *mut u8, 0x200);
        }

        if !out.is_null() {
            let _ = zero_mem(out, 0x38);
            let _ = write_unaligned_at::<u64>(out, 0x00, read_unaligned_at::<u64>(ctx, 0xf8).unwrap_or(0));
            let _ = write_unaligned_at::<u64>(out, 0x08, read_unaligned_at::<u64>(ctx, 0x100).unwrap_or(0));
            let _ = write_unaligned_at::<u32>(out, 0x10, frame_idx);
            let _ = write_unaligned_at::<f32>(out, 0x14, jitter_x);
            let _ = write_unaligned_at::<f32>(out, 0x18, jitter_y);
            if let Some((_, vram_cb)) = cb_pair {
                let _ = write_unaligned_at::<u64>(out, 0x20, vram_cb as u64);
            }
            let _ = write_unaligned_at::<u64>(out, 0x30, ffx_hash);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_inverse_resolutions_and_advances_frame_counter() {
        let mut ctx = [0u8; 0x200];
        let mut out = [0u64; 7];
        // SAFETY: `ctx` and `out` own writable stack buffers.
        unsafe {
            let _ = write_unaligned_at::<u32>(ctx.as_mut_ptr(), 0xf8, 1280);
            let _ = write_unaligned_at::<u32>(ctx.as_mut_ptr(), 0xfc, 720);
            let _ = write_unaligned_at::<u32>(ctx.as_mut_ptr(), 0x100, 2560);
            let _ = write_unaligned_at::<u32>(ctx.as_mut_ptr(), 0x104, 1440);
            let _ = write_unaligned_at::<u32>(ctx.as_mut_ptr(), 0x108, 3);
            let _ = write_unaligned_at::<u32>(ctx.as_mut_ptr(), 0x10c, 2);
            let _ = write_unaligned_at::<u8>(ctx.as_mut_ptr(), 0x14b, 1);

            let ret = override_entry(
                ctx.as_mut_ptr(),
                out.as_mut_ptr().cast::<u8>(),
                core::ptr::null(),
            );
            assert_eq!(ret, out.as_mut_ptr().cast::<u8>());
            assert_eq!(read_unaligned_at::<u32>(ctx.as_ptr(), 0x108), Some(4));
            assert_eq!(read_unaligned_at::<u32>(ctx.as_ptr(), 0x110), Some(1));
            assert!((read_unaligned_at::<f32>(ctx.as_ptr(), 0x160).unwrap() - (1.0 / 1280.0)).abs() < 1e-6);
            assert_ne!(out[4], 0);
        }
    }
}
