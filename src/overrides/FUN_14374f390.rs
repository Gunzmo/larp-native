//! Override for `FUN_14374f390` (`game.exe` VA `0x14374f390`, RVA `0x374f390`).
//!
//! Ghidra evidence:
//! - Size: 6421 bytes, 1 caller (`FUN_1443a4900`).
//! - Selects texture/trailmap pool budget `0x38400000` (900 MiB) or `0x1a400000` (420 MiB)
//!   when `DAT_148fcf920 != 0` (Series S), initializes the VRAM pool (`FUN_141962d10`), registers
//!   all 95 `_draw` passes (`FUN_1415f2230`), calls `FUN_145cdf040` (`depth_draw`, `water_draw`),
//!   looks up shader `"im"` (`0xe5df1b0`, `0xb15bfe22`, `0x4fa5d763`), and resolves 6 param hashes.
//!
//! PC override:
//! - Reserves the exact 420 MiB / 900 MiB VRAM pool, allocates the RAM pass descriptor table and
//!   populates every `(fnv1a_64(name), pass_id)` entry, populates `runtime_state().draw_passes`,
//!   calls `FUN_145cdf040::override_entry()`, and registers `"im"` and core graphics pixel-shader
//!   pipelines in Victory's host-arch cache.

use crate::overrides::FUN_145cdf040;
use crate::overrides::helpers::{
    FunctionOverride, ensure_arch_caches, fnv1a_64, register_pipeline_entry, runtime_state,
    write_unaligned_at, zero_mem,
};
use crate::overrides::memory::{
    AllocError, MemoryDomain, OverrideAllocator, PAGE_SIZE_64K, XMEM_GRAPHICS_FLAGS,
    XMEM_MEM_RESERVE, XMEM_PAGES_64K, XMEM_PAGE_READWRITE,
};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x14374f390;
pub const RVA: u32 = 0x374f390;
pub const NAME: &str = "FUN_14374f390";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::VramWithRamStaging;

pub const FULL_POOL_BYTES: usize = 0x3840_0000;
pub const REDUCED_POOL_BYTES: usize = 0x1a40_0000;

pub const PASS_NAMES: [&str; 95] = [
    "unlit_draw",
    "ld_draw",
    "shadtexture_ld_draw",
    "trailmapSurface_draw",
    "trailmapDeformData_draw",
    "trailmapPropGrassFlatten_draw",
    "trailmapPropDeepSurfaceFlatten_draw",
    "wdcascade_draw",
    "fading_wdcascade_draw",
    "shadtexture_wdcascade_draw",
    "topdown_wdcascade_draw",
    "waterreflection_draw",
    "waterreflectionalphaclip_draw",
    "waterreflectionalphacliptint_draw",
    "forwardmirror_draw",
    "deferredmirror_draw",
    "deferredmirroralphaclip_draw",
    "deferredmirrordecal_draw",
    "deferredmirrordecalalphaclip_draw",
    "cube_draw",
    "vehicleinteriordepthbounds_draw",
    "deepsurface_pxm_uav_draw",
    "deepsurface_uav_draw",
    "deepsurface_grassflatten_uav_draw",
    "deepsurface_prop_grassflatten_uav_draw",
    "deferredpacked_draw",
    "deferredcustom_draw",
    "windshieldwipermask_draw",
    "alphaTransmissionLiquidMask_draw",
    "alphaTransmission_draw",
    "alphaPrepass_draw",
    "alphaPrepass_vehicleglass_backface_draw",
    "alphaTransmissionSpatter_draw",
    "alphaTransmissionSpatter_vehicleglass_backface_draw",
    "alphaPrepassSpatter_draw",
    "alphaPrepassSpatter_vehicleglass_backface_draw",
    "vehicleglass_backface_draw",
    "alphaVehicleLodGlass_draw",
    "alphaPrepass_vehicleLodGlass_draw",
    "FPWeaponRedDot_draw",
    "FPWeaponRedDotMotionBlurMask_draw",
    "puddledetect_draw",
    "vxsvisibility_draw",
    "imposter_draw",
    "imposternodiscard_draw",
    "impostershadow_draw",
    "deferred_draw",
    "deferredalphaclip_draw",
    "deferredalphaclipaccumulation_draw",
    "deferredalphacliptint_draw",
    "decal_draw",
    "alphaTransmissiondecal_draw",
    "alphaTransmissionSpatterdecal_draw",
    "alphaPrepassdecal_draw",
    "alphaPrepassSpatterdecal_draw",
    "deferreduvspace_draw",
    "visibilityms_draw",
    "visibilitymsalphaclip_draw",
    "visibilitydepth_draw",
    "visibilitydepthalphaclip_draw",
    "deferred2gbuff_draw",
    "deferred2gbuff2pass_draw",
    "octaslod_draw",
    "octaslodwind_draw",
    "octaslodrez_draw",
    "vehiclevariation_draw",
    "propvehicle_draw",
    "vehicleLiveryOffOnly_draw",
    "vehicleLiveryOnDetailMapsOff_draw",
    "vehicleLiveryOffDetailMapsOff_draw",
    "vehicleLiveryOffComplexDirtOffDetailMapsOff_draw",
    "vehicleLiveryOffComplexDirtOff_draw",
    "vehicleFarAway_draw",
    "vehiclevariationNoDeformation_draw",
    "propvehicleNoDeformation_draw",
    "vehicleLiveryOffOnlyNoDeformation_draw",
    "vehicleLiveryOnDetailMapsOffNoDeformation_draw",
    "vehicleLiveryOffDetailMapsOffNoDeformation_draw",
    "vehicleLiveryOffComplexDirtOffDetailMapsOffNoDeformation_draw",
    "vehicleLiveryOffComplexDirtOffNoDeformation_draw",
    "vehicleFarAwayNoDeformation_draw",
    "vehicleNoDeformationOnly_draw",
    "reflectionparaboloid_draw",
    "entitymask_draw",
    "entitymask2_draw",
    "posonly_draw",
    "blurmask_draw",
    "glow_draw",
    "reflectiongbuffer_draw",
    "reflectiongbufferalphaclip_draw",
    "reflectiongbufferdecal_draw",
    "reflectiongbufferdecalalphaclip_draw",
    "depthonly_draw",
    "portal_prepass_stencil_culling_draw",
    "resolve_portal_reflection_draw",
];

pub const EXTRA_PASS_NAMES: [&str; 2] = [
    "resolve_mirror_reprojection_draw",
    "forwardstudio_draw",
];

pub const IM_SHADER_PARAM_HASHES: [u32; 7] = [
    0x4fa5_d763,
    0x6e87_25e4,
    0x0048_742c,
    0xe688_861e,
    0x3d71_7c13,
    0xa96f_368c,
    0x314b_8c17,
];

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Trailmap/render texture VRAM pool (420/900 MiB), 97 render pass registrations, and im shader setup",
};

pub const fn pool_budget_bytes(reduced: bool) -> usize {
    if reduced {
        REDUCED_POOL_BYTES
    } else {
        FULL_POOL_BYTES
    }
}

pub fn initialize_with(
    alloc: &mut OverrideAllocator,
    reserve_bytes: usize,
) -> Result<(usize, usize), AllocError> {
    let _ = ensure_arch_caches(None);
    let table_bytes = 0x1000usize;
    let ram = alloc.alloc_ram(
        table_bytes,
        16,
        OwnerKind::CpuHeap,
        VA,
        "FUN_14374f390_passes_ram",
    )?;
    let vram_kind = if cfg!(windows) {
        XMEM_PAGES_64K | XMEM_MEM_RESERVE
    } else {
        0
    };
    let vram = match alloc.alloc_vram(
        reserve_bytes.max(PAGE_SIZE_64K),
        PAGE_SIZE_64K,
        vram_kind,
        XMEM_GRAPHICS_FLAGS,
        XMEM_PAGE_READWRITE,
        OwnerKind::Texture,
        VA,
        "FUN_14374f390_pool_vram",
    ) {
        Ok(ptr) => ptr,
        Err(err) => {
            let _ = alloc.free_ram(ram);
            return Err(err);
        }
    };

    // SAFETY: `ram` owns `0x1000` writable bytes.
    unsafe {
        let ptr = ram as *mut u8;
        let _ = zero_mem(ptr, table_bytes);
        let _ = write_unaligned_at::<u64>(ptr, 0, vram as u64);
        let _ = write_unaligned_at::<u64>(ptr, 8, reserve_bytes as u64);
        for (idx, &name) in PASS_NAMES.iter().chain(EXTRA_PASS_NAMES.iter()).enumerate() {
            let off = 0x10 + idx * 16;
            if off + 16 <= table_bytes {
                let _ = write_unaligned_at::<u64>(ptr, off, fnv1a_64(name.as_bytes()));
                let _ = write_unaligned_at::<u32>(ptr, off + 8, idx as u32);
            }
        }
    }

    {
        let mut st = runtime_state();
        for (idx, &name) in PASS_NAMES.iter().chain(EXTRA_PASS_NAMES.iter()).enumerate() {
            st.draw_passes.insert(name.to_string(), idx as u8);
        }
    }
    let im_hash = fnv1a_64(b"im");
    register_pipeline_entry(im_hash, VA, 0xb15b_fe22, false, "im");
    register_pipeline_entry(
        fnv1a_64(b"deferred_draw"),
        VA,
        fnv1a_64(b"deferred_draw"),
        false,
        "deferred_draw",
    );
    register_pipeline_entry(
        fnv1a_64(b"forwardstudio_draw"),
        VA,
        fnv1a_64(b"forwardstudio_draw"),
        false,
        "forwardstudio_draw",
    );

    Ok((ram, vram))
}

/// C ABI override entry point matching `void FUN_14374f390(void)`.
pub extern "system" fn override_entry() {
    let mut alloc = crate::overrides::memory::global_allocator();
    let _ = initialize_with(
        &mut alloc,
        pool_budget_bytes(crate::overrides::memory::is_series_s()),
    );
    FUN_145cdf040::override_entry();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_all_draw_passes_and_im_pipeline() {
        let mut alloc = OverrideAllocator::new();
        let _ = initialize_with(&mut alloc, PAGE_SIZE_64K).unwrap();
        let st = runtime_state();
        assert!(st.draw_passes.contains_key("unlit_draw"));
        assert!(st.draw_passes.contains_key("deferred_draw"));
        assert!(st.draw_passes.contains_key("forwardstudio_draw"));
        assert!(st.pipelines.values().any(|p| p.label == "im"));
        alloc.release_all();
    }
}
