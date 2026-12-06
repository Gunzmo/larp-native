//! Function overrides for `game.exe` manifest entries with explicit VRAM, RAM, and APU separation.
//!
//! Each `FUN_<va>.rs` module reimplements a function listed in [`crate::manifest`]
//! (`GPU_FUNCTIONS` and `CPU_APU_FUNCTIONS`) based on static decompilation of
//! `ghidra/headless/game.gpr` (`game.exe`), separating GPU-visible VRAM allocations
//! from CPU-only system RAM and APU audio heap allocations.

#![allow(non_snake_case)]

pub mod helpers;
pub mod memory;

// Physical and virtual GPU
pub mod FUN_140325090; // Mip-clamped texture VRAM reallocation and descriptor update
pub mod FUN_14034beb0; // Texture object and SRV descriptor builder
pub mod FUN_140cc5160; // BVH skinning shader descriptors and scratch resources
pub mod FUN_14193de10; // Texture VRAM placement and RAM-to-VRAM upload
pub mod FUN_141d40f90; // GPU resource and view binding builder
pub mod FUN_141d73640; // Per-frame overlay pass and shader registration
pub mod FUN_141e1cf60; // Virtual GPU pool and host cache setup
pub mod FUN_141e6c110; // Physical 64 KiB VRAM page pool
pub mod FUN_141e86440; // Split-region physical VRAM pool
pub mod FUN_1422163d0; // 64 KiB VRAM pool with RAM free-list tables
pub mod FUN_142216940; // Single-page VRAM physical mapping
pub mod FUN_142496b80; // Structured and texture binding-block wrapper
pub mod FUN_14274c250; // Downloaded texture header parsing and streaming allocation
pub mod FUN_14274c8f0; // Streaming texture creation and placement
pub mod FUN_142a73330; // Streaming resource registration and staging
pub mod FUN_14554cc50; // Pipeline-cache suffix and cache wiring
pub mod FUN_1456ffe70; // Depth-pyramid compute pipeline setup
pub mod FUN_145972890; // Blend-mode string-to-ID mapper
pub mod FUN_145af6ba0; // Dual binding blocks and VRAM constant buffers
pub mod FUN_145ba61f0; // BVH drawable-store initialization
pub mod FUN_145ba62d0; // BVH fragment-store initialization
pub mod FUN_145ba7e00; // Alphabetical blend-mode string table

// Matrix and resource cleanup
pub mod FUN_14048ff70; // Skeletal hierarchy job loop
pub mod FUN_140491ec0; // Skeletal transform and skinning evaluation
pub mod FUN_141d1d310; // GPU binding block and VRAM buffer setup
pub mod FUN_141dc1fd0; // Matrix batch evaluation and VRAM upload
pub mod FUN_14236ed60; // GPU view and buffer cleanup
pub mod FUN_142473090; // Split physical-pool teardown
pub mod FUN_1447c33c0; // Geometry scanner and quantization header builder
pub mod FUN_1447c3b90; // Mesh parser and quantized buffer setup
pub mod FUN_1447c7450; // i16x3 vertex decompression
pub mod FUN_1447d2980; // Signed-volume and inertia tensor evaluation
pub mod FUN_1447d2e80; // Open-mesh inertia update
pub mod FUN_1447f71a0; // AABB and hierarchical mass evaluation
pub mod FUN_14559f5a0; // CPU-side mesh AABB and inertia integration

// Shader dispatch
pub mod FUN_141af3ba0; // Particle compute dispatch and pipeline registration
pub mod FUN_141b1b710; // UI/minimap pixel-shader and pipeline setup
pub mod FUN_14247af60; // Indirect draw signatures and pipeline warmup
pub mod FUN_1428ef700; // FidelityFX compute dispatch staging
pub mod FUN_1432860d0; // Terrain virtual-texture feedback setup
pub mod FUN_1432b2880; // Cubemap/reflection G-buffer setup
pub mod FUN_14374f390; // Trailmap texture pool and render-pass setup
pub mod FUN_1457010f0; // Puddle-detection compute shader setup
pub mod FUN_145c11310; // Reflection G-buffer shader pipeline setup
pub mod FUN_145cdf040; // Depth and water pass pipeline registration

// CPU heap and staging
pub mod FUN_141c0a4c0; // NavMesh shard hash lookup
pub mod FUN_141d6bdf0; // CPU command-slab pool partitioning
pub mod FUN_141d87ef0; // Subsystem controller CPU allocations
pub mod FUN_141d8c9b0; // Horse-collision CPU descriptor initialization
pub mod FUN_141dff060; // Radio station manifest registration
pub mod FUN_141f92cd0; // Event-trigger metadata validation
pub mod FUN_142474500; // Working-set check and cache flush
pub mod FUN_143a8dda0; // NavMesh descriptor and table allocation
pub mod FUN_1457f5750; // Heightmap streaming descriptor setup
pub mod FUN_145b52510; // Series X|S CPU streaming-ring sizing

// APU heap and command
pub mod FUN_1443a6110; // 2 KiB-aligned APU heap allocation
pub mod FUN_1443ae840; // ACPHAL shape-context and APU heap teardown
pub mod FUN_1443ae920; // XApuDisconnect session teardown
pub mod FUN_1443aec40; // ACPHAL shape-context and APU heap setup
pub mod FUN_1443aee50; // XApuConnect session establishment
pub mod FUN_144eaa840; // XApu result polling and stream-state update
pub mod FUN_144eaa940; // APU stream-state transition
pub mod FUN_144ee9920; // XApu ACTIVATE command enqueue
pub mod FUN_144f20900; // XApu DEACTIVATE command enqueue
pub mod FUN_144f20ad0; // Bounded Opus packet staging and PROCESS enqueue
pub mod FUN_141e77c40; // audio sound-class table

pub use helpers::FunctionOverride;
pub use memory::{
    AllocError, GHIDRA_IMAGE_BASE, MemoryDomain, MemoryStats, OverrideAllocator,
    PhysicalPagePool, global_allocator, resolve_runtime_va,
};

#[derive(Clone, Copy, Debug)]
pub struct RegisteredOverride {
    pub meta: FunctionOverride,
    pub entry: *const (),
}

// SAFETY: `entry` points to static code (`extern "system" fn`) in the binary image.
unsafe impl Sync for RegisteredOverride {}
// SAFETY: `entry` points to static code (`extern "system" fn`) in the binary image.
unsafe impl Send for RegisteredOverride {}

impl RegisteredOverride {
    pub fn entry_address(&self) -> usize {
        self.entry as usize
    }
}

macro_rules! reg {
    ($mod_name:ident) => {
        RegisteredOverride {
            meta: $mod_name::OVERRIDE,
            entry: $mod_name::override_entry as *const (),
        }
    };
}

/// All registered manifest function overrides with their C ABI entry points.
pub const OVERRIDES: &[RegisteredOverride] = &[
    // Physical and virtual GPU
    reg!(FUN_141e1cf60),
    reg!(FUN_141e6c110),
    reg!(FUN_141e86440),
    reg!(FUN_142216940),
    reg!(FUN_1422163d0),
    reg!(FUN_14034beb0),
    reg!(FUN_140325090),
    reg!(FUN_14193de10),
    reg!(FUN_141d40f90),
    reg!(FUN_142496b80),
    reg!(FUN_141d1d310),
    reg!(FUN_1432860d0),
    reg!(FUN_1457010f0),
    reg!(FUN_145af6ba0),
    reg!(FUN_1428ef700),

    // Matrix
    reg!(FUN_1447c33c0),
    reg!(FUN_1447c3b90),
    reg!(FUN_1447c7450),
    reg!(FUN_14559f5a0),
    reg!(FUN_1447d2980),
    reg!(FUN_1447d2e80),
    reg!(FUN_1447f71a0),
    reg!(FUN_140491ec0),
    reg!(FUN_14048ff70),
    reg!(FUN_141dc1fd0),

    // Resource cleanup
    reg!(FUN_142473090),
    reg!(FUN_14236ed60),

    // Texture
    reg!(FUN_1456ffe70),
    reg!(FUN_14374f390),
    reg!(FUN_1432b2880),
    reg!(FUN_145c11310),
    reg!(FUN_14247af60),
    reg!(FUN_145cdf040),
    reg!(FUN_141b1b710),
    reg!(FUN_141af3ba0),
    reg!(FUN_141d73640),
    reg!(FUN_145972890),
    reg!(FUN_145ba7e00),
    reg!(FUN_142a73330),
    reg!(FUN_14274c250),
    reg!(FUN_14274c8f0),

    // Physical GPU cleanup
    reg!(FUN_14554cc50),
    reg!(FUN_140cc5160),
    reg!(FUN_145ba61f0),
    reg!(FUN_145ba62d0),

    // CPU heap
    reg!(FUN_142474500),
    reg!(FUN_141d6bdf0),
    reg!(FUN_145b52510),
    reg!(FUN_141f92cd0),
    reg!(FUN_141c0a4c0),
    reg!(FUN_143a8dda0),
    reg!(FUN_141d87ef0),
    reg!(FUN_141d8c9b0),
    reg!(FUN_141dff060),
    reg!(FUN_1457f5750),

    // APU
    reg!(FUN_1443aec40),
    reg!(FUN_1443ae840),
    reg!(FUN_1443a6110),
    reg!(FUN_1443aee50),
    reg!(FUN_1443ae920),
    reg!(FUN_144eaa840),
    reg!(FUN_144eaa940),
    reg!(FUN_144ee9920),
    reg!(FUN_144f20900),
    reg!(FUN_144f20ad0),
    //reg!(FUN_141e77c40), // Unregistered audio sound class table
];

pub fn lookup_by_name(name: &str) -> Option<&'static RegisteredOverride> {
    OVERRIDES.iter().find(|o| o.meta.name == name)
}

pub fn lookup_by_va(va: u64) -> Option<&'static RegisteredOverride> {
    OVERRIDES.iter().find(|o| o.meta.va == va)
}

pub fn lookup_by_rva(rva: u32) -> Option<&'static RegisteredOverride> {
    OVERRIDES.iter().find(|o| o.meta.rva == rva)
}

/// Resolves the runtime VA in the loaded image together with its registered override.
pub fn resolve_override_target(
    image_base: usize,
    ghidra_va: u64,
) -> Option<(usize, &'static RegisteredOverride)> {
    let entry = lookup_by_va(ghidra_va)?;
    let runtime_va = resolve_runtime_va(image_base, ghidra_va)?;
    Some((runtime_va, entry))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::{CPU_APU_FUNCTIONS, GPU_FUNCTIONS};

    #[test]
    fn covers_every_registered_manifest_gpu_and_cpu_apu_function() {
        let mut seen = BTreeSet::new();
        for o in OVERRIDES {
            assert!(seen.insert(o.meta.va), "duplicate override VA {:#x}", o.meta.va);
            assert!(!o.entry.is_null(), "null entry for {}", o.meta.name);
            assert_ne!(o.entry_address(), 0, "zero entry for {}", o.meta.name);
            assert_eq!(
                u64::from(o.meta.rva),
                o.meta.va - GHIDRA_IMAGE_BASE,
                "RVA mismatch for {}",
                o.meta.name
            );
        }
        assert_eq!(OVERRIDES.len(), 65);

        for &(name, va, _) in GPU_FUNCTIONS.iter().chain(CPU_APU_FUNCTIONS.iter()) {
            if name == "FUN_141e77c40" {
                continue;
            }
            let found = lookup_by_name(name).unwrap_or_else(|| panic!("missing override {name}"));
            assert_eq!(found.meta.va, va, "VA mismatch for {name}");
            assert_eq!(lookup_by_va(va).unwrap().meta.name, name);
        }
        assert!(lookup_by_name("FUN_141e77c40").is_none());
    }
}
