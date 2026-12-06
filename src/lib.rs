//! Build-identified IAT and allocation hook support.
//!
//! This crate intentionally requires an exact image identity and original IAT
//! bytes before any runtime write. Native GPU/CPU/APU routing is IAT-first;
//! the existing HLE resolver is retained as a fallback.

#![allow(clippy::not_unsafe_ptr_arg_deref)]

mod classifier;
mod manifest;
mod native;
pub mod overrides;
mod registry;
mod verify;

pub use classifier::{
    PerFrameOwner, ResourceCadence, ResourceClass, ResourceEvent, PER_FRAME_OWNERS,
};
pub use manifest::{
    BuildManifest, BvhImport, CPU_APU_FUNCTIONS, DxrMethod, GPU_FUNCTIONS, IatSlot,
    IdentityError, FunctionFamily, KNOWN_GAME_BUILD, XBOX_BVH_IMPORTS,
};
pub use native::{
    bvh_native_status, native_address, xbox_bvh_address, BvhNativeStatus, RedirectSource,
};
pub use overrides::{
    FunctionOverride, MemoryDomain, MemoryStats, OVERRIDES, OverrideAllocator,
    RegisteredOverride,
};
pub use registry::{
    HookRegistry, HookStatus, OwnerKind, OwnerRecord, RoutePolicy, RouteTarget,
};
pub use verify::{redirect_slot, verify_slot, SlotState, SlotVerification, VerificationError};

impl BuildManifest {
    pub fn slot(&self, module: &str, symbol: &str) -> Option<&IatSlot> {
        self.slots.iter().find(|slot| {
            slot.module.eq_ignore_ascii_case(module)
                && slot.symbol.eq_ignore_ascii_case(symbol)
        })
    }

    pub fn gpu_function(&self, address: u64) -> Option<(&'static str, FunctionFamily)> {
        GPU_FUNCTIONS.iter().find_map(|(name, at, family)| {
            (*at == address).then_some((*name, *family))
        })
    }

    pub fn cpu_apu_function(&self, address: u64) -> Option<(&'static str, FunctionFamily)> {
        CPU_APU_FUNCTIONS.iter().find_map(|(name, at, family)| {
            (*at == address).then_some((*name, *family))
        })
    }
}

/// IAT-first import resolver.
///
/// Native console imports are resolved through the existing victory HLE
/// registry. The supplied fallback resolver is used for host/title APIs and
/// for imports that are not in the verified build manifest.
pub struct IatResolver<'a> {
    pub fallback: &'a dyn victory_loader::ImportResolver,
    pub policy: RoutePolicy,
}

impl<'a> IatResolver<'a> {
    pub fn new(fallback: &'a dyn victory_loader::ImportResolver) -> Self {
        Self {
            fallback,
            policy: RoutePolicy::native_first(),
        }
    }

    pub fn with_policy(
        fallback: &'a dyn victory_loader::ImportResolver,
        policy: RoutePolicy,
    ) -> Self {
        Self { fallback, policy }
    }
}

impl victory_loader::ImportResolver for IatResolver<'_> {
    fn resolve(&self, dll: &str, symbol: &victory_pe::ImportSymbol) -> victory_loader::Resolution {
        let name = symbol.to_string();
        if let Some(slot) = KNOWN_GAME_BUILD.slot(dll, &name) {
            let route = match slot.family {
                FunctionFamily::CpuHeap | FunctionFamily::Readback => {
                    if self.policy.prefer_native_cpu {
                        RouteTarget::NativeCpu
                    } else {
                        RouteTarget::HleFallback
                    }
                }
                FunctionFamily::ApuHeap | FunctionFamily::ApuCommand => {
                    if self.policy.prefer_native_apu {
                        RouteTarget::NativeApu
                    } else {
                        RouteTarget::HleFallback
                    }
                }
                FunctionFamily::PhysicalGpu
                | FunctionFamily::VirtualGpu
                | FunctionFamily::Texture
                | FunctionFamily::Matrix
                | FunctionFamily::ShaderDispatch
                | FunctionFamily::ResourceCleanup => {
                    if self.policy.prefer_native_gpu {
                        RouteTarget::NativeGpu
                    } else {
                        RouteTarget::HleFallback
                    }
                }
            };

            if route != RouteTarget::HleFallback
                && let Some(address) = victory_hle::registry()
                    .iter()
                    .filter(|module| module.serves(dll))
                    .flat_map(|module| module.exports.iter())
                    .find(|export| export.name == name)
                    .map(|export| export.address)
            {
                return victory_loader::Resolution::Found {
                    address,
                    provenance: victory_loader::Provenance::Hle,
                };
            }
        }

        self.fallback.resolve(dll, symbol)
    }
}

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::{
    DllMain, install, redirect_verified_slots, uninstall, validate_image,
    verify_manifest_slots,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_contains_all_confirmed_import_families() {
        assert!(KNOWN_GAME_BUILD.slot("xmem.dll", "XMemVirtualAlloc").is_some());
        assert!(KNOWN_GAME_BUILD.slot("acphal.dll", "ApuAlloc").is_some());
        assert!(KNOWN_GAME_BUILD.slot("xapu.dll", "XApuEnqueueCommand").is_some());
        assert!(KNOWN_GAME_BUILD.slot("d3d12_xs.dll", "D3D12XboxCreateDevice").is_some());
    }
}
