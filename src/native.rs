//! Native IAT target resolution for manifest imports.

use crate::IatSlot;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectSource {
    NativeHle,
    HostFallback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BvhNativeStatus {
    Disabled,
    NativeAvailable,
    MissingFallback,
}

pub fn native_address(slot: &IatSlot, dll: &str) -> Option<(usize, RedirectSource)> {
    victory_hle::registry()
        .iter()
        .filter(|module| module.serves(dll))
        .flat_map(|module| module.exports.iter())
        .find(|export| export.name == slot.symbol)
        .map(|export| (export.address, RedirectSource::NativeHle))
}

pub fn bvh_native_status() -> BvhNativeStatus {
    let enabled = std::env::var_os("VICTORY_BVH_BUILDER")
        .is_some_and(|value| value == "1");
    if !enabled {
        return BvhNativeStatus::Disabled;
    }

    let native = victory_hle::registry()
        .iter()
        .filter(|module| module.serves("d3d12_xs.dll") || module.serves("xboxbvhbuilder.dll"))
        .flat_map(|module| module.exports.iter())
        .any(|export| export.name == "D3D12XboxCreateDevice");

    if native {
        BvhNativeStatus::NativeAvailable
    } else {
        BvhNativeStatus::MissingFallback
    }
}

pub fn xbox_bvh_address(mangled: &str) -> Option<(usize, RedirectSource)> {
    crate::XBOX_BVH_IMPORTS
        .iter()
        .find(|bvh| bvh.mangled == mangled)
        .and_then(|_bvh| {
            let address = victory_hle::registry()
                .iter()
                .filter(|module| module.serves("XboxBvhBuilder.dll"))
                .flat_map(|module| module.exports.iter())
                .find(|export| export.name == mangled)
                .map(|export| export.address);
            address.map(|address| (address, RedirectSource::NativeHle))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_gate_defaults_disabled() {
        // SAFETY: test serializes environment mutation; no threads read it during this test.
        unsafe { std::env::remove_var("VICTORY_BVH_BUILDER") };
        assert_eq!(bvh_native_status(), BvhNativeStatus::Disabled);
    }

    #[test]
    fn exact_mangled_method_is_in_manifest() {
        let constructor = crate::XBOX_BVH_IMPORTS
            .iter()
            .find(|bvh| bvh.method == crate::DxrMethod::Constructor)
            .unwrap();
        assert!(constructor.mangled.starts_with("??0XboxBvhBuilder"));
    }
}
