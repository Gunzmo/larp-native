//! Override for `FUN_141e77c40` (`game.exe` VA `0x141e77c40`, RVA `0x1e77c40`).
//!
//! Ghidra evidence:
//! - Size: 1151 bytes, 1 caller (`FUN_145c57f90`).
//! - Builds a 49-entry table of `(name, struct_size)` pairs (`"audSound"` = `0x100` through
//!   `"audFallbackSound"` = `0x110`), sorts via `qsort` (`0x31` = 49 entries, `0x10` stride)
//!   using ASCII lexicographical order, and returns the sorted first size (`audAutomationSound` = `0x1a0`,
//!   note Ghidra captures post-qsort `local_4f0`).
//!
//! PC override:
//! - Exact static table, sorted order helper, and size lookup in CPU RAM.

use crate::overrides::helpers::{FunctionOverride, fnv1a_64, runtime_state};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x141e77c40;
pub const RVA: u32 = 0x1e77c40;
pub const NAME: &str = "FUN_141e77c40";
pub const FAMILY: FunctionFamily = FunctionFamily::ApuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Audio sound class size table (49 aud*Sound types)",
};

pub const SOUND_CLASS_SIZES: [(&str, u32); 49] = [
    ("audSound", 0x100),
    ("audLoopingSound", 0x1d0),
    ("audEnvelopeSound", 0x230),
    ("audTwinLoopSound", 0x1e8),
    ("audSpeechSound", 0x130),
    ("audOnStopSound", 0x1a0),
    ("audWrapperSound", 600),
    ("audSequentialSound", 0x1b0),
    ("audStreamingSound", 0x1d0),
    ("audRetriggeredOverlappedSound", 0x208),
    ("audCrossfadeSound", 0x240),
    ("audCollapsingStereoSound", 0x150),
    ("audSimpleSound", 0x138),
    ("audImpulseResponseSound", 0x1f0),
    ("audMultitrackSound", 0x108),
    ("audRandomizedSound", 0x1a0),
    ("audRandomizedVariationSound", 0x1a0),
    ("audEnvironmentSound", 0x240),
    ("audDynamicEntitySound", 0x1a0),
    ("audSequentialOverlapSound", 0x210),
    ("audModularSynthSound", 0x128),
    ("audGranularSound", 0x218),
    ("audDirectionalSound", 0x170),
    ("audKineticSound", 0x240),
    ("audSwitchSound", 0x1b8),
    ("audVariableCurveSound", 0x148),
    ("audVariablePrintValueSound", 0x138),
    ("audVariableBlockSound", 0x1e8),
    ("audIfSound", 0x128),
    ("audMathOperationSound", 600),
    ("audParameterTransformSound", 0x260),
    ("audFluctuatorSound", 0x208),
    ("audAutomationSound", 0x1a0),
    ("audExternalStreamSound", 0x118),
    ("audSpeechSelectorSound", 0x110),
    ("audInstanceLimitingSound", 0x1c0),
    ("audMixerPatchSound", 0x1d0),
    ("audContextSound", 0x1f0),
    ("audCollapsingPannedSound", 0x120),
    ("audCollapsingBFormatPannedSound", 0x110),
    ("audGraphicalEnvelopeSound", 0x1d0),
    ("audOnLimitSound", 0x230),
    ("audGameEventSound", 0x110),
    ("audNetworkSound", 0x108),
    ("audSubmixedSound", 0x1e8),
    ("audContextParameterMapSound", 0x110),
    ("audSoundFieldSound", 0x138),
    ("audMidSideSound", 0x100),
    ("audFallbackSound", 0x110),
];

/// Returns the byte size for a named audio sound class.
pub fn sound_class_size(name: &str) -> Option<u32> {
    SOUND_CLASS_SIZES
        .iter()
        .find_map(|&(n, sz)| (n == name).then_some(sz))
}

/// Returns all 49 entries sorted alphabetically by class name (matching `qsort`).
pub fn sorted_sound_classes() -> Vec<(&'static str, u32)> {
    let mut list = SOUND_CLASS_SIZES.to_vec();
    list.sort_unstable_by_key(|&(name, _)| name);
    list
}

/// C ABI override entry point matching `uint32_t FUN_141e77c40(void)`.
pub extern "system" fn override_entry() -> u32 {
    let sorted = sorted_sound_classes();
    runtime_state().registered_configs.insert(
        fnv1a_64(b"audSoundClassTable"),
        format!("count={},first={}:0x{:x}", sorted.len(), sorted[0].0, sorted[0].1),
    );
    sorted[0].1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_all_49_sound_classes_and_sorts_cleanly() {
        assert_eq!(SOUND_CLASS_SIZES.len(), 49);
        assert_eq!(sound_class_size("audSound"), Some(0x100));
        assert_eq!(sound_class_size("audParameterTransformSound"), Some(0x260));
        assert_eq!(sound_class_size("audFallbackSound"), Some(0x110));
        assert_eq!(override_entry(), 0x1a0); // audAutomationSound is alphabetically first
    }
}
