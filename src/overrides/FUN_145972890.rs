//! Override for `FUN_145972890` (`game.exe` VA `0x145972890`, RVA `0x5972890`).
//!
//! Ghidra evidence:
//! - Size: 458 bytes, 2 callers (`FUN_145972860`, `FUN_144d85c50`).
//! - Maps blend mode string (`"normal"`, `"layer"`, `"multiply"`, ..., `"hardlight"`)
//!   to blend enum `1..=14` (default `0`).
//!
//! PC override:
//! - Exact pure-Rust blend-mode table lookup.

use crate::overrides::helpers::FunctionOverride;
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x145972890;
pub const RVA: u32 = 0x5972890;
pub const NAME: &str = "FUN_145972890";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Blend mode string to enum ID mapper (1..=14)",
};

pub fn blend_mode_id(name: &str) -> u32 {
    match name {
        "normal" => 1,
        "layer" => 2,
        "multiply" => 3,
        "screen" => 4,
        "lighten" => 5,
        "darken" => 6,
        "difference" => 7,
        "add" => 8,
        "subtract" => 9,
        "invert" => 10,
        "alpha" => 0xb,
        "erase" => 0xc,
        "overlay" => 0xd,
        "hardlight" => 0xe,
        _ => 0,
    }
}

/// C ABI override entry point matching `uint64_t FUN_145972890(const char *name)`.
pub extern "system" fn override_entry(name: *const i8) -> u64 {
    if name.is_null() {
        return 0;
    }
    // SAFETY: caller passes a NUL-terminated C string.
    let cstr = unsafe { core::ffi::CStr::from_ptr(name) };
    cstr.to_str().map_or(0, |s| u64::from(blend_mode_id(s)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_all_14_blend_modes_and_c_abi() {
        let cases = [
            ("normal", 1),
            ("layer", 2),
            ("multiply", 3),
            ("screen", 4),
            ("lighten", 5),
            ("darken", 6),
            ("difference", 7),
            ("add", 8),
            ("subtract", 9),
            ("invert", 10),
            ("alpha", 11),
            ("erase", 12),
            ("overlay", 13),
            ("hardlight", 14),
        ];
        for &(name, expected) in &cases {
            assert_eq!(blend_mode_id(name), expected);
        }
        assert_eq!(blend_mode_id("unknown"), 0);
        assert_eq!(override_entry(c"overlay".as_ptr()), 13);
        assert_eq!(override_entry(core::ptr::null()), 0);
    }
}
