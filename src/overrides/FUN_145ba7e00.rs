//! Override for `FUN_145ba7e00` (`game.exe` VA `0x145ba7e00`, RVA `0x5ba7e00`).
//!
//! Ghidra evidence:
//! - Size: 210 bytes, 1 caller (`FUN_145ba7d20`).
//! - Writes the 14 sorted blend-mode C string pointers into `param_1[10..=23]` (`+0x50..+0xc0`).
//!
//! PC override:
//! - Static RAM blend-mode string pointer table populated directly into `obj + 0x50..0xc0`.

use core::ffi::CStr;

use crate::overrides::helpers::{FunctionOverride, write_unaligned_at};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x145ba7e00;
pub const RVA: u32 = 0x5ba7e00;
pub const NAME: &str = "FUN_145ba7e00";
pub const FAMILY: FunctionFamily = FunctionFamily::Texture;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const BLEND_NAMES: [&str; 14] = [
    "add",
    "alpha",
    "darken",
    "difference",
    "erase",
    "hardlight",
    "invert",
    "layer",
    "lighten",
    "multiply",
    "normal",
    "overlay",
    "screen",
    "subtract",
];

pub const BLEND_CSTRS: [&CStr; 14] = [
    c"add",
    c"alpha",
    c"darken",
    c"difference",
    c"erase",
    c"hardlight",
    c"invert",
    c"layer",
    c"lighten",
    c"multiply",
    c"normal",
    c"overlay",
    c"screen",
    c"subtract",
];

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Alphabetical 14-entry blend mode C-string table initialization in RAM",
};

/// C ABI override entry point matching `void* FUN_145ba7e00(void *obj)`.
pub extern "system" fn override_entry(obj: *mut u8) -> *mut u8 {
    if obj.is_null() {
        return obj;
    }
    // SAFETY: caller provides `obj` with at least `24 * 8` (`0xc0`) writable bytes.
    unsafe {
        for (i, cstr) in BLEND_CSTRS.iter().enumerate() {
            let _ = write_unaligned_at(obj, (10 + i) * 8, cstr.as_ptr() as u64);
        }
    }
    obj
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overrides::helpers::read_unaligned_at;

    #[test]
    fn populates_14_static_blend_cstr_pointers() {
        let mut obj = vec![0u8; 24 * 8];
        let ret = override_entry(obj.as_mut_ptr());
        assert_eq!(ret, obj.as_mut_ptr());
        // SAFETY: `obj` holds 14 valid static `CStr` pointers starting at slot 10 (`0x50`).
        unsafe {
            for (i, &expected) in BLEND_NAMES.iter().enumerate() {
                let ptr = read_unaligned_at::<u64>(obj.as_ptr(), (10 + i) * 8).unwrap() as *const i8;
                let s = CStr::from_ptr(ptr).to_str().unwrap();
                assert_eq!(s, expected);
            }
        }
    }
}
