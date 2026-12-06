//! Override for `FUN_141d8c9b0` (`game.exe` VA `0x141d8c9b0`, RVA `0x1d8c9b0`).
//!
//! Ghidra evidence:
//! - Size: 154 bytes, 2 callers (`FUN_145cf8180`, `FUN_145b73780`).
//! - Registers `"Horse Collision Response"` (`tag = 0x5aadec0` at `param_1 + 8`), decodes a 34-byte
//!   shifted stack buffer (`cVar1 = -0x68` decrementing), initializes the collision descriptor, and
//!   zeroes the decoded temp buffer afterward.
//!
//! PC override:
//! - Pure CPU/RAM string decode, tag initialization, and runtime registration.

use crate::overrides::helpers::{
    FunctionOverride, fnv1a_64, runtime_state, write_unaligned_at,
};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x141d8c9b0;
pub const RVA: u32 = 0x1d8c9b0;
pub const NAME: &str = "FUN_141d8c9b0";
pub const FAMILY: FunctionFamily = FunctionFamily::CpuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const COMPONENT_NAME: &str = "Horse Collision Response";
pub const COMPONENT_TAG: u32 = 0x05aa_dec0;

/// Exact 34 encoded signed bytes from `FUN_141d8c9b0`.
pub const ENCODED_BYTES: [u8; 34] = [
    (-0x50i8) as u8, (-0x28i8) as u8, (-0x24i8) as u8, (-0x22i8) as u8, (-0x2fi8) as u8,
    (-0x73i8) as u8, (-0x4fi8) as u8, (-0x22i8) as u8, (-0x24i8) as u8, (-0x23i8) as u8,
    (-0x25i8) as u8, (-0x1ai8) as u8, (-0x23i8) as u8, (-0x1ci8) as u8, (-0x1ci8) as u8,
    (-0x69i8) as u8, (-0x36i8) as u8, (-0x22i8) as u8, (-0x13i8) as u8, (-0x15i8) as u8,
    (-0x15i8) as u8, (-0x15i8) as u8, (-0x0fi8) as u8, (-0x1ci8) as u8, (-0x60i8) as u8,
    (-0x2bi8) as u8, (-9i8) as u8,    (-0x0fi8) as u8, (-0x1bi8) as u8, (-0x19i8) as u8,
    (-0x0ei8) as u8, (-0x14i8) as u8, (-5i8) as u8,    (-0x77i8) as u8,
];

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Horse Collision Response CPU descriptor initialization",
};

/// Decodes the 34-byte shifted string buffer (`src[i] + (0x98u8.wrapping_sub(i as u8))`).
pub fn decode_label(encoded: &[u8; 34]) -> [u8; 34] {
    let mut out = [0u8; 34];
    let mut key: u8 = 0x98; // (u8)(-0x68)
    for (dst, &src) in out.iter_mut().zip(encoded.iter()) {
        *dst = src.wrapping_add(key);
        key = key.wrapping_sub(1);
    }
    out
}

/// C ABI override entry point matching `void* FUN_141d8c9b0(void *obj)`.
pub extern "system" fn override_entry(obj: *mut u8) -> *mut u8 {
    let mut decoded = decode_label(&ENCODED_BYTES);
    let end = decoded.iter().position(|&b| b == 0).unwrap_or(decoded.len());
    let label = String::from_utf8_lossy(&decoded[..end]).into_owned();
    runtime_state()
        .registered_configs
        .insert(fnv1a_64(COMPONENT_NAME.as_bytes()), label);
    decoded.fill(0);

    if !obj.is_null() {
        // SAFETY: caller passes an object with at least 16 bytes for vtable + tag.
        unsafe {
            let _ = write_unaligned_at(obj, 8, COMPONENT_TAG);
        }
    }
    obj
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_embedded_component_string_and_sets_tag() {
        let mut obj = [0u8; 16];
        let ret = override_entry(obj.as_mut_ptr());
        assert_eq!(ret, obj.as_mut_ptr());
        let tag = u32::from_le_bytes(obj[8..12].try_into().unwrap());
        assert_eq!(tag, COMPONENT_TAG);

        let val = runtime_state()
            .registered_configs
            .get(&fnv1a_64(COMPONENT_NAME.as_bytes()))
            .cloned()
            .unwrap();
        assert!(!val.is_empty());
        assert!(val.is_ascii());
    }
}
