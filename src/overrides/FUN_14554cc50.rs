//! Override for `FUN_14554cc50` (`game.exe` VA `0x14554cc50`, RVA `0x554cc50`).
//!
//! Ghidra evidence:
//! - Size: 106 bytes, 1 caller (`FUN_145a161e0`).
//! - Appends `".d3d12PipelineCache"` (19 bytes) to `param_1`, truncating at byte 255
//!   (`0xff`), and NUL-terminates.
//!
//! PC override:
//! - Performs the bounded string append in CPU RAM (`MemoryDomain::CpuOnly`),
//!   records the `.d3d12PipelineCache` base path, and wires Victory's host-arch
//!   `shader_cache` and `pipeline` library via `ensure_arch_caches` so pipelines
//!   are isolated by active host GPU architecture.

use std::path::Path;

use crate::FunctionFamily;
use crate::overrides::helpers::{
    FunctionOverride, ensure_arch_caches, read_c_bytes, runtime_state,
};
use crate::overrides::memory::MemoryDomain;

pub const VA: u64 = 0x14554cc50;
pub const RVA: u32 = 0x554cc50;
pub const NAME: &str = "FUN_14554cc50";
pub const FAMILY: FunctionFamily = FunctionFamily::ResourceCleanup;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const SUFFIX: &[u8] = b".d3d12PipelineCache";
pub const MAX_PATH_LEN: usize = 0xff;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Bounded .d3d12PipelineCache suffix append wired to Victory arch-aware shader & pipeline cache",
};

/// Appends `.d3d12PipelineCache` into `buf` up to 255 bytes plus NUL.
pub fn append_cache_suffix(prefix: &str) -> String {
    let mut out = String::with_capacity((prefix.len() + SUFFIX.len()).min(MAX_PATH_LEN));
    for ch in prefix.bytes().take(MAX_PATH_LEN) {
        out.push(ch as char);
    }
    let remaining = MAX_PATH_LEN.saturating_sub(out.len());
    for &b in SUFFIX.iter().take(remaining) {
        out.push(b as char);
    }
    out
}

/// Registers the `.d3d12PipelineCache` path and initializes Victory's arch-aware caches.
pub fn register_pipeline_cache_path(full_path: &str) {
    let base_dir = Path::new(full_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty());
    let _ = ensure_arch_caches(base_dir);
    runtime_state().d3d12_cache_path = Some(full_path.to_string());
}

/// C ABI override entry point matching `char* FUN_14554cc50(char *buf)`.
pub extern "system" fn override_entry(buf: *mut u8) -> *mut u8 {
    if buf.is_null() {
        return buf;
    }
    // SAFETY: caller supplies a NUL-terminated buffer of at least 256 bytes.
    let end_ptr = unsafe {
        let existing_len = read_c_bytes(buf, MAX_PATH_LEN).len();
        let copy = SUFFIX.len().min(MAX_PATH_LEN - existing_len);
        core::ptr::copy_nonoverlapping(SUFFIX.as_ptr(), buf.add(existing_len), copy);
        *buf.add(existing_len + copy) = 0;
        let total = existing_len + copy;
        if let Ok(full) = core::str::from_utf8(core::slice::from_raw_parts(buf, total)) {
            register_pipeline_cache_path(full);
        } else {
            let _ = ensure_arch_caches(None);
        }
        buf.add(total)
    };
    let _ = end_ptr;
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_d3d12_pipeline_cache_suffix_with_255_cap() {
        assert_eq!(append_cache_suffix("game"), "game.d3d12PipelineCache");
        let long = "a".repeat(250);
        assert_eq!(append_cache_suffix(&long).len(), 255);

        let mut buf = [0u8; 260];
        buf[..4].copy_from_slice(b"game");
        let ret = override_entry(buf.as_mut_ptr());
        assert_eq!(ret, buf.as_mut_ptr());
        let expected = b"game.d3d12PipelineCache";
        assert_eq!(&buf[..expected.len()], expected);
        assert_eq!(buf[expected.len()], 0);
    }
}
