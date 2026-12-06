//! Override for `FUN_145cdf040` (`game.exe` VA `0x145cdf040`, RVA `0x5cdf040`).
//!
//! Ghidra evidence:
//! - Size: 32 bytes, 1 caller (`FUN_14374f390`).
//! - Resolves `"depth_draw"` and `"water_draw"` render pass identifiers (`FUN_1415f2230`).
//!
//! PC override:
//! - Registers `"depth_draw"` and `"water_draw"` in `runtime_state().draw_passes` and ensures
//!   pixel-shader pipeline entries are initialized in Victory's host-arch cache.

use crate::overrides::helpers::{
    FunctionOverride, ensure_arch_caches, fnv1a_64, register_pipeline_entry, runtime_state,
};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x145cdf040;
pub const RVA: u32 = 0x5cdf040;
pub const NAME: &str = "FUN_145cdf040";
pub const FAMILY: FunctionFamily = FunctionFamily::ShaderDispatch;
pub const DOMAIN: MemoryDomain = MemoryDomain::CpuOnly;

pub const PASS_NAMES: [&str; 2] = ["depth_draw", "water_draw"];

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Registers depth_draw and water_draw passes and warms water pixel pipeline",
};

/// C ABI override entry point matching `void FUN_145cdf040(void)`.
pub extern "system" fn override_entry() {
    let _ = ensure_arch_caches(None);
    {
        let mut st = runtime_state();
        st.draw_passes.entry("depth_draw".to_string()).or_insert(1);
        st.draw_passes.entry("water_draw".to_string()).or_insert(4);
    }
    let water_hash = fnv1a_64(b"water_draw");
    register_pipeline_entry(water_hash, VA, water_hash, false, "water_draw");
}
