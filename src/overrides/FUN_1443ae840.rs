//! Override for `FUN_1443ae840` (`game.exe` VA `0x1443ae840`, RVA `0x43ae840`).
//!
//! Ghidra evidence:
//! - Size: 224 bytes, 1 caller (`FUN_1443ada70`).
//! - Tears down ACPHAL instance created by `FUN_1443aec40`: releases shape contexts
//!   (`AcpHalReleaseShapeContexts`), frees APU heap entries (`ApuFree`), and frees RAM
//!   status/descriptor arrays (`thunk_FUN_140003ab0`).
//!
//! PC override:
//! - Deterministically frees the active APU heap allocation and the two RAM control tables
//!   from [`ApuShapeHeapState`], clears runtime stream records, and releases ACPHAL shape
//!   contexts on Windows.

use crate::overrides::FUN_1443aec40::{self, ApuShapeHeapState};
use crate::overrides::helpers::{FunctionOverride, runtime_state};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::FunctionFamily;

pub const VA: u64 = 0x1443ae840;
pub const RVA: u32 = 0x43ae840;
pub const NAME: &str = "FUN_1443ae840";
pub const FAMILY: FunctionFamily = FunctionFamily::ApuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::Apu;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "Teardown for ACPHAL shape contexts, APU heap block, and RAM descriptors",
};

/// Releases the APU heap and RAM control tables allocated by `FUN_1443aec40`.
pub fn cleanup_with(
    alloc: &mut OverrideAllocator,
    state: ApuShapeHeapState,
) -> Result<(), AllocError> {
    #[cfg(windows)]
    {
        let _ = victory_hle::modules::audio::AcpHalReleaseShapeContexts();
    }
    alloc.free_apu(state.apu_cpu_base)?;
    alloc.free_ram(state.descriptors_ram)?;
    alloc.free_ram(state.status_ram)?;
    Ok(())
}

/// C ABI override entry point matching `void FUN_1443ae840(void)`.
pub extern "system" fn override_entry() {
    if let Some(state) = FUN_1443aec40::take_active_state() {
        let mut alloc = crate::overrides::memory::global_allocator();
        let _ = cleanup_with(&mut alloc, state);
    } else {
        #[cfg(windows)]
        {
            let _ = victory_hle::modules::audio::AcpHalReleaseShapeContexts();
        }
    }
    runtime_state().apu_streams.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn releases_apu_and_ram_allocations() {
        let mut alloc = OverrideAllocator::new();
        let state = FUN_1443aec40::initialize_with(&mut alloc).unwrap();
        cleanup_with(&mut alloc, state).unwrap();
        assert_eq!(alloc.stats().live_apu_bytes, 0);
        assert_eq!(alloc.stats().live_ram_bytes, 0);
    }
}
