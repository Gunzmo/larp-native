//! Override for `FUN_1443aec40` (`game.exe` VA `0x1443aec40`, RVA `0x43aec40`).
//!
//! Ghidra evidence:
//! - Size: 520 bytes, 1 caller (`FUN_1443ad8b0`).
//! - Sets context count to `0x15e` (350), calls `AcpHalAllocateShapeContexts`, clears context
//!   memory, allocates `0x15e` status bytes (filled with `1`) and `0x2bc0` (`350 * 0x20`)
//!   slot descriptor bytes in RAM, allocates `0x222e00` bytes (`350 * (0x1700 + 0x200)`) via
//!   `FUN_1443a6110` (`ApuAlloc` align `0x800`), partitions them into `(0x1700, 0x200)` zeroed
//!   pairs per slot, and initializes ACPHAL via `AcpHalCreate`.
//!
//! PC override:
//! - Routes the `0x222e00`-byte audio heap to `ApuAlloc` (`MemoryDomain::Apu`), keeps the
//!   `0x15e` / `0x2bc0` control tables in CPU RAM (`MemoryDomain::Ram`), and tracks active state
//!   for clean teardown in [`crate::overrides::FUN_1443ae840`].

use std::sync::{Mutex, OnceLock};

use crate::overrides::helpers::{ApuStreamState, FunctionOverride, runtime_state};
use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator};
use crate::{FunctionFamily, OwnerKind};

pub const VA: u64 = 0x1443aec40;
pub const RVA: u32 = 0x43aec40;
pub const NAME: &str = "FUN_1443aec40";
pub const FAMILY: FunctionFamily = FunctionFamily::ApuHeap;
pub const DOMAIN: MemoryDomain = MemoryDomain::Apu;

pub const CONTEXT_COUNT: usize = 0x15e;
pub const SLOT_STRIDE: usize = 0x20;
pub const APU_SLOT_INPUT_BYTES: usize = 0x1700;
pub const APU_SLOT_OUTPUT_BYTES: usize = 0x200;
pub const APU_TOTAL_BYTES: usize = CONTEXT_COUNT * (APU_SLOT_INPUT_BYTES + APU_SLOT_OUTPUT_BYTES);

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "ACPHAL 350-context setup splitting RAM state tables from 0x222e00-byte APU heap",
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApuShapeHeapState {
    pub status_ram: usize,
    pub descriptors_ram: usize,
    pub apu_cpu_base: usize,
    pub apu_device_addr: u32,
    pub slots: Vec<(usize, usize)>,
}

static ACTIVE_SHAPE_STATE: OnceLock<Mutex<Option<ApuShapeHeapState>>> = OnceLock::new();

fn active_state_lock() -> &'static Mutex<Option<ApuShapeHeapState>> {
    ACTIVE_SHAPE_STATE.get_or_init(|| Mutex::new(None))
}

/// Returns the active APU heap base (`(apu_cpu_base, apu_device_addr)`) if initialized.
pub fn active_apu_heap_base() -> Option<(usize, u32)> {
    active_state_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|s| (s.apu_cpu_base, s.apu_device_addr))
}

/// Takes ownership of the active state for teardown by `FUN_1443ae840`.
pub fn take_active_state() -> Option<ApuShapeHeapState> {
    active_state_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
}

/// Allocates RAM control tables and the `0x222e00`-byte APU heap block.
pub fn initialize_with(alloc: &mut OverrideAllocator) -> Result<ApuShapeHeapState, AllocError> {
    let status_ram = alloc.alloc_ram(
        CONTEXT_COUNT,
        16,
        OwnerKind::CpuHeap,
        VA,
        "FUN_1443aec40_status_ram",
    )?;
    // SAFETY: `status_ram` is `CONTEXT_COUNT` writable bytes.
    unsafe { core::ptr::write_bytes(status_ram as *mut u8, 1, CONTEXT_COUNT) };

    let descriptors_ram = match alloc.alloc_ram(
        CONTEXT_COUNT * SLOT_STRIDE,
        16,
        OwnerKind::CpuHeap,
        VA,
        "FUN_1443aec40_desc_ram",
    ) {
        Ok(ptr) => ptr,
        Err(err) => {
            let _ = alloc.free_ram(status_ram);
            return Err(err);
        }
    };

    let (apu_cpu_base, apu_device_addr) = match alloc.alloc_apu(
        APU_TOTAL_BYTES,
        0x800,
        2,
        VA,
        "FUN_1443aec40_apu_heap",
    ) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = alloc.free_ram(descriptors_ram);
            let _ = alloc.free_ram(status_ram);
            return Err(err);
        }
    };

    let mut slots = Vec::with_capacity(CONTEXT_COUNT);
    let mut cursor = apu_cpu_base;
    for i in 0..CONTEXT_COUNT {
        let input = cursor;
        let output = cursor + APU_SLOT_INPUT_BYTES;
        cursor += APU_SLOT_INPUT_BYTES + APU_SLOT_OUTPUT_BYTES;
        slots.push((input, output));
        // SAFETY: `descriptors_ram` holds `CONTEXT_COUNT * 0x20` bytes and `apu_cpu_base` is zeroed.
        unsafe {
            let entry = (descriptors_ram + i * SLOT_STRIDE) as *mut u64;
            entry.write(input as u64);
            entry.add(1).write(output as u64);
            entry.add(2).cast::<u32>().write(0);
            entry.add(3).cast::<u8>().write(1);
        }
    }

    Ok(ApuShapeHeapState {
        status_ram,
        descriptors_ram,
        apu_cpu_base,
        apu_device_addr,
        slots,
    })
}

/// C ABI override entry point matching `bool FUN_1443aec40(void)`.
pub extern "system" fn override_entry() -> u8 {
    if active_apu_heap_base().is_some() {
        return 1;
    }

    #[cfg(windows)]
    {
        use core::ffi::c_void;
        use victory_hle::modules::audio::{AcpHalAllocateShapeContexts, AcpHalCreate, ShapeContexts};

        #[repr(C, packed)]
        struct LocalShapeContexts {
            counts: [u32; 6],
            arrays: [*mut c_void; 6],
            apu: [u32; 6],
        }
        const _: () = assert!(size_of::<LocalShapeContexts>() == size_of::<ShapeContexts>());

        let mut ctxs = LocalShapeContexts {
            counts: [0, 0, 0, 0, CONTEXT_COUNT as u32, 0],
            arrays: [core::ptr::null_mut(); 6],
            apu: [0; 6],
        };
        let hr_ctx = AcpHalAllocateShapeContexts((&raw mut ctxs).cast());
        if hr_ctx >= 0 && !ctxs.arrays[4].is_null() {
            // SAFETY: `arrays[4]` holds `CONTEXT_COUNT * 64` bytes (XMA context size in HLE audio.rs).
            unsafe { core::ptr::write_bytes(ctxs.arrays[4].cast::<u8>(), 0, CONTEXT_COUNT * 64) };
        }
        let mut acp: *mut c_void = core::ptr::null_mut();
        let _ = AcpHalCreate((&raw mut acp).cast());
    }

    let mut alloc = crate::overrides::memory::global_allocator();
    match initialize_with(&mut alloc) {
        Ok(state) => {
            {
                let mut rt = runtime_state();
                rt.apu_streams.insert(
                    0,
                    ApuStreamState {
                        stream_id: 0,
                        flags: 2,
                        channels: 2,
                        sample_rate: 48_000,
                        cpu_ring: state.slots[0].0,
                        device_ring: state.apu_device_addr as usize,
                        bytes_queued: 0,
                        active: false,
                    },
                );
            }
            *active_state_lock().lock().unwrap_or_else(|e| e.into_inner()) = Some(state);
            1
        }
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_350_apu_slots_and_ram_descriptors() {
        assert_eq!(APU_TOTAL_BYTES, 0x22_2e00);
        let mut alloc = OverrideAllocator::new();
        let state = initialize_with(&mut alloc).unwrap();
        assert_eq!(state.slots.len(), 350);
        assert_eq!(alloc.stats().live_apu_bytes, APU_TOTAL_BYTES);
        assert_eq!(alloc.stats().live_ram_bytes, CONTEXT_COUNT + CONTEXT_COUNT * SLOT_STRIDE);
        alloc.release_all();
    }
}
