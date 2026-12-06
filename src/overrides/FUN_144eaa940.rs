//! Override for `FUN_144eaa940` (`game.exe` VA `0x144eaa940`, RVA `0x4eaa940`).
//!
//! Ghidra evidence:
//! - Size: 35 bytes (with tail helper), 6 callers (`FUN_144eaa840`, `FUN_144f20900`, etc.).
//! - Updates `DAT_149ae8c90[stream * 0xc] = new_state`, and when `(new_state & 0xfffffffe) == 2`
//!   (state `2` or `3`), compacts pending `0x28`-byte command queues (`DAT_149ae8c78` and
//!   `DAT_149ae8c88`) by removing all entries for `stream`.
//!
//! PC override:
//! - Maintains the stream state table and pending command queues cleanly in system RAM
//!   without raw pointer arithmetic, keeping [`crate::overrides::helpers::runtime_state`] synced.

use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::overrides::FUN_1443aec40::CONTEXT_COUNT;
use crate::overrides::helpers::{ApuStreamState, FunctionOverride, runtime_state};
use crate::overrides::memory::MemoryDomain;
use crate::FunctionFamily;

pub const VA: u64 = 0x144eaa940;
pub const RVA: u32 = 0x4eaa940;
pub const NAME: &str = "FUN_144eaa940";
pub const FAMILY: FunctionFamily = FunctionFamily::ApuCommand;
pub const DOMAIN: MemoryDomain = MemoryDomain::Ram;

pub const OVERRIDE: FunctionOverride = FunctionOverride {
    name: NAME,
    va: VA,
    rva: RVA,
    family: FAMILY,
    domain: DOMAIN,
    summary: "APU stream state transition and RAM pending-command queue compaction",
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum StreamState {
    #[default]
    Inactive = 0,
    Activating = 1,
    Resetting = 2,
    Deactivating = 3,
    Ready = 4,
    Processed = 5,
}

impl StreamState {
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Inactive),
            1 => Some(Self::Activating),
            2 => Some(Self::Resetting),
            3 => Some(Self::Deactivating),
            4 => Some(Self::Ready),
            5 => Some(Self::Processed),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamEntry {
    pub state: StreamState,
    pub frames: u32,
    pub apu_slot: i32,
}

#[derive(Clone, Debug, Default)]
pub struct ApuStreamTable {
    entries: Vec<StreamEntry>,
    pub primary_queue: Vec<u32>,
    pub secondary_queue: Vec<u32>,
}

impl ApuStreamTable {
    pub fn new(streams: usize) -> Self {
        let entries = (0..streams)
            .map(|idx| StreamEntry {
                state: StreamState::Inactive,
                frames: 0,
                apu_slot: idx as i32,
            })
            .collect();
        Self {
            entries,
            primary_queue: Vec::new(),
            secondary_queue: Vec::new(),
        }
    }

    pub fn state(&self, stream: usize) -> Option<StreamState> {
        self.entries.get(stream).map(|e| e.state)
    }

    pub fn frames(&self, stream: usize) -> Option<u32> {
        self.entries.get(stream).map(|e| e.frames)
    }

    pub fn slot(&self, stream: usize) -> Option<i32> {
        self.entries.get(stream).map(|e| e.apu_slot)
    }

    pub fn set_slot(&mut self, stream: usize, slot: i32) {
        if let Some(entry) = self.entries.get_mut(stream) {
            entry.apu_slot = slot;
        }
    }

    pub fn set_frames(&mut self, stream: usize, frames: u32) {
        if let Some(entry) = self.entries.get_mut(stream) {
            entry.frames = frames;
        }
    }

    /// Claims the first `Inactive` stream slot, marks it `Activating`, and returns its index.
    pub fn allocate_stream(&mut self) -> Option<usize> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.state == StreamState::Inactive)?;
        self.entries[idx].state = StreamState::Activating;
        self.entries[idx].apu_slot = idx as i32;
        self.entries[idx].frames = 0;
        Some(idx)
    }

    /// Sets `stream`'s state and compacts both queues when state is `Resetting` (2) or `Deactivating` (3).
    pub fn set_state(&mut self, stream: usize, new_state: StreamState) {
        let Some(entry) = self.entries.get_mut(stream) else {
            return;
        };
        entry.state = new_state;
        if ((new_state as u32) & 0xffff_fffe) == 2 {
            let id = stream as u32;
            self.primary_queue.retain(|&s| s != id);
            self.secondary_queue.retain(|&s| s != id);
        }
    }
}

static GLOBAL_STREAM_TABLE: OnceLock<Mutex<ApuStreamTable>> = OnceLock::new();

pub fn global_stream_table() -> MutexGuard<'static, ApuStreamTable> {
    GLOBAL_STREAM_TABLE
        .get_or_init(|| Mutex::new(ApuStreamTable::new(CONTEXT_COUNT)))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

pub fn sync_runtime_stream(stream: usize, state: StreamState) {
    let mut rt = runtime_state();
    let entry = rt
        .apu_streams
        .entry(stream)
        .or_insert_with(|| ApuStreamState {
            stream_id: stream as i32,
            channels: 2,
            sample_rate: 48_000,
            ..Default::default()
        });
    entry.flags = state as u32;
    entry.active = matches!(
        state,
        StreamState::Activating | StreamState::Ready | StreamState::Processed
    );
}

/// C ABI override entry point matching `void FUN_144eaa940(int32_t stream, uint32_t state)`.
pub extern "system" fn override_entry(stream: i32, state: u32) {
    if stream < 0 {
        return;
    }
    let Some(new_state) = StreamState::from_u32(state) else {
        return;
    };
    let idx = stream as usize;
    global_stream_table().set_state(idx, new_state);
    sync_runtime_stream(idx, new_state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compacts_both_queues_on_reset_or_deactivate() {
        let mut table = ApuStreamTable::new(4);
        table.primary_queue = vec![0, 2, 1, 2];
        table.secondary_queue = vec![2, 3];
        table.set_state(2, StreamState::Deactivating);
        assert_eq!(table.primary_queue, vec![0, 1]);
        assert_eq!(table.secondary_queue, vec![3]);
    }
}
