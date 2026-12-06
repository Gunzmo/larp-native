//! Shared descriptor, pointer safety, geometry, and shader/pipeline cache helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use crate::overrides::memory::{AllocError, MemoryDomain, OverrideAllocator, PAGE_SIZE_64K};
use crate::{FunctionFamily, OwnerKind};

/// Metadata and optional runtime entry descriptor for a manifest function override.
#[derive(Clone, Copy, Debug)]
pub struct FunctionOverride {
    pub name: &'static str,
    pub va: u64,
    pub rva: u32,
    pub family: FunctionFamily,
    pub domain: MemoryDomain,
    pub summary: &'static str,
}

/// Computes the 64 KiB page count rounded up (`(bytes + 0xffff) >> 16`).
pub const fn pages_64k_ceil(bytes: usize) -> usize {
    bytes.div_ceil(PAGE_SIZE_64K)
}

/// Decompresses packed signed 16-bit XYZ positions (`scale * xyz + bias`),
/// matching `FUN_1447c7450`.
pub fn decompress_i16x3(packed: &[[i16; 3]], scale: [f32; 4], bias: [f32; 4]) -> Vec<[f32; 4]> {
    packed
        .iter()
        .map(|&[x, y, z]| {
            [
                (x as f64 * scale[0] as f64 + bias[0] as f64) as f32,
                (y as f64 * scale[1] as f64 + bias[1] as f64) as f32,
                (z as f64 * scale[2] as f64 + bias[2] as f64) as f32,
                bias[3],
            ]
        })
        .collect()
}

/// Allocates a `0x78`-byte RAM descriptor block paired with optional VRAM backing,
/// matching the `FUN_141d40f90` / `FUN_14236ed60` pattern across shader/texture init.
pub fn alloc_shader_binding_block(
    alloc: &mut OverrideAllocator,
    vram_bytes: usize,
    caller_va: u64,
    vram_kind: OwnerKind,
    label: &'static str,
) -> Result<(usize, Option<usize>), AllocError> {
    let ram_desc = alloc.alloc_ram(0x78, 16, OwnerKind::CpuHeap, caller_va, label)?;
    let vram_buf = if vram_bytes > 0 {
        match alloc.alloc_vram(vram_bytes, 256, 0, 0, 0, vram_kind, caller_va, label) {
            Ok(addr) => Some(addr),
            Err(err) => {
                let _ = alloc.free_ram(ram_desc);
                return Err(err);
            }
        }
    } else {
        None
    };
    Ok((ram_desc, vram_buf))
}

/// Allocates a VRAM buffer with a matching RAM staging buffer of the same size.
pub fn alloc_staged_vram_pair(
    alloc: &mut OverrideAllocator,
    bytes: usize,
    align: usize,
    vram_kind: OwnerKind,
    caller_va: u64,
    label: &'static str,
) -> Result<(usize, usize), AllocError> {
    let ram = alloc.alloc_ram(bytes, align.min(4096), OwnerKind::CpuHeap, caller_va, label)?;
    match alloc.alloc_vram(bytes, align, 0, 0, 0, vram_kind, caller_va, label) {
        Ok(vram) => Ok((ram, vram)),
        Err(err) => {
            let _ = alloc.free_ram(ram);
            Err(err)
        }
    }
}

/// Reads a `Copy` value at `base + offset` without alignment assumptions.
///
/// Returns `None` if `base` is null or `base as usize + offset` overflows.
///
/// # Safety
/// Caller must ensure `base` points to at least `offset + size_of::<T>()` readable bytes when non-null.
pub unsafe fn read_unaligned_at<T: Copy>(base: *const u8, offset: usize) -> Option<T> {
    if base.is_null() {
        return None;
    }
    let addr = (base as usize).checked_add(offset)?;
    addr.checked_add(std::mem::size_of::<T>())?;
    // SAFETY: Caller guarantees the memory range `[base + offset, base + offset + size_of::<T>())`
    // is readable for this read.
    Some(unsafe { std::ptr::read_unaligned(addr as *const T) })
}

/// Writes a `Copy` value at `base + offset` without alignment assumptions.
///
/// Returns `false` if `base` is null or `base as usize + offset` overflows.
///
/// # Safety
/// Caller must ensure `base` points to at least `offset + size_of::<T>()` writable bytes when non-null.
pub unsafe fn write_unaligned_at<T: Copy>(base: *mut u8, offset: usize, value: T) -> bool {
    if base.is_null() {
        return false;
    }
    let Some(addr) = (base as usize).checked_add(offset) else {
        return false;
    };
    if addr.checked_add(std::mem::size_of::<T>()).is_none() {
        return false;
    }
    // SAFETY: Caller guarantees the memory range `[base + offset, base + offset + size_of::<T>())`
    // is writable for this write.
    unsafe {
        std::ptr::write_unaligned(addr as *mut T, value);
    }
    true
}

/// Zeroes `len` bytes starting at `base` when non-null and `len > 0`.
///
/// # Safety
/// Caller must ensure `base` points to at least `len` writable bytes when non-null.
pub unsafe fn zero_mem(base: *mut u8, len: usize) -> bool {
    if base.is_null() || len == 0 {
        return !base.is_null() && len == 0;
    }
    if (base as usize).checked_add(len).is_none() {
        return false;
    }
    // SAFETY: Caller guarantees `base` points to `len` writable bytes.
    unsafe {
        std::ptr::write_bytes(base, 0, len);
    }
    true
}

/// Copies `len` bytes from `src` to `dst` (allowing overlap).
///
/// # Safety
/// Caller must ensure `src` is readable and `dst` is writable for `len` bytes when non-null.
pub unsafe fn copy_mem(dst: *mut u8, src: *const u8, len: usize) -> bool {
    if dst.is_null() || src.is_null() {
        return false;
    }
    if len == 0 {
        return true;
    }
    if (dst as usize).checked_add(len).is_none() || (src as usize).checked_add(len).is_none() {
        return false;
    }
    // SAFETY: Caller guarantees both ranges of `len` bytes are valid for read/write.
    unsafe {
        std::ptr::copy(src, dst, len);
    }
    true
}

/// Reads a bounded NUL-terminated ASCII/UTF-8 byte slice from a raw C string pointer.
///
/// # Safety
/// Caller must ensure `ptr` points to a readable byte sequence up to a NUL byte or `max_len` bytes.
pub unsafe fn read_c_bytes<'a>(ptr: *const u8, max_len: usize) -> &'a [u8] {
    if ptr.is_null() || max_len == 0 {
        return &[];
    }
    let mut len = 0usize;
    while len < max_len {
        let Some(addr) = (ptr as usize).checked_add(len) else {
            break;
        };
        // SAFETY: Caller guarantees readable C string up to the NUL byte or `max_len`.
        let b = unsafe { *(addr as *const u8) };
        if b == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `len <= max_len` bytes before the NUL terminator are valid for read.
    unsafe { std::slice::from_raw_parts(ptr, len) }
}

/// Writes `text` plus a NUL terminator into `dst[..cap]`.
///
/// # Safety
/// Caller must ensure `dst` points to at least `cap` writable bytes when non-null.
pub unsafe fn write_c_str(dst: *mut u8, cap: usize, text: &str) -> usize {
    if dst.is_null() || cap == 0 {
        return 0;
    }
    let bytes = text.as_bytes();
    let count = bytes.len().min(cap - 1);
    // SAFETY: Caller guarantees `dst` has at least `cap` writable bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, count);
        *dst.add(count) = 0;
    }
    count
}

/// 32-bit FNV-1a hash matching `game.exe` hash constants (`0x811c9dc5`, `0x01000193`).
pub fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in bytes {
        h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    h
}

/// 64-bit FNV-1a hash matching `game.exe` shader/PSO cache hash constants
/// (`0xcbf29ce484222325`, `0x100000001b3`).
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Mixes a 64-bit integer into an existing 64-bit FNV-1a accumulator.
pub const fn fnv1a_64_mix_u64(acc: u64, val: u64) -> u64 {
    let bytes = val.to_le_bytes();
    let mut h = acc;
    let mut i = 0;
    while i < 8 {
        h = (h ^ bytes[i] as u64).wrapping_mul(0x0100_0000_01b3);
        i += 1;
    }
    h
}

/// Active host GPU architecture and shader/pipeline cache state.
#[derive(Clone, Debug, Default)]
pub struct ArchCacheStatus {
    pub arch_tag: String,
    pub host_settings: [u32; 4],
    pub shader_cache_dir: Option<PathBuf>,
    pub pipeline_cache_dir: Option<PathBuf>,
    pub precompiled_pixel_shaders: u64,
    pub precompiled_other_shaders: u64,
    pub pipeline_library_warmed: bool,
}

#[derive(Clone, Debug)]
pub struct PipelineCacheRecord {
    pub pso_hash: u64,
    pub root_sig_hash: u64,
    pub pixel_shader_hash: u64,
    pub is_compute: bool,
    pub arch_tag: String,
    pub label: String,
}

#[derive(Clone, Debug, Default)]
pub struct GpuMemoryLayoutConfig {
    pub virtual_pool_base: usize,
    pub virtual_pool_bytes: usize,
    pub physical_reserve_bytes: usize,
    pub physical_pool_id: usize,
    pub series_s_profile: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ApuStreamState {
    pub stream_id: i32,
    pub flags: u32,
    pub channels: u32,
    pub sample_rate: u32,
    pub cpu_ring: usize,
    pub device_ring: usize,
    pub bytes_queued: usize,
    pub active: bool,
}

/// Shared runtime state backing the `FUN_*` overrides (shader/pipeline caches,
/// indirect signatures, draw pass map, virtual/physical pool metadata, APU streams).
#[derive(Debug, Default)]
pub struct OverrideRuntimeState {
    pub arch: ArchCacheStatus,
    pub seen_shaders: BTreeSet<u64>,
    pub pixel_shaders: BTreeMap<u64, u64>,
    pub pipelines: BTreeMap<u64, PipelineCacheRecord>,
    pub draw_passes: BTreeMap<String, u8>,
    pub indirect_signatures: BTreeMap<String, (usize, usize)>,
    pub d3d12_cache_path: Option<String>,
    pub gpu_layout: GpuMemoryLayoutConfig,
    pub apu_streams: BTreeMap<usize, ApuStreamState>,
    pub registered_configs: BTreeMap<u64, String>,
}

static RUNTIME_STATE: OnceLock<Mutex<OverrideRuntimeState>> = OnceLock::new();

pub fn runtime_state() -> MutexGuard<'static, OverrideRuntimeState> {
    RUNTIME_STATE
        .get_or_init(|| Mutex::new(OverrideRuntimeState::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Initializes host GPU feature probing. LARP does not expose Victory's
/// compatibility helper; use a neutral Linux-style profile on every host.
pub fn ensure_host_shader_arch() -> [u32; 4] {
    [64, 0, 0, 0]
}

/// Returns a deterministic architecture tag for cache/runtime accounting.
pub fn host_arch_tag() -> String {
    let profile = if crate::overrides::memory::is_series_s() {
        "series-s"
    } else {
        "series-x"
    };
    format!("{profile}_w64_l0_r0_a00000000")
}

/// Configures available LARP cache directories and reports runtime status.
pub fn ensure_arch_caches(base_dir: Option<&Path>) -> ArchCacheStatus {
    let settings = ensure_host_shader_arch();
    let tag = host_arch_tag();

    let (shader_dir, pipeline_dir, warmed) = {
        if let Some(base) = base_dir {
            let arch_root = base.join(&tag);
            let sh_dir = arch_root.join("shaders");
            #[cfg(windows)]
            victory_hle::modules::d3d12x::use_shader_cache(sh_dir.clone());
            (
                Some(sh_dir),
                Some(arch_root.join("pipelines")),
                false,
            )
        } else {
            (None, None, false)
        }
    };

    let mut state = runtime_state();
    state.arch.arch_tag = tag;
    state.arch.host_settings = settings;
    if shader_dir.is_some() {
        state.arch.shader_cache_dir = shader_dir;
    }
    if pipeline_dir.is_some() {
        state.arch.pipeline_cache_dir = pipeline_dir;
    }
    state.arch.pipeline_library_warmed |= warmed;
    state.arch.clone()
}

/// Records a console shader container in runtime state.
pub fn warm_shader_container(container: &[u8], expected_pixel: bool) -> Result<bool, String> {
    if container.len() < 32 {
        return Err(format!("shader container too small: {} bytes", container.len()));
    }
    if &container[..4] != b"DXBC" {
        return Err("shader container missing DXBC header".to_string());
    }

    let settings = ensure_host_shader_arch();
    let tag = host_arch_tag();
    let key = fnv1a_64_mix_u64(fnv1a_64(container), fnv1a_64(tag.as_bytes()));

    let mut state = runtime_state();
    state.arch.host_settings = settings;
    state.arch.arch_tag = tag;
    if !state.seen_shaders.insert(key) {
        return Ok(true);
    }
    if expected_pixel {
        state.arch.precompiled_pixel_shaders += 1;
        state.pixel_shaders.insert(key, container.len() as u64);
    } else {
        state.arch.precompiled_other_shaders += 1;
    }
    Ok(false)
}

/// Registers a pipeline for runtime accounting under the active cache tag.
pub fn register_pipeline_entry(
    pso_hash: u64,
    root_sig_hash: u64,
    pixel_shader_hash: u64,
    is_compute: bool,
    label: &str,
) {
    let settings = ensure_host_shader_arch();
    let tag = host_arch_tag();
    let mut state = runtime_state();
    state.arch.host_settings = settings;
    state.arch.arch_tag = tag.clone();
    state.pipelines.insert(
        pso_hash,
        PipelineCacheRecord {
            pso_hash,
            root_sig_hash,
            pixel_shader_hash,
            is_compute,
            arch_tag: tag,
            label: label.to_string(),
        },
    );
}

/// Flushes the LARP pipeline cache when the platform API is available.
pub fn flush_pipeline_cache() {
    #[cfg(windows)]
    victory_gpu::pipeline::save_pipeline_cache();
}
