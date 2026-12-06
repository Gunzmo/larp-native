//! Windows DLL lifecycle, build identity validation, and IAT state.

use core::ffi::c_void;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::HINSTANCE;
use windows_sys::Win32::System::LibraryLoader::DisableThreadLibraryCalls;

use crate::{HookRegistry, HookStatus, IdentityError, KNOWN_GAME_BUILD};

static REGISTRY: Mutex<HookRegistry> = Mutex::new(HookRegistry::new_const());

#[allow(clippy::upper_case_acronyms)]
type BOOL = i32;
const TRUE: BOOL = 1;

/// Windows DLL entrypoint.
///
/// # Safety
/// Invoked by the Windows OS loader with a valid module handle and attach/detach reason.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    module: HINSTANCE,
    reason: u32,
    _reserved: *mut c_void,
) -> BOOL {
    const DLL_PROCESS_ATTACH: u32 = 1;
    const DLL_PROCESS_DETACH: u32 = 0;

    match reason {
        DLL_PROCESS_ATTACH => {
            // SAFETY: module is the DLL instance supplied by the loader.
            let _ = unsafe { DisableThreadLibraryCalls(module) };
            let mut registry = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(error) = registry.prepare(KNOWN_GAME_BUILD) {
                tracing::warn!(%error, "victory-iat manifest rejected");
            }
            TRUE
        }
        DLL_PROCESS_DETACH => {
            REGISTRY.lock().unwrap_or_else(|e| e.into_inner()).uninstall();
            TRUE
        }
        _ => TRUE,
    }
}

pub fn install() -> HookStatus {
    let mut registry = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    if registry.status() == HookStatus::Ready {
        // Runtime IAT writes remain disabled until PE identity and original
        // bytes are verified against this build. Installing is therefore an
        // explicit native-first state, not an unverified code mutation.
        registry.install();
    }
    registry.status()
}

pub fn validate_image(module_name: &str, sha256: &str) -> Result<(), IdentityError> {
    if KNOWN_GAME_BUILD.sha256.is_empty() {
        return Err(IdentityError::ManifestIncomplete);
    }
    if !module_name.eq_ignore_ascii_case(KNOWN_GAME_BUILD.image_name) {
        return Err(IdentityError::ImageMismatch);
    }
    if !sha256.eq_ignore_ascii_case(KNOWN_GAME_BUILD.sha256) {
        return Err(IdentityError::ShaMismatch);
    }
    Ok(())
}

pub fn verify_manifest_slots(
    image_base: usize,
    image_size: usize,
) -> Vec<crate::SlotVerification> {
    KNOWN_GAME_BUILD
        .slots
        .iter()
        .map(|slot| {
            let address = image_base.saturating_add(slot.iat_rva as usize);
            crate::verify_slot(slot, image_base, image_size, address)
                .unwrap_or(crate::SlotVerification {
                    rva: slot.iat_rva,
                    module: slot.module,
                    symbol: slot.symbol,
                    state: crate::SlotState::Mismatched,
                    observed: None,
                })
        })
        .collect()
}

#[cfg(windows)]
pub fn redirect_verified_slots(
    image_base: usize,
    image_size: usize,
) -> Result<Vec<(u32, usize, usize)>, crate::VerificationError> {
    use windows_sys::Win32::System::Memory::{VirtualProtect, PAGE_READWRITE};

    let mut redirected = Vec::new();
    for slot in KNOWN_GAME_BUILD.slots {
        let address = image_base.saturating_add(slot.iat_rva as usize);
        let verification = crate::verify_slot(slot, image_base, image_size, address)?;
        if !verification.is_verified() {
            continue;
        }
        let Some((native, _source)) = crate::native_address(slot, slot.module) else {
            continue;
        };

        let mut old = 0;
        // SAFETY: address is inside the verified image and 8 bytes are in range.
        if unsafe { VirtualProtect(address as *mut c_void, 8, PAGE_READWRITE, &mut old) } == 0 {
            return Err(crate::VerificationError::SlotNotWritable);
        }

        let previous = crate::redirect_slot(image_base, image_size, address, native)?;

        let mut ignored = 0;
        // SAFETY: restoring protection for the same verified slot.
        let _ = unsafe { VirtualProtect(address as *mut c_void, 8, old, &mut ignored) };
        redirected.push((slot.iat_rva, previous, native));
    }
    Ok(redirected)
}

pub fn uninstall() {
    crate::overrides::helpers::flush_pipeline_cache();
    crate::overrides::global_allocator().release_all();
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner()).uninstall();
}
