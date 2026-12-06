//! Runtime IAT verification for build-identified imports.

use core::fmt;

use crate::{IatSlot, IdentityError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotState {
    Unchecked,
    Verified,
    Missing,
    Mismatched,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotVerification {
    pub rva: u32,
    pub module: &'static str,
    pub symbol: &'static str,
    pub state: SlotState,
    pub observed: Option<usize>,
}

impl SlotVerification {
    pub fn is_verified(&self) -> bool {
        self.state == SlotState::Verified
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationError {
    Identity(IdentityError),
    SlotOutsideImage,
    SlotNotWritable,
    SlotValueChanged,
}

impl fmt::Display for VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(error) => write!(f, "identity validation failed: {error}"),
            Self::SlotOutsideImage => write!(f, "IAT slot is outside the loaded image"),
            Self::SlotNotWritable => write!(f, "IAT slot could not be made writable"),
            Self::SlotValueChanged => write!(f, "IAT slot changed while redirecting"),
        }
    }
}

impl std::error::Error for VerificationError {}

pub fn verify_slot(
    slot: &IatSlot,
    image_base: usize,
    image_size: usize,
    iat_slot_address: usize,
) -> Result<SlotVerification, VerificationError> {
    if iat_slot_address < image_base
        || iat_slot_address.checked_add(8).is_none_or(|end| end > image_base + image_size)
    {
        return Err(VerificationError::SlotOutsideImage);
    }

    // SAFETY: address and range are checked against the mapped image bounds.
    let observed = unsafe { (iat_slot_address as *const u64).read_volatile() } as usize;

    Ok(SlotVerification {
        rva: slot.iat_rva,
        module: slot.module,
        symbol: slot.symbol,
        state: if observed == 0 {
            SlotState::Missing
        } else {
            SlotState::Verified
        },
        observed: (observed != 0).then_some(observed),
    })
}

pub fn redirect_slot(
    image_base: usize,
    image_size: usize,
    iat_slot_address: usize,
    new_address: usize,
) -> Result<usize, VerificationError> {
    if iat_slot_address < image_base
        || iat_slot_address.checked_add(8).is_none_or(|end| end > image_base + image_size)
    {
        return Err(VerificationError::SlotOutsideImage);
    }

    // SAFETY: the caller supplies a mapped image range and the slot is in it.
    let slot = iat_slot_address as *mut u64;
    // SAFETY: reading the volatile slot cannot leave the checked range.
    let previous = unsafe { slot.read_volatile() } as usize;

    // The actual protection change is performed by victory-loader. This
    // function verifies the slot before and after a caller-approved write.
    if previous == 0 {
        return Err(VerificationError::SlotOutsideImage);
    }

    // SAFETY: caller has changed page protection before invoking this helper.
    unsafe { slot.write_volatile(new_address as u64) };

    // SAFETY: the write is bounded and volatile; verify exact replacement.
    let changed = unsafe { slot.read_volatile() } as usize;
    if changed != new_address {
        return Err(VerificationError::SlotValueChanged);
    }

    Ok(previous)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot() -> IatSlot {
        IatSlot {
            module: "xmem.dll",
            symbol: "XMemVirtualAlloc",
            iat_rva: 0x6793a58,
            family: crate::FunctionFamily::VirtualGpu,
        }
    }

    #[test]
    fn rejects_slot_outside_image() {
        let result = verify_slot(&slot(), 0x140000000, 0x1000, 0x150000000);
        assert_eq!(result.unwrap_err(), VerificationError::SlotOutsideImage);
    }

    #[test]
    fn verifies_nonzero_slot_and_reports_missing_zero_slot() {
        let mut missing_words = [0u64; 2];
        let missing_base = missing_words.as_mut_ptr().cast::<u8>() as usize;
        let missing = verify_slot(&slot(), missing_base, 16, missing_base).unwrap();
        assert_eq!(missing.state, SlotState::Missing);

        let mut verified_words = [0x145f3fcc0u64; 2];
        let verified_base = verified_words.as_mut_ptr().cast::<u8>() as usize;
        let verified = verify_slot(&slot(), verified_base, 16, verified_base).unwrap();
        assert_eq!(verified.state, SlotState::Verified);
        assert_eq!(verified.observed, Some(0x145f3fcc0));
    }

    #[test]
    fn redirects_and_verifies_exact_replacement() {
        let mut word = 0x145f3fcc0u64;
        let base = (&mut word as *mut u64).cast::<u8>() as usize;
        let previous = redirect_slot(base, 8, base, 0x180001000).unwrap();
        assert_eq!(previous, 0x145f3fcc0);
        assert_eq!(word, 0x180001000);
    }
}
