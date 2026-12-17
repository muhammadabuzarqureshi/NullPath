use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::errors::PathEngineError;

type HmacSha256 = Hmac<Sha256>;

/// 256-bit symmetric ratchet key with automatic zeroization on drop.
/// Does NOT derive `Clone` or `Copy` to prevent untracked secret key duplication.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RatchetKey(pub [u8; 32]);

impl RatchetKey {
    /// Constructs a new RatchetKey wrapper from raw 32 bytes.
    pub fn new(key_bytes: [u8; 32]) -> Self {
        Self(key_bytes)
    }

    /// Explicitly sanctioned key duplication for single-use decryption target key use.
    pub fn duplicate_for_target_use(&self) -> Self {
        Self(self.0)
    }

    /// Advances the forward-secret key chain by one step:
    /// `next_key = HMAC-SHA256(current_key, b"decoypath-v2-chain-next")`.
    pub fn derive_next(&self) -> Self {
        self.derive_labelled(b"decoypath-v2-chain-next")
    }

    /// Derives the single-use key that protects one message:
    /// `message_key = HMAC-SHA256(current_key, b"decoypath-v2-message-key")`.
    ///
    /// The message key is separate from the chain key on purpose. A message key that is kept for a
    /// late packet can open that one packet only; it cannot be used to work out any other key.
    pub fn derive_message_key(&self) -> Self {
        self.derive_labelled(b"decoypath-v2-message-key")
    }

    /// Derives the first chain key for one direction of a channel from the handshake root key.
    pub(crate) fn derive_direction(root: &[u8; 32], label: &[u8]) -> Self {
        hmac_sha256(root, label)
    }

    fn derive_labelled(&self, label: &[u8]) -> Self {
        hmac_sha256(&self.0, label)
    }

    /// Constant-time key equality comparison to prevent timing side-channels.
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

#[cfg(test)]
impl PartialEq for RatchetKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

#[cfg(test)]
impl Eq for RatchetKey {}

impl std::fmt::Debug for RatchetKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RatchetKey([REDACTED])")
    }
}

fn hmac_sha256(key: &[u8; 32], label: &[u8]) -> RatchetKey {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(label);
    let mut digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    let key = RatchetKey(out);
    out.zeroize();
    key
}

/// Deterministically selects a path slot index in range `[0 .. n_paths)` using HMAC-SHA256.
///
/// Returns `Err(PathEngineError::InvalidPathCount)` if `n_paths == 0`.
pub fn select_slot(
    key: &[u8],
    message_id: &[u8],
    n_paths: usize,
) -> Result<usize, PathEngineError> {
    if n_paths == 0 {
        return Err(PathEngineError::InvalidPathCount);
    }

    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| PathEngineError::HmacFailure)?;
    mac.update(message_id);
    let result = mac.finalize();
    let code_bytes = result.into_bytes();

    let value_bytes: [u8; 8] = code_bytes[0..8]
        .try_into()
        .map_err(|_| PathEngineError::HmacFailure)?;
    let raw_val = u64::from_be_bytes(value_bytes);

    Ok((raw_val % (n_paths as u64)) as usize)
}
