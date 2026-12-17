use std::collections::BTreeMap;

use zeroize::Zeroize;

use crate::anti_replay::AntiReplayStore;
use crate::decoy::generate_multi_path_slots;
use crate::envelope::{open, seal, ENVELOPE_TOTAL_LEN, MAX_PAYLOAD_SIZE};
use crate::errors::ChannelError;
use crate::path_engine::{select_slot, RatchetKey};
use crate::types::RootKey;

/// Maximum allowed sequence number skip window (1000 messages).
pub const MAX_SKIP_WINDOW: usize = 1000;

/// Maximum capacity limit for skipped_keys table (1000 entries).
pub const MAX_SKIPPED_KEYS: usize = 1000;

/// Maximum allowed byte length for message_id (256 bytes).
pub const MAX_MESSAGE_ID_LEN: usize = 256;

/// Which side of the handshake this channel belongs to.
///
/// The two sides of one channel must use different roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The side that called `InitiatorState::initiate`.
    Initiator,
    /// The side that called `ResponderState::respond`.
    Responder,
}

const LABEL_INITIATOR_TO_RESPONDER: &[u8] = b"decoypath-v2-initiator-to-responder";
const LABEL_RESPONDER_TO_INITIATOR: &[u8] = b"decoypath-v2-responder-to-initiator";

/// Two-way secure channel with multi-path envelopes and replay protection.
///
/// Each direction has its own key chain and its own sequence numbers, both starting at 0. The two
/// sides can therefore send at the same time, in any order, without ever sharing a message key.
///
/// # Cost of a forged packet
/// A packet that claims a far-away sequence number makes the receiver derive at most
/// `MAX_SKIP_WINDOW` (1000) keys before it is rejected. That work is bounded, not free:
/// applications on untrusted networks should also limit the packet rate per peer.
pub struct SecureChannel {
    /// Sequence number the next sent message will use.
    next_send_seq: u64,
    send_chain: RatchetKey,
    /// Highest sequence number received and authenticated so far.
    last_seq: Option<u64>,
    recv_chain: RatchetKey,
    /// Message keys (not chain keys) of packets that have not arrived yet.
    skipped_keys: BTreeMap<u64, RatchetKey>,
    anti_replay: AntiReplayStore,
    n_paths: usize,
}

impl SecureChannel {
    /// Creates a channel from the handshake root key, this side's role and the number of paths.
    pub fn new(root_key: RootKey, role: Role, n_paths: usize) -> Self {
        let to_responder = RatchetKey::derive_direction(&root_key.0, LABEL_INITIATOR_TO_RESPONDER);
        let to_initiator = RatchetKey::derive_direction(&root_key.0, LABEL_RESPONDER_TO_INITIATOR);
        let (send_chain, recv_chain) = match role {
            Role::Initiator => (to_responder, to_initiator),
            Role::Responder => (to_initiator, to_responder),
        };

        Self {
            next_send_seq: 0,
            send_chain,
            last_seq: None,
            recv_chain,
            skipped_keys: BTreeMap::new(),
            anti_replay: AntiReplayStore::new(),
            n_paths,
        }
    }

    /// Helper to construct AAD payload binding sequence number and message ID:
    /// `b"decoypath-v1-msg-aad:" || seq.to_be_bytes() || message_id`.
    fn construct_aad(seq: u64, message_id: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(21 + 8 + message_id.len());
        aad.extend_from_slice(b"decoypath-v1-msg-aad:");
        aad.extend_from_slice(&seq.to_be_bytes());
        aad.extend_from_slice(message_id);
        aad
    }

    /// Evicts oldest skipped keys in O(log N) time when `skipped_keys` capacity exceeds `MAX_SKIPPED_KEYS`.
    fn evict_oldest_skipped_keys(&mut self) {
        while self.skipped_keys.len() > MAX_SKIPPED_KEYS {
            // pop_first() pops min_seq key by move, dropping & zeroizing the RatchetKey
            if self.skipped_keys.pop_first().is_none() {
                break;
            }
        }
    }

    /// Encrypts a payload and returns `n_paths` envelopes: one real, the others decoys.
    ///
    /// The receiver needs the sequence number this message used. It is the value
    /// [`next_send_seq`](Self::next_send_seq) returned just before this call.
    /// If this returns an error, nothing has changed and the sequence number is not used up.
    pub fn send(
        &mut self,
        payload: &[u8],
        message_id: &[u8],
    ) -> Result<Vec<[u8; ENVELOPE_TOTAL_LEN]>, ChannelError> {
        if message_id.len() > MAX_MESSAGE_ID_LEN {
            return Err(ChannelError::InvalidMessageId);
        }
        if payload.len() > MAX_PAYLOAD_SIZE {
            return Err(ChannelError::PayloadTooLarge);
        }

        let seq = self.next_send_seq;
        let following_seq = seq.checked_add(1).ok_or(ChannelError::InvalidSequence)?;
        let message_key = self.send_chain.derive_message_key();

        let valid_slot = select_slot(&message_key.0, message_id, self.n_paths)
            .map_err(|_| ChannelError::DecoyFailure)?;
        let aad = Self::construct_aad(seq, message_id);
        let real_envelope =
            seal(&message_key.0, payload, &aad).map_err(|_| ChannelError::AuthenticationFailed)?;
        let envelopes = generate_multi_path_slots(real_envelope, valid_slot, self.n_paths, &aad)
            .map_err(|_| ChannelError::DecoyFailure)?;

        // Everything worked: move the sending chain on by one step.
        self.send_chain = self.send_chain.derive_next();
        self.next_send_seq = following_seq;

        Ok(envelopes)
    }

    /// Authenticates and decrypts one set of envelopes.
    ///
    /// Packets may arrive late or out of order. If this returns an error, nothing has changed.
    pub fn receive(
        &mut self,
        envelopes: &[[u8; ENVELOPE_TOTAL_LEN]],
        seq: u64,
        message_id: &[u8],
    ) -> Result<Vec<u8>, ChannelError> {
        self.receive_limited(envelopes, seq, message_id, MAX_PAYLOAD_SIZE)
    }

    /// Like [`receive`](Self::receive), for callers with a fixed-size output buffer.
    ///
    /// If the message is longer than `max_len`, this returns `BufferTooSmall` with the size needed
    /// and leaves the message unused, so the same packet can be received again.
    pub fn receive_limited(
        &mut self,
        envelopes: &[[u8; ENVELOPE_TOTAL_LEN]],
        seq: u64,
        message_id: &[u8],
        max_len: usize,
    ) -> Result<Vec<u8>, ChannelError> {
        if message_id.len() > MAX_MESSAGE_ID_LEN {
            return Err(ChannelError::InvalidMessageId);
        }
        if envelopes.len() != self.n_paths {
            return Err(ChannelError::DecoyFailure);
        }

        // Step 1: find the message key. Nothing in `self` changes before step 5.
        let mut newly_skipped = Vec::new();
        let message_key;
        // Receiving chain after this message, or None when a late packet uses a stored key.
        let mut advanced_chain = None;

        if self.last_seq.is_none_or(|last| seq > last) {
            let first = self.last_seq.map_or(0, |last| last + 1);
            if seq - first >= MAX_SKIP_WINDOW as u64 {
                return Err(ChannelError::InvalidSequence);
            }
            let mut chain = self.recv_chain.duplicate_for_target_use();
            for skipped in first..seq {
                newly_skipped.push((skipped, chain.derive_message_key()));
                chain = chain.derive_next();
            }
            message_key = chain.derive_message_key();
            advanced_chain = Some(chain.derive_next());
        } else {
            message_key = match self.skipped_keys.get(&seq) {
                Some(key) => key.duplicate_for_target_use(),
                None if self.anti_replay.contains(seq, message_id) => {
                    return Err(ChannelError::ReplayedSequence)
                }
                None => return Err(ChannelError::SkippedKeyExpired),
            };
        }

        // Step 2: find the slot that holds the real envelope.
        let slot = select_slot(&message_key.0, message_id, self.n_paths)
            .map_err(|_| ChannelError::DecoyFailure)?;

        // Step 3: authenticate and decrypt.
        let aad = Self::construct_aad(seq, message_id);
        let mut payload = open(&message_key.0, &envelopes[slot], &aad)
            .map_err(|_| ChannelError::AuthenticationFailed)?;
        if payload.len() > max_len {
            let needed = payload.len();
            payload.zeroize();
            return Err(ChannelError::BufferTooSmall { needed });
        }

        // Step 4: record the message so a replay is recognised.
        if !self.anti_replay.check_and_insert(seq, message_id) {
            payload.zeroize();
            return Err(ChannelError::ReplayedSequence);
        }

        // Step 5: every check passed, so save the new state.
        if let Some(chain) = advanced_chain {
            self.skipped_keys.extend(newly_skipped);
            self.evict_oldest_skipped_keys();
            self.last_seq = Some(seq);
            self.recv_chain = chain;
        } else {
            self.skipped_keys.remove(&seq);
        }

        Ok(payload)
    }

    /// Returns the highest sequence number received and authenticated so far.
    pub fn last_seq(&self) -> Option<u64> {
        self.last_seq
    }

    /// Returns the sequence number the next [`send`](Self::send) will use.
    pub fn next_send_seq(&self) -> u64 {
        self.next_send_seq
    }

    /// Returns the number of envelopes each message is sent as.
    pub fn n_paths(&self) -> usize {
        self.n_paths
    }
}
