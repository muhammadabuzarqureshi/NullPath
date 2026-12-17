use decoypath::{select_slot, PathEngineError, RatchetKey};
use zeroize::Zeroize;

#[test]
fn test_slot_selection_determinism() {
    let key = [0x42u8; 32];
    let message_id = b"msg_1001";
    let n_paths = 10;

    let slot1 = select_slot(&key, message_id, n_paths).expect("Slot 1 selection");
    let slot2 = select_slot(&key, message_id, n_paths).expect("Slot 2 selection");

    assert_eq!(slot1, slot2);
    assert!(slot1 < n_paths);
}

#[test]
fn test_slot_selection_bounds() {
    let key = [0x1Du8; 32];
    let n_paths = 7;

    for i in 0..100 {
        let msg_id = format!("message_{}", i);
        let slot = select_slot(&key, msg_id.as_bytes(), n_paths).expect("Slot selection");
        assert!(slot < n_paths);
    }
}

#[test]
fn test_zero_paths_returns_error() {
    let key = [0x55u8; 32];
    let message_id = b"msg_test";

    let result = select_slot(&key, message_id, 0);
    assert_eq!(result.err(), Some(PathEngineError::InvalidPathCount));
}

#[test]
fn test_ratchet_key_forward_chain() {
    let k0 = RatchetKey::new([0x01u8; 32]);
    let k1 = k0.derive_next();
    let k2 = k1.derive_next();

    assert!(!k0.ct_eq(&k1));
    assert!(!k1.ct_eq(&k2));
    assert!(!k0.ct_eq(&k2));

    // Deterministic progression
    let k1_again = k0.derive_next();
    assert!(k1.ct_eq(&k1_again));
}

#[test]
fn test_ratchet_key_duplicate_for_target_use() {
    let k0 = RatchetKey::new([0x77u8; 32]);
    let target_key = k0.duplicate_for_target_use();

    assert!(k0.ct_eq(&target_key));
    assert_eq!(target_key.0, [0x77u8; 32]);
}

#[test]
fn test_ratchet_key_zeroization() {
    let mut key = RatchetKey::new([0xFFu8; 32]);
    assert_eq!(key.0, [0xFFu8; 32]);

    key.zeroize();
    assert_eq!(key.0, [0u8; 32]);
}

#[test]
fn test_slot_distribution_uniformity() {
    let key = [0x99u8; 32];
    let n_paths = 8;
    let mut counts = vec![0; n_paths];

    for i in 0..1000 {
        let msg_id = format!("msg_dist_{}", i);
        let slot = select_slot(&key, msg_id.as_bytes(), n_paths).expect("Slot");
        counts[slot] += 1;
    }

    // Ensure every slot was selected at least once
    for (slot_idx, count) in counts.iter().enumerate() {
        assert!(*count > 0, "Slot {} was never selected", slot_idx);
    }
}

#[test]
fn chain_and_message_keys_match_hmac_sha256() {
    // Expected values worked out with Python's hmac module.
    let chain = RatchetKey::new([0xAAu8; 32]);
    assert_eq!(
        hex(&chain.derive_next().0),
        "3ed9ac8c4087310bcff2ff5c55defaff7c72696321e0586b645a7f2facbf4179"
    );
    assert_eq!(
        hex(&chain.derive_message_key().0),
        "06fa567fee93ca8026f70a2ea3fd1af517b3b2de5e8d59389d499944b22224d4"
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
