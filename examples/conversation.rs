//! Two people talk over NullPath. Run with `cargo run --example conversation`.
use decoypath::{generate_identity_keypair, InitiatorState, ResponderState, Role, SecureChannel};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Long-term keys. Each side must already know the other's public key.
    let (alice_priv, alice_pub) = generate_identity_keypair();
    let (bob_priv, bob_pub) = generate_identity_keypair();

    // 2. Handshake: one message each way, 144 bytes each.
    let (alice_state, hello) = InitiatorState::initiate(alice_priv, bob_pub);
    let (reply, bob_root) = ResponderState::respond(&bob_priv, Some(&alice_pub), &hello)?;
    let alice_root = alice_state.finalize(&reply)?;

    // 3. One channel each, with 4 envelopes per message. The roles must differ.
    let mut alice = SecureChannel::new(alice_root, Role::Initiator, 4);
    let mut bob = SecureChannel::new(bob_root, Role::Responder, 4);

    // 4. Both sides can send at any time. Each direction counts from 0.
    let seq = alice.next_send_seq();
    let envelopes = alice.send(b"Hi Bob", b"a-0")?;
    assert_eq!(bob.receive(&envelopes, seq, b"a-0")?, b"Hi Bob");

    let seq = bob.next_send_seq();
    let envelopes = bob.send(b"Hi Alice", b"b-0")?;
    assert_eq!(alice.receive(&envelopes, seq, b"b-0")?, b"Hi Alice");

    println!("Both messages arrived.");
    Ok(())
}
