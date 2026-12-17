<div align="center">

<img src="assets/nullpath_hero_banner.jpg" alt="NullPath" width="60%"/>

# NullPath

**An experimental secure channel in Rust that hides message sizes and sends decoys next to every real message.**

[![Tests](https://github.com/muhammadabuzarqureshi/NullPath/actions/workflows/tests.yml/badge.svg)](https://github.com/muhammadabuzarqureshi/NullPath/actions/workflows/tests.yml)
[![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org)
[![License: MIT or Apache-2.0](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-blue.svg)](#license)

</div>

> [!WARNING]
> **NullPath has had no outside security review.** It uses well-known cryptography crates, but the protocol that combines them is custom. Use it to learn and experiment. Do not use it to protect people or data that matter.

The Rust crate is called `decoypath`. NullPath is the name of the project.

## What it does

Encryption hides what a message says, but not how long it is. NullPath does three things about that:

- **Fixed size.** Every message becomes envelopes of exactly 1024 bytes, whether it holds 1 byte or 992.
- **Decoys.** Every message is sent as *N* envelopes. One is real and the others are encrypted random data. Without the key, they look the same.
- **A new key for every message.** Keys are used once and then wiped, so a stolen key does not open older messages.

## What it does not hide

- **When you send, how often, and to whom.** NullPath only sends when your app does. It does not send cover traffic, delay messages, or hide IP addresses.
- **How many messages you send.** Each one is a visible group of *N* envelopes.
- **Which paths you use.** NullPath gives you *N* envelopes. Sending them over different routes is your app's job. Anyone who sees all the routes can still link the group.
- **The sequence number and message ID,** if your app sends them in the open. See [Sending the sequence number](#sending-the-sequence-number).

If you need to hide who talks to whom, use Tor or a mix network.

## Use it

The crate is **not on crates.io**. Add it from GitHub:

```toml
[dependencies]
decoypath = { git = "https://github.com/muhammadabuzarqureshi/NullPath", tag = "v0.2.0" }
```

A complete conversation, also in [`examples/conversation.rs`](examples/conversation.rs) (`cargo run --example conversation`):

```rust
use decoypath::{
    generate_identity_keypair, InitiatorState, ResponderState, Role, SecureChannel,
};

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
```

Pass the expected public key to `respond`. With `None`, Bob accepts anyone, and Alice's identity is not checked.

### Sending the sequence number

To open a message, the receiver needs its sequence number and message ID. NullPath checks both but does not send them. You have two choices:

- **Your connection keeps messages in order (TCP, WebSocket).** Send neither. Both sides count from 0 and use the counter as the message ID. An observer learns nothing extra.
- **Messages can be lost or reordered (UDP).** Send the sequence number next to the envelopes and use it as the message ID. An observer can then see the order and number of messages. Changing the number only makes the message fail.

Never put names, topics or times in a message ID that you send in the open.

## Use it from C

Build the library with the `cffi` feature. The header is [`include/decoypath.h`](include/decoypath.h) and a complete program is in [`tests/ffi_smoke_test.c`](tests/ffi_smoke_test.c).

```bash
cargo build --release --features cffi
cc -Iinclude tests/ffi_smoke_test.c target/release/libdecoypath.a -lpthread -ldl -lm -o smoke && ./smoke
```

- If a buffer is too small you get `DECOYPATH_ERR_BUFFER_TOO_SMALL` and the size needed. Nothing is lost, so call again.
- `decoypath_initiator_finalize` always frees the handshake state, even when it fails.
- Keys and messages copied into your buffers are yours to wipe.

Other languages can call the same C functions. There are no ready-made Python or Node.js packages.

## How it works

```mermaid
sequenceDiagram
    participant A as Initiator
    participant B as Responder
    A->>B: identity key, one-time key, nonce, signature (144 bytes)
    Note over B: checks identity and signature
    B->>A: identity key, one-time key, nonce, signature over both sides (144 bytes)
    Note over A: checks identity and signature
    Note over A,B: both derive the same root key with HKDF-SHA256
```

**Keys.** The root key gives two separate key chains, one for each direction. For every message, a chain makes two new values with HMAC-SHA256:

```text
message key = HMAC(chain key, "decoypath-v2-message-key")   used once, then wiped
next chain  = HMAC(chain key, "decoypath-v2-chain-next")    replaces the chain key
```

A message key kept for a late packet can open only that packet.

**Sending.** The message and random padding are sealed into a 1024-byte envelope with ChaCha20-Poly1305. HMAC picks the envelope's position from the message key and message ID, and the other positions get decoys.

**Receiving.** The channel finds the key, finds the position, and checks and decrypts the envelope. Only then does it change its own state. A forged, damaged or replayed packet changes nothing, so the real one still works afterwards.

**Limits**

| Limit | Value |
|---|---|
| Message size | 992 bytes |
| Message ID | 256 bytes |
| Envelopes per message (C interface) | 64 |
| Messages that may be missing before the next one | 999 |
| Keys kept for late packets | 1000 |

A forged packet can make the receiver derive up to 1000 keys before it is rejected, so limit how many packets you accept per peer.

## Compared with other protocols

Use one of these for real work. They are standards or widely used, and experts have studied them.

| | NullPath | TLS 1.3 | Noise | Signal | Tor |
|---|---|---|---|---|---|
| Outside review | None | Extensive | Extensive | Extensive | Extensive |
| Hides message size | Always, one fixed size | Optional padding | Optional padding | Some padding | Fixed-size cells |
| Decoys | With every message | No | No | No | Some padding traffic |
| Hides who you talk to | No | No | No | Partly (sealed sender) | Yes |
| Out-of-order messages | Yes | No (DTLS does) | Possible, up to the app | Yes | No |
| Recovers after a key is stolen | No, needs a new handshake | No, needs a new handshake | No, needs a new handshake | Yes | New circuits |

## Security notes

| Threat | What NullPath does |
|---|---|
| Someone in the middle | Both sides sign the handshake with Ed25519, if you check both identities |
| Replayed packets | Every message key works once |
| Both sides sending at once | Each direction has its own keys |
| Forged packets | Rejected without changing any state |
| Weak one-time keys | An all-zero shared secret is refused |
| Stolen key | Older messages stay closed; later ones in the same direction do not |
| Malware on your device | Nothing |

The building blocks are `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `hkdf`, `hmac`, `sha2` and `zeroize`. `unsafe` code is only in [`src/ffi.rs`](src/ffi.rs).

Found a security problem? Please [report it privately](https://github.com/muhammadabuzarqureshi/NullPath/security/advisories/new).

## Tests

```bash
cargo test --features cffi
```

They cover the handshake, two-way and out-of-order messages, forged and replayed packets, size limits, and the C interface. On every push GitHub runs them on Linux, Windows and macOS. It also compiles the C program and checks it for memory errors and leaks with Valgrind.

## Changes in 0.2.0

Version 0.2.0 cannot talk to 0.1.0.

- `SecureChannel::new` now needs a `Role`. In 0.1.0 both directions shared one key chain, so two people sending at once reused a key and broke the channel.
- Message keys are separate from chain keys. In 0.1.0 a key kept for a late packet could be used to work out all later keys.
- The C interface no longer loses a message when a buffer is too small.
- New: `next_send_seq`, `receive_limited` and `decoypath_channel_next_send_seq`.

Notes written while building 0.1.0 are in [`docs/history`](docs/history).

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer.

Built by [Muhammad Abu Zar Qureshi](https://github.com/muhammadabuzarqureshi).
