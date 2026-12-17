use decoypath::*;

fn setup_channel_pair(n_paths: usize) -> (SecureChannel, SecureChannel) {
    let (init_priv, init_pub) = generate_identity_keypair();
    let (resp_priv, resp_pub) = generate_identity_keypair();

    let (init_state, init_payload) = InitiatorState::initiate(init_priv, resp_pub);
    let (resp_payload, resp_root_key) =
        ResponderState::respond(&resp_priv, Some(&init_pub), &init_payload).unwrap();
    let init_root_key = init_state.finalize(&resp_payload).unwrap();

    let sender = SecureChannel::new(init_root_key, Role::Initiator, n_paths);
    let receiver = SecureChannel::new(resp_root_key, Role::Responder, n_paths);

    (sender, receiver)
}

#[test]
fn test_channel_in_order_flow() {
    let (mut sender, mut receiver) = setup_channel_pair(4);

    let env0 = sender.send(b"Hello 0", b"msg_0").unwrap();
    let res0 = receiver.receive(&env0, 0, b"msg_0").unwrap();
    assert_eq!(res0, b"Hello 0");
    assert_eq!(receiver.last_seq(), Some(0));

    let env1 = sender.send(b"Hello 1", b"msg_1").unwrap();
    let res1 = receiver.receive(&env1, 1, b"msg_1").unwrap();
    assert_eq!(res1, b"Hello 1");
    assert_eq!(receiver.last_seq(), Some(1));
}

#[test]
fn test_channel_bootstrap_seq_zero() {
    let (mut sender, mut receiver) = setup_channel_pair(4);

    let env0 = sender.send(b"Bootstrap Payload", b"boot_msg").unwrap();
    let res0 = receiver.receive(&env0, 0, b"boot_msg").unwrap();
    assert_eq!(res0, b"Bootstrap Payload");
    assert_eq!(receiver.last_seq(), Some(0));
}

#[test]
fn test_channel_out_of_order_flow() {
    let (mut sender, mut receiver) = setup_channel_pair(4);

    let env0 = sender.send(b"Payload 0", b"msg_0").unwrap();
    let env1 = sender.send(b"Payload 1", b"msg_1").unwrap();
    let env2 = sender.send(b"Payload 2", b"msg_2").unwrap();

    let res0 = receiver.receive(&env0, 0, b"msg_0").unwrap();
    assert_eq!(res0, b"Payload 0");
    assert_eq!(receiver.last_seq(), Some(0));

    let res2 = receiver.receive(&env2, 2, b"msg_2").unwrap();
    assert_eq!(res2, b"Payload 2");
    assert_eq!(receiver.last_seq(), Some(2));

    let res1 = receiver.receive(&env1, 1, b"msg_1").unwrap();
    assert_eq!(res1, b"Payload 1");
    assert_eq!(receiver.last_seq(), Some(2));
}

#[test]
fn test_forged_out_of_order_packet_zero_mutation_attack() {
    let (mut sender, mut receiver) = setup_channel_pair(4);

    let env0 = sender.send(b"Payload 0", b"msg_0").unwrap();
    let env1 = sender.send(b"Payload 1", b"msg_1").unwrap();
    let env2 = sender.send(b"Payload 2", b"msg_2").unwrap();

    receiver.receive(&env0, 0, b"msg_0").unwrap();
    receiver.receive(&env2, 2, b"msg_2").unwrap();
    assert_eq!(receiver.last_seq(), Some(2));

    // ATTACK: Attacker sends a forged packet targeting seq=1 by corrupting envelope slots
    let mut forged_env1 = env1.clone();
    for env in forged_env1.iter_mut() {
        env[20] ^= 0xFF;
    }

    let attack_res = receiver.receive(&forged_env1, 1, b"msg_1");
    assert_eq!(attack_res.err(), Some(ChannelError::AuthenticationFailed));
    assert_eq!(receiver.last_seq(), Some(2));

    // Genuine seq=1 packet arrives later -> MUST STILL SUCCEED!
    let genuine_res = receiver.receive(&env1, 1, b"msg_1").unwrap();
    assert_eq!(genuine_res, b"Payload 1");
    assert_eq!(receiver.last_seq(), Some(2));
}

#[test]
fn test_forged_forward_packet_zero_mutation_attack() {
    let (mut sender, mut receiver) = setup_channel_pair(4);

    let env0 = sender.send(b"Payload 0", b"msg_0").unwrap();
    receiver.receive(&env0, 0, b"msg_0").unwrap();
    assert_eq!(receiver.last_seq(), Some(0));

    // Generate valid envelopes for seq 1..5 on sender side
    let _env1 = sender.send(b"Payload 1", b"msg_1").unwrap();
    let _env2 = sender.send(b"Payload 2", b"msg_2").unwrap();
    let _env3 = sender.send(b"Payload 3", b"msg_3").unwrap();
    let _env4 = sender.send(b"Payload 4", b"msg_4").unwrap();
    let env5 = sender.send(b"Payload 5", b"msg_5").unwrap();

    // ATTACK: Attacker sends a forged packet targeting forward jump seq=5 by corrupting envelope slots
    let mut forged_env5 = env5.clone();
    for env in forged_env5.iter_mut() {
        env[20] ^= 0xAA;
    }

    let attack_res = receiver.receive(&forged_env5, 5, b"msg_5");
    assert_eq!(attack_res.err(), Some(ChannelError::AuthenticationFailed));
    // Receiver last_seq MUST REMAIN AT Some(0), NOT Some(5)!
    assert_eq!(receiver.last_seq(), Some(0));

    // Genuine seq=5 packet arrives later -> MUST STILL SUCCEED!
    let genuine_res = receiver.receive(&env5, 5, b"msg_5").unwrap();
    assert_eq!(genuine_res, b"Payload 5");
    assert_eq!(receiver.last_seq(), Some(5));
}

#[test]
fn test_replayed_sequence_rejected() {
    let (mut sender, mut receiver) = setup_channel_pair(4);

    let env0 = sender.send(b"Payload 0", b"msg_0").unwrap();
    receiver.receive(&env0, 0, b"msg_0").unwrap();

    let res_dup = receiver.receive(&env0, 0, b"msg_0");
    assert_eq!(res_dup.err(), Some(ChannelError::ReplayedSequence));
}

#[test]
fn test_max_skip_window_exceeded() {
    let (mut sender, mut receiver) = setup_channel_pair(4);

    let env0 = sender.send(b"Payload 0", b"msg_0").unwrap();
    receiver.receive(&env0, 0, b"msg_0").unwrap();

    let out_of_bounds_seq = (MAX_SKIP_WINDOW + 2) as u64;
    let dummy_env = vec![[0u8; 1024]; 4];

    let result = receiver.receive(&dummy_env, out_of_bounds_seq, b"msg_huge");
    assert_eq!(result.err(), Some(ChannelError::InvalidSequence));
}

#[test]
fn test_oversized_message_id_rejected() {
    let (mut sender, mut receiver) = setup_channel_pair(4);
    let oversized_msg_id = vec![0x33u8; 257];

    let send_res = sender.send(b"Payload", &oversized_msg_id);
    assert_eq!(send_res.err(), Some(ChannelError::InvalidMessageId));

    let dummy_env = vec![[0u8; 1024]; 4];
    let recv_res = receiver.receive(&dummy_env, 0, &oversized_msg_id);
    assert_eq!(recv_res.err(), Some(ChannelError::InvalidMessageId));
}

#[test]
fn both_sides_can_send_at_the_same_time() {
    let (mut alice, mut bob) = setup_channel_pair(4);

    let from_alice = alice.send(b"hi bob", b"a0").unwrap();
    let from_bob = bob.send(b"hi alice", b"b0").unwrap();

    assert_eq!(bob.receive(&from_alice, 0, b"a0").unwrap(), b"hi bob");
    assert_eq!(alice.receive(&from_bob, 0, b"b0").unwrap(), b"hi alice");
}

#[test]
fn long_conversation_in_both_directions_out_of_order() {
    let (mut alice, mut bob) = setup_channel_pair(3);
    let id = |i: u64| i.to_be_bytes();

    for round in 0..20u64 {
        // Alice sends three messages while Bob sends one; Bob gets Alice's in reverse.
        let sent: Vec<_> = (0..3)
            .map(|_| {
                let seq = alice.next_send_seq();
                (
                    seq,
                    alice.send(format!("a{seq}").as_bytes(), &id(seq)).unwrap(),
                )
            })
            .collect();
        assert_eq!(bob.next_send_seq(), round);
        let reply = bob
            .send(format!("b{round}").as_bytes(), &id(round))
            .unwrap();

        for (seq, envelopes) in sent.iter().rev() {
            let text = bob.receive(envelopes, *seq, &id(*seq)).unwrap();
            assert_eq!(text, format!("a{seq}").as_bytes());
        }
        let text = alice.receive(&reply, round, &id(round)).unwrap();
        assert_eq!(text, format!("b{round}").as_bytes());
    }
}

#[test]
fn a_message_cannot_be_reflected_to_its_sender() {
    let (mut alice, _bob) = setup_channel_pair(4);
    let envelopes = alice.send(b"mine", b"m").unwrap();
    assert_eq!(
        alice.receive(&envelopes, 0, b"m").err(),
        Some(ChannelError::AuthenticationFailed)
    );
}

#[test]
fn failed_send_does_not_use_up_a_sequence_number() {
    let (mut alice, mut bob) = setup_channel_pair(4);
    assert_eq!(
        alice.send(&[0u8; MAX_PAYLOAD_SIZE + 1], b"m").err(),
        Some(ChannelError::PayloadTooLarge)
    );
    assert_eq!(alice.next_send_seq(), 0);
    let envelopes = alice.send(&[7u8; MAX_PAYLOAD_SIZE], b"m").unwrap();
    assert_eq!(
        bob.receive(&envelopes, 0, b"m").unwrap(),
        [7u8; MAX_PAYLOAD_SIZE]
    );
}

#[test]
fn too_small_limit_keeps_the_message() {
    let (mut alice, mut bob) = setup_channel_pair(4);
    let first = alice.send(b"first", b"m0").unwrap();
    let second = alice.send(b"second", b"m1").unwrap();

    // For a packet that is ahead, and then for a late one.
    for (envelopes, seq, id, text) in [
        (&second, 1, b"m1", &b"second"[..]),
        (&first, 0, b"m0", &b"first"[..]),
    ] {
        assert_eq!(
            bob.receive_limited(envelopes, seq, id, 2).err(),
            Some(ChannelError::BufferTooSmall { needed: text.len() })
        );
        assert_eq!(
            bob.receive_limited(envelopes, seq, id, text.len()).unwrap(),
            text
        );
    }
}

#[test]
fn skip_window_limit_is_exact() {
    let (mut alice, mut bob) = setup_channel_pair(2);
    for i in 0..MAX_SKIP_WINDOW {
        let envelopes = alice.send(b"x", b"m").unwrap();
        if i == MAX_SKIP_WINDOW - 1 {
            assert_eq!(bob.receive(&envelopes, i as u64, b"m").unwrap(), b"x");
        }
    }
    let (_, mut other) = setup_channel_pair(2);
    let junk = [[0u8; ENVELOPE_TOTAL_LEN]; 2];
    assert_eq!(
        other.receive(&junk, MAX_SKIP_WINDOW as u64, b"m").err(),
        Some(ChannelError::InvalidSequence)
    );
}

#[test]
fn wrong_number_of_envelopes_is_rejected() {
    let (mut alice, mut bob) = setup_channel_pair(4);
    let envelopes = alice.send(b"x", b"m").unwrap();
    assert!(bob.receive(&envelopes[..3], 0, b"m").is_err());
    assert_eq!(bob.receive(&envelopes, 0, b"m").unwrap(), b"x");
}
