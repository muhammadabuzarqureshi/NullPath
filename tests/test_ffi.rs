#![cfg(feature = "cffi")]
use decoypath::*;

#[test]
fn test_ffi_abi_version() {
    assert_eq!(decoypath_abi_version(), 1);
}

#[test]
fn test_ffi_end_to_end_handshake_and_channel() {
    unsafe {
        // 1. Generate identity keypairs
        let mut init_priv = [0u8; 32];
        let mut init_pub = [0u8; 32];
        let mut resp_priv = [0u8; 32];
        let mut resp_pub = [0u8; 32];

        assert_eq!(
            decoypath_generate_identity_keypair(init_priv.as_mut_ptr(), init_pub.as_mut_ptr()),
            DECOYPATH_OK
        );
        assert_eq!(
            decoypath_generate_identity_keypair(resp_priv.as_mut_ptr(), resp_pub.as_mut_ptr()),
            DECOYPATH_OK
        );

        // 2. Initiator initiate
        let mut init_state_ptr: *mut DecoypathInitiatorState = std::ptr::null_mut();
        let mut init_payload = [0u8; INIT_PAYLOAD_LEN];
        let mut init_payload_len = init_payload.len();

        assert_eq!(
            decoypath_initiator_initiate(
                init_priv.as_ptr(),
                resp_pub.as_ptr(),
                &mut init_state_ptr,
                init_payload.as_mut_ptr(),
                &mut init_payload_len
            ),
            DECOYPATH_OK
        );
        assert!(!init_state_ptr.is_null());
        assert_eq!(init_payload_len, INIT_PAYLOAD_LEN);

        // 3. Responder respond
        let mut resp_channel_ptr: *mut DecoypathChannel = std::ptr::null_mut();
        let mut resp_payload = [0u8; RESP_PAYLOAD_LEN];
        let mut resp_payload_len = resp_payload.len();

        assert_eq!(
            decoypath_responder_respond(
                resp_priv.as_ptr(),
                init_pub.as_ptr(),
                init_payload.as_ptr(),
                init_payload_len,
                resp_payload.as_mut_ptr(),
                &mut resp_payload_len,
                &mut resp_channel_ptr,
                4
            ),
            DECOYPATH_OK
        );
        assert!(!resp_channel_ptr.is_null());
        assert_eq!(resp_payload_len, RESP_PAYLOAD_LEN);

        // 4. Initiator finalize
        let mut init_channel_ptr: *mut DecoypathChannel = std::ptr::null_mut();

        assert_eq!(
            decoypath_initiator_finalize(
                init_state_ptr,
                resp_payload.as_ptr(),
                resp_payload_len,
                &mut init_channel_ptr,
                4
            ),
            DECOYPATH_OK
        );
        assert!(!init_channel_ptr.is_null());

        // 5. Channel message exchange across FFI boundary
        let payload = b"Hello over C ABI!";
        let msg_id = b"msg_ffi_0";

        let mut envelopes_buf = vec![0u8; 4 * ENVELOPE_TOTAL_LEN];
        let mut envelopes_len = envelopes_buf.len();

        assert_eq!(
            decoypath_channel_send(
                init_channel_ptr,
                payload.as_ptr(),
                payload.len(),
                msg_id.as_ptr(),
                msg_id.len(),
                envelopes_buf.as_mut_ptr(),
                &mut envelopes_len
            ),
            DECOYPATH_OK
        );
        assert_eq!(envelopes_len, 4 * ENVELOPE_TOTAL_LEN);

        let mut out_payload = vec![0u8; 992];
        let mut out_payload_len = out_payload.len();

        assert_eq!(
            decoypath_channel_receive(
                resp_channel_ptr,
                envelopes_buf.as_ptr(),
                envelopes_len,
                0,
                msg_id.as_ptr(),
                msg_id.len(),
                out_payload.as_mut_ptr(),
                &mut out_payload_len
            ),
            DECOYPATH_OK
        );

        assert_eq!(&out_payload[..out_payload_len], payload);

        // 6. Test granular error: Replaying seq 0 returns DECOYPATH_ERR_REPLAYED_SEQUENCE
        let mut dup_payload = vec![0u8; 992];
        let mut dup_payload_len = dup_payload.len();

        assert_eq!(
            decoypath_channel_receive(
                resp_channel_ptr,
                envelopes_buf.as_ptr(),
                envelopes_len,
                0,
                msg_id.as_ptr(),
                msg_id.len(),
                dup_payload.as_mut_ptr(),
                &mut dup_payload_len
            ),
            DECOYPATH_ERR_REPLAYED_SEQUENCE
        );

        // 7. Test oversized message_id_len (257 bytes) returns DECOYPATH_ERR_INVALID_MESSAGE_ID with valid channel
        let oversized_msg_id = vec![0xEEu8; 257];
        let mut send_out_len = 4 * ENVELOPE_TOTAL_LEN;
        let mut send_env_buf = vec![0u8; send_out_len];

        assert_eq!(
            decoypath_channel_send(
                init_channel_ptr,
                payload.as_ptr(),
                payload.len(),
                oversized_msg_id.as_ptr(),
                oversized_msg_id.len(),
                send_env_buf.as_mut_ptr(),
                &mut send_out_len
            ),
            DECOYPATH_ERR_INVALID_MESSAGE_ID
        );

        // 8. Free channel pointers
        decoypath_channel_free(init_channel_ptr);
        decoypath_channel_free(resp_channel_ptr);
    }
}

#[test]
fn test_ffi_null_pointer_rejection() {
    unsafe {
        assert_eq!(
            decoypath_generate_identity_keypair(std::ptr::null_mut(), std::ptr::null_mut()),
            DECOYPATH_ERR_NULL_POINTER
        );

        let mut out_channel: *mut DecoypathChannel = std::ptr::null_mut();
        assert_eq!(
            decoypath_initiator_finalize(
                std::ptr::null_mut(),
                std::ptr::null(),
                RESP_PAYLOAD_LEN,
                &mut out_channel,
                4
            ),
            DECOYPATH_ERR_NULL_POINTER
        );
    }
}

/// Runs the handshake over the C interface and returns (initiator, responder).
unsafe fn channel_pair(n_paths: usize) -> (*mut DecoypathChannel, *mut DecoypathChannel) {
    let (state, response) = start_handshake(n_paths);
    let mut initiator = std::ptr::null_mut();
    assert_eq!(
        decoypath_initiator_finalize(
            state,
            response.0.as_ptr(),
            response.0.len(),
            &mut initiator,
            n_paths
        ),
        DECOYPATH_OK
    );
    (initiator, response.1)
}

unsafe fn start_handshake(
    n_paths: usize,
) -> (
    *mut DecoypathInitiatorState,
    ([u8; RESP_PAYLOAD_LEN], *mut DecoypathChannel),
) {
    let (mut a_priv, mut a_pub, mut b_priv, mut b_pub) =
        ([0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]);
    decoypath_generate_identity_keypair(a_priv.as_mut_ptr(), a_pub.as_mut_ptr());
    decoypath_generate_identity_keypair(b_priv.as_mut_ptr(), b_pub.as_mut_ptr());

    let mut state = std::ptr::null_mut();
    let mut init = [0u8; INIT_PAYLOAD_LEN];
    let mut init_len = init.len();
    assert_eq!(
        decoypath_initiator_initiate(
            a_priv.as_ptr(),
            b_pub.as_ptr(),
            &mut state,
            init.as_mut_ptr(),
            &mut init_len
        ),
        DECOYPATH_OK
    );
    let mut responder = std::ptr::null_mut();
    let mut resp = [0u8; RESP_PAYLOAD_LEN];
    let mut resp_len = resp.len();
    assert_eq!(
        decoypath_responder_respond(
            b_priv.as_ptr(),
            a_pub.as_ptr(),
            init.as_ptr(),
            init_len,
            resp.as_mut_ptr(),
            &mut resp_len,
            &mut responder,
            n_paths
        ),
        DECOYPATH_OK
    );
    (state, (resp, responder))
}

#[test]
fn too_small_buffers_lose_nothing() {
    unsafe {
        let (alice, bob) = channel_pair(2);
        let text = b"still here";
        let id = b"m";

        // Sending: the first call fails, the retry must use the same sequence number.
        let mut envelopes = vec![0u8; 2 * ENVELOPE_TOTAL_LEN];
        let mut send = |capacity: usize| {
            let mut len = capacity;
            let code = decoypath_channel_send(
                alice,
                text.as_ptr(),
                text.len(),
                id.as_ptr(),
                id.len(),
                envelopes.as_mut_ptr(),
                &mut len,
            );
            (code, len)
        };
        let full = 2 * ENVELOPE_TOTAL_LEN;
        assert_eq!(send(10), (DECOYPATH_ERR_BUFFER_TOO_SMALL, full));
        let mut seq = 99;
        assert_eq!(
            decoypath_channel_next_send_seq(alice, &mut seq),
            DECOYPATH_OK
        );
        assert_eq!(seq, 0);
        assert_eq!(send(full), (DECOYPATH_OK, full));
        assert_eq!(
            decoypath_channel_next_send_seq(alice, &mut seq),
            DECOYPATH_OK
        );
        assert_eq!(seq, 1);

        // Receiving: the first call fails, the retry must still find the message.
        let mut out = vec![0u8; MAX_PAYLOAD_SIZE];
        let mut receive = |capacity: usize| {
            let mut len = capacity;
            let code = decoypath_channel_receive(
                bob,
                envelopes.as_ptr(),
                envelopes.len(),
                0,
                id.as_ptr(),
                id.len(),
                out.as_mut_ptr(),
                &mut len,
            );
            (code, len)
        };
        assert_eq!(receive(3), (DECOYPATH_ERR_BUFFER_TOO_SMALL, text.len()));
        assert_eq!(receive(text.len()), (DECOYPATH_OK, text.len()));
        assert_eq!(&out[..text.len()], text);

        decoypath_channel_free(alice);
        decoypath_channel_free(bob);
    }
}

#[test]
fn finalize_consumes_the_state_when_another_argument_is_null() {
    unsafe {
        let (state, (_, responder)) = start_handshake(2);
        let mut channel = std::ptr::null_mut();
        assert_eq!(
            decoypath_initiator_finalize(state, std::ptr::null(), 0, &mut channel, 2),
            DECOYPATH_ERR_NULL_POINTER
        );
        assert!(channel.is_null());
        // `state` is freed now. Under AddressSanitizer or Valgrind a leak would show here.
        decoypath_channel_free(responder);
    }
}
