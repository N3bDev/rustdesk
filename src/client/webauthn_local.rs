// WebAuthn / CTAP2 passkey relay endpoint on the controlling side.
// Author: Mason Witt
//
// Receives `WebAuthnRelay` proto frames forwarded by the controlled
// side's `webauthn_proxy`, decodes the inner MS-RDPEWA-style CBOR,
// services the request locally via `webauthn.dll` (milestone 1b) or a
// hardcoded stub (milestone 1a), and writes the encoded response back
// onto the encrypted peer connection.
//
// Critical security invariant: the RP ID inside the inbound CBOR is
// passed straight through to webauthn.dll. We never substitute, derive,
// or validate it ourselves. The local OS authenticator (Windows Hello,
// FIDO2 key) is the sole authority on RP-ID binding.

#![cfg(target_os = "windows")]

use hbb_common::{
    log,
    message_proto::{Message, WebAuthnRelay},
    tokio,
    Stream,
};
use webauthn_hook::cbor::{CtapPayload, Opcode};

// Milestone 1b: hand-rolled FFI for webauthn.dll exports lives in a
// `sys` submodule guarded by a future `real-webauthn` feature. Until
// that feature lands, the GetApiVersion path serves the hardcoded
// `STUB_API_VERSION` below and every other opcode returns E_NOTIMPL,
// which makes the hook DLL fall through to the original webauthn.dll.

/// HRESULTs surfaced on the relay path.
const E_NOTIMPL: u32 = 0x8000_4001;
const E_INVALIDARG: u32 = 0x8000_4003;

/// Hardcoded API version surfaced by the milestone 1a stub. Matches what
/// `WebAuthNGetApiVersionNumber()` returns on Windows 11 22H2; lets the
/// hook-side detour log a sensible value in the smoke test.
pub const STUB_API_VERSION: u32 = 4;

/// Entry point called from `io_loop::handle_msg_from_peer` whenever a
/// `WebAuthnRelay` arrives on the encrypted channel. Always responds —
/// either with the operation's payload or a non-zero HRESULT — so the
/// remote-side proxy can unblock its pipe handler.
pub async fn handle_peer_relay(msg: WebAuthnRelay, peer: &mut Stream) {
    if !msg.is_request {
        log::warn!("webauthn_local: ignoring inbound non-request relay op_id={}", msg.op_id);
        return;
    }
    if msg.is_cancel {
        // Cancellation: in a real implementation we'd call
        // WebAuthNCancelCurrentOperation with the cancellation GUID
        // matching this op. For 1a we acknowledge synchronously.
        send_response(peer, msg.op_id, Vec::new(), 0).await;
        return;
    }
    let outcome = service_request(msg.ctap_cbor.as_ref()).await;
    match outcome {
        Ok(payload) => send_response(peer, msg.op_id, payload, 0).await,
        Err(status) => {
            log::warn!("webauthn_local: op_id={} failed: status=0x{status:x}", msg.op_id);
            send_response(peer, msg.op_id, Vec::new(), status).await;
        }
    }
}

async fn service_request(ctap_cbor: &[u8]) -> Result<Vec<u8>, u32> {
    let payload = CtapPayload::decode(ctap_cbor).map_err(|err| {
        log::warn!("webauthn_local: ctap decode failed: {err}");
        E_INVALIDARG
    })?;
    match payload.op {
        Opcode::GetApiVersion => {
            // Milestone 1a stub — real call lands in milestone 1b via
            // sys::WebAuthNGetApiVersionNumber().
            let version = STUB_API_VERSION;
            let resp = CtapPayload::new(Opcode::GetApiVersion, version.to_le_bytes().to_vec());
            resp.encode().map_err(|err| {
                log::warn!("webauthn_local: ctap encode failed: {err}");
                E_INVALIDARG
            })
        }
        // Other opcodes land in 1b. Returning E_NOTIMPL keeps the hook
        // falling through to the original webauthn.dll function.
        _ => Err(E_NOTIMPL),
    }
}

async fn send_response(peer: &mut Stream, op_id: u32, ctap_cbor: Vec<u8>, status: u32) {
    let mut msg = Message::new();
    msg.set_webauthn_relay(WebAuthnRelay {
        op_id,
        ctap_cbor: ctap_cbor.into(),
        is_request: false,
        status,
        is_cancel: false,
        ..Default::default()
    });
    if let Err(err) = peer.send(&msg).await {
        log::warn!("webauthn_local: failed to send response op_id={op_id}: {err:?}");
    }
}

/// Spawn `handle_peer_relay` so the receive loop is not blocked while a
/// request is being serviced. Used from the io_loop dispatch arm.
///
/// NOTE: spawning detaches the response from the `peer: &mut Stream`
/// reference held by the caller, so we receive the Stream's send half
/// via a channel registered at session start. For milestone 1a we keep
/// it simple and inline-await — see `handle_peer_relay` above. This
/// function is reserved for milestone 1b once long-running operations
/// (real biometric prompts) need to overlap.
#[allow(dead_code)]
pub async fn handle_peer_relay_inline(msg: WebAuthnRelay, peer: &mut Stream) {
    handle_peer_relay(msg, peer).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_api_version_roundtrip() {
        let req = CtapPayload::new(Opcode::GetApiVersion, vec![]).encode().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let resp_bytes = runtime.block_on(service_request(&req)).expect("ok");
        let resp = CtapPayload::decode(&resp_bytes).unwrap();
        assert_eq!(resp.op, Opcode::GetApiVersion);
        assert_eq!(
            u32::from_le_bytes([resp.args[0], resp.args[1], resp.args[2], resp.args[3]]),
            STUB_API_VERSION
        );
    }

    #[test]
    fn unknown_opcode_returns_e_notimpl() {
        let req = CtapPayload::new(Opcode::MakeCredential, vec![]).encode().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = runtime.block_on(service_request(&req)).expect_err("should fail");
        assert_eq!(err, E_NOTIMPL);
    }
}
