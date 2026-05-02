// WebAuthn / CTAP2 passkey relay proxy on the controlled side.
// Author: Mason Witt
//
// Owns the named-pipe server at \\.\pipe\rustdesk_webauthn that the
// injected webauthn_hook DLL connects to. Forwards each CBOR frame
// onto the active peer connection as a WebAuthnRelay protobuf message,
// then routes the controller's response back to the awaiting pipe
// handler keyed by op_id.
//
// Failure modes are explicit: if no peer connection is registered, the
// pipe handler responds with a non-zero HRESULT so the hook DLL falls
// through to the original webauthn.dll function. We never block the
// pipe indefinitely.

#![cfg(target_os = "windows")]

use super::connection::Sender;
use hbb_common::{
    anyhow::Result,
    log,
    message_proto::{message, Message, WebAuthnRelay},
    protobuf::Message as _,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::windows::named_pipe::{NamedPipeServer, ServerOptions},
        sync::{oneshot, Mutex as AsyncMutex},
        time::{timeout, Duration},
    },
};
use std::{
    collections::HashMap,
    sync::Arc,
    time::Instant,
};
use webauthn_hook::{relay::RelayFrame, MAX_FRAME_BYTES, PIPE_NAME};

/// HRESULT returned to the hook when there is no active peer connection
/// or the controller did not answer in time. Equivalent to E_FAIL.
const E_FAIL: u32 = 0x8000_4005;

/// Maximum time we wait for the controller to answer a relay request.
/// Browsers fire cancels constantly during conditional UI flows; if the
/// controller is silent past this window we give up on the op so the
/// hook can fall through and the user is not stuck.
const PEER_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Default)]
struct ProxyState {
    pending: HashMap<u32, oneshot::Sender<RelayFrame>>,
    active_peer: Option<Sender>,
}

#[derive(Clone, Default)]
pub struct WebAuthnProxy {
    state: Arc<AsyncMutex<ProxyState>>,
}

hbb_common::lazy_static::lazy_static! {
    static ref GLOBAL: WebAuthnProxy = WebAuthnProxy::default();
}

/// Get the singleton proxy. The first call to `start_pipe_server()` lazily
/// brings up the accept loop; subsequent calls are no-ops.
pub fn instance() -> &'static WebAuthnProxy {
    &GLOBAL
}

static SERVER_STARTED: std::sync::Once = std::sync::Once::new();

/// Spin up the named-pipe accept loop. Idempotent.
pub fn start_pipe_server() {
    SERVER_STARTED.call_once(|| {
        tokio::spawn(async move {
            if let Err(err) = accept_loop().await {
                log::warn!("webauthn_proxy accept loop ended: {err:#}");
            }
        });
    });
}

/// Register the active peer connection's outbound sender. Called from
/// `Connection::on_message` after authentication succeeds. There is at
/// most one active relay session at a time; a new registration replaces
/// the previous one.
pub async fn register_peer(tx: Sender) {
    let mut s = GLOBAL.state.lock().await;
    s.active_peer = Some(tx);
    log::info!("webauthn_proxy: peer registered");
}

/// Drop the registered peer. Called when a Connection closes.
pub async fn unregister_peer() {
    let mut s = GLOBAL.state.lock().await;
    s.active_peer = None;
    // Wake any pending pipe handlers with a synthetic failure so they
    // unblock and write an HRESULT back to their hook.
    let pending = std::mem::take(&mut s.pending);
    drop(s);
    for (op_id, sender) in pending {
        let _ = sender.send(RelayFrame::response(op_id, Vec::new(), E_FAIL));
    }
    log::info!("webauthn_proxy: peer unregistered");
}

/// Called by `Connection::on_message` when a WebAuthnRelay message
/// arrives from the peer. Routes the response back to the pipe handler
/// blocked on op_id.
pub async fn handle_peer_response(msg: WebAuthnRelay) {
    if msg.is_request {
        // We don't expect inbound requests on the controlled side. Log
        // and drop; this could be a future feature (e.g. server-pushed
        // cancel) but is out of scope for milestone 1.
        log::warn!("webauthn_proxy: dropping unsolicited request op_id={}", msg.op_id);
        return;
    }
    let frame = RelayFrame {
        op_id: msg.op_id,
        ctap_cbor: msg.ctap_cbor.to_vec(),
        is_request: false,
        status: msg.status,
        is_cancel: msg.is_cancel,
    };
    let mut s = GLOBAL.state.lock().await;
    if let Some(sender) = s.pending.remove(&frame.op_id) {
        let _ = sender.send(frame);
    } else {
        log::warn!("webauthn_proxy: no pending op for op_id={}", msg.op_id);
    }
}

async fn accept_loop() -> Result<()> {
    log::info!("webauthn_proxy: pipe server starting at {PIPE_NAME}");
    let mut first = true;
    loop {
        let server = if first {
            // First instance must use `create` so subsequent connects fall through.
            ServerOptions::new()
                .first_pipe_instance(true)
                .max_instances(255)
                .pipe_mode(hbb_common::tokio::net::windows::named_pipe::PipeMode::Message)
                .create(PIPE_NAME)?
        } else {
            ServerOptions::new()
                .max_instances(255)
                .pipe_mode(hbb_common::tokio::net::windows::named_pipe::PipeMode::Message)
                .create(PIPE_NAME)?
        };
        first = false;
        if let Err(err) = server.connect().await {
            log::warn!("webauthn_proxy: connect failed: {err:?}");
            continue;
        }
        tokio::spawn(async move {
            if let Err(err) = handle_pipe(server).await {
                log::info!("webauthn_proxy: pipe handler ended: {err:#}");
            }
        });
    }
}

async fn handle_pipe(mut pipe: NamedPipeServer) -> Result<()> {
    loop {
        let frame = match read_frame(&mut pipe).await {
            Ok(f) => f,
            Err(err) => {
                log::info!("webauthn_proxy: pipe closed: {err}");
                return Ok(());
            }
        };
        let resp = if frame.is_cancel {
            forward_cancel(frame).await
        } else {
            forward_request(frame).await
        };
        if let Err(err) = write_frame(&mut pipe, &resp).await {
            log::warn!("webauthn_proxy: pipe write failed: {err}");
            return Ok(());
        }
    }
}

async fn forward_request(req: RelayFrame) -> RelayFrame {
    let op_id = req.op_id;
    // Stage the oneshot before sending so a fast response cannot race
    // ahead of our insert.
    let (tx, rx) = oneshot::channel();
    {
        let mut s = GLOBAL.state.lock().await;
        s.pending.insert(op_id, tx);
    }

    if let Err(err) = forward_to_peer(req).await {
        let mut s = GLOBAL.state.lock().await;
        s.pending.remove(&op_id);
        log::warn!("webauthn_proxy: forward failed for op_id={op_id}: {err}");
        return RelayFrame::response(op_id, Vec::new(), E_FAIL);
    }

    match timeout(PEER_TIMEOUT, rx).await {
        Ok(Ok(frame)) => frame,
        Ok(Err(_)) => RelayFrame::response(op_id, Vec::new(), E_FAIL),
        Err(_) => {
            let mut s = GLOBAL.state.lock().await;
            s.pending.remove(&op_id);
            log::warn!("webauthn_proxy: peer timeout op_id={op_id}");
            RelayFrame::response(op_id, Vec::new(), E_FAIL)
        }
    }
}

async fn forward_cancel(req: RelayFrame) -> RelayFrame {
    let op_id = req.op_id;
    if let Err(err) = forward_to_peer(req).await {
        log::warn!("webauthn_proxy: cancel forward failed op_id={op_id}: {err}");
    }
    // Cancel always acknowledges immediately; the controller will deliver
    // the real response (or a cancel-acknowledgment status) via the
    // original op_id's pending entry.
    RelayFrame::response(op_id, Vec::new(), 0)
}

async fn forward_to_peer(frame: RelayFrame) -> Result<()> {
    let tx = {
        let s = GLOBAL.state.lock().await;
        s.active_peer.clone()
    };
    let tx = tx.ok_or_else(|| hbb_common::anyhow::anyhow!("no active peer connection"))?;
    let mut msg = Message::new();
    msg.set_webauthn_relay(WebAuthnRelay {
        op_id: frame.op_id,
        ctap_cbor: frame.ctap_cbor.into(),
        is_request: true,
        status: frame.status,
        is_cancel: frame.is_cancel,
        ..Default::default()
    });
    tx.send((Instant::now(), Arc::new(msg)))
        .map_err(|e| hbb_common::anyhow::anyhow!("peer send failed: {e}"))?;
    Ok(())
}

async fn read_frame(pipe: &mut NamedPipeServer) -> Result<RelayFrame> {
    let mut len_buf = [0u8; 4];
    pipe.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        hbb_common::anyhow::bail!("invalid pipe length prefix: {len}");
    }
    let mut buf = vec![0u8; len];
    pipe.read_exact(&mut buf).await?;
    let frame = RelayFrame::decode(&buf)
        .map_err(|e| hbb_common::anyhow::anyhow!("decode pipe frame: {e}"))?;
    Ok(frame)
}

async fn write_frame(pipe: &mut NamedPipeServer, frame: &RelayFrame) -> Result<()> {
    let payload = frame
        .encode()
        .map_err(|e| hbb_common::anyhow::anyhow!("encode pipe frame: {e}"))?;
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(&payload);
    pipe.write_all(&buf).await?;
    pipe.flush().await?;
    Ok(())
}

/// Adapter used by the connection-side dispatch arm. Takes the raw
/// protobuf message and routes it through `handle_peer_response`.
pub async fn on_relay_message(msg: WebAuthnRelay) {
    handle_peer_response(msg).await;
}

/// Construct a `Message` carrying a relay payload — used by `webauthn_local`
/// on the controlling side to send responses back.
pub fn build_message(frame: WebAuthnRelay) -> Message {
    let mut m = Message::new();
    m.set_webauthn_relay(frame);
    m
}

#[allow(dead_code)]
fn _ensure_message_dispatch_compiles(msg: Message) {
    if let Some(message::Union::WebauthnRelay(_)) = msg.union {}
}
