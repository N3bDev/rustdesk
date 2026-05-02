// pipe_probe — manual smoke test for the WebAuthn relay IPC.
// Author: Mason Witt
//
// Run on the controlled (remote) side after the RustDesk service is
// running and a controller has authenticated. Sends a single
// GetApiVersion CBOR frame to \\.\pipe\rustdesk_webauthn and prints the
// response. Exits 0 on a 0-status response, 1 otherwise.
//
//   cargo run --example pipe_probe -p webauthn_hook --target x86_64-pc-windows-msvc
//
// On milestone 1a (no real webauthn.dll call) this should print
// `api_version=4` because that's the hardcoded value returned by
// `webauthn_local::STUB_API_VERSION`.

#[cfg(not(target_os = "windows"))]
fn main() {
    eprintln!("pipe_probe is Windows-only");
    std::process::exit(2);
}

#[cfg(target_os = "windows")]
fn main() {
    use webauthn_hook::cbor::{CtapPayload, Opcode};
    use webauthn_hook::pipe::PipeClient;
    use webauthn_hook::relay::RelayFrame;

    let payload = match CtapPayload::new(Opcode::GetApiVersion, vec![]).encode() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("ctap encode: {err}");
            std::process::exit(1);
        }
    };
    let frame = RelayFrame::request(1, payload);

    let pipe = match PipeClient::connect() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("pipe connect: {err}");
            std::process::exit(1);
        }
    };

    let resp = match pipe.request_blocking(&frame) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("rpc: {err}");
            std::process::exit(1);
        }
    };

    if resp.status != 0 {
        eprintln!("non-zero HRESULT: 0x{:08x}", resp.status);
        std::process::exit(1);
    }

    let inner = match CtapPayload::decode(&resp.ctap_cbor) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("ctap decode: {err}");
            std::process::exit(1);
        }
    };
    if inner.op != Opcode::GetApiVersion {
        eprintln!("opcode mismatch in response: {:?}", inner.op);
        std::process::exit(1);
    }
    if inner.args.len() != 4 {
        eprintln!("api-version args wrong size: {}", inner.args.len());
        std::process::exit(1);
    }
    let v = u32::from_le_bytes([inner.args[0], inner.args[1], inner.args[2], inner.args[3]]);
    println!("api_version={v}");
}
