// RustDesk WebAuthn / CTAP2 passkey relay shim.
// Author: Mason Witt
//
// This crate compiles to a cdylib that the RustDesk service injects into
// browser processes on the controlled (remote) side. Once loaded, it
// detours the public exports of webauthn.dll, serialises the call args
// to CBOR (MS-RDPEWA-style framing), forwards them over a local named
// pipe to the RustDesk service, blocks for the controller's response,
// and returns it to the original caller.
//
// Failure of any step (pipe down, service rejects validation, controller
// disconnected, missing webauthn.dll export) MUST fall through to the
// original webauthn.dll function so the user-visible behavior matches
// "redirection is off". That contract lives in `exports.rs`.

pub mod cbor;
pub mod relay;

#[cfg(target_os = "windows")]
pub mod pipe;
#[cfg(target_os = "windows")]
pub mod safety;
#[cfg(all(target_os = "windows", feature = "real-hook"))]
pub mod exports;

/// Path of the named pipe served by the RustDesk service on the remote
/// machine. Both ends of the relay rendezvous here. The service is the
/// only valid peer and is checked via `safety::validate_pipe_peer`.
pub const PIPE_NAME: &str = r"\\.\pipe\rustdesk_webauthn";

/// Reasonable upper bound for a single relay frame on the pipe. WebAuthn
/// arg payloads (clientDataJSON + attestation, etc.) easily reach tens
/// of kilobytes; we leave headroom for very large platform-credential
/// lists. Any frame larger than this is treated as protocol abuse.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[cfg(all(target_os = "windows", feature = "real-hook"))]
mod dllmain {
    use windows::Win32::Foundation::{BOOL, HINSTANCE};
    use windows::Win32::System::SystemServices::{
        DLL_PROCESS_ATTACH, DLL_PROCESS_DETACH,
    };

    #[no_mangle]
    #[allow(non_snake_case, unused_variables)]
    pub extern "system" fn DllMain(
        _hinst: HINSTANCE,
        reason: u32,
        _reserved: *mut core::ffi::c_void,
    ) -> BOOL {
        match reason {
            DLL_PROCESS_ATTACH => {
                if let Err(err) = crate::exports::install() {
                    log::warn!("webauthn_hook install failed: {err:?}");
                }
            }
            DLL_PROCESS_DETACH => {
                let _ = crate::exports::uninstall();
            }
            _ => {}
        }
        BOOL(1)
    }
}
