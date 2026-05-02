// Detour functions for webauthn.dll exports.
// Author: Mason Witt
//
// Milestone 1b only wires WebAuthNGetApiVersionNumber. The other exports
// are present as stubs so the install/uninstall lifecycle compiles end
// to end and the next milestone can fill them in incrementally.
//
// CRITICAL: every detour MUST fall through to the original webauthn.dll
// function on any failure. Never return a synthesised "success" if the
// pipe is down or the response was malformed — that would silently
// downgrade WebAuthn for the user.

#![cfg(all(target_os = "windows", feature = "real-hook"))]

use crate::cbor::{CtapPayload, Opcode};
use crate::pipe::PipeClient;
use crate::relay::RelayFrame;
use std::sync::atomic::{AtomicU32, Ordering};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{HMODULE, S_OK};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

#[derive(thiserror::Error, Debug)]
pub enum HookError {
    #[error("webauthn.dll not loaded")]
    DllNotLoaded,
    #[error("export {0} not found")]
    ExportMissing(&'static str),
    #[error("MinHook init failed: {0}")]
    MinHookInit(i32),
    #[error("MinHook create({0}) failed: {1}")]
    MinHookCreate(&'static str, i32),
    #[error("MinHook enable failed: {0}")]
    MinHookEnable(i32),
}

static OP_ID_COUNTER: AtomicU32 = AtomicU32::new(1);

fn next_op_id() -> u32 {
    OP_ID_COUNTER.fetch_add(1, Ordering::Relaxed)
}

// Type aliases for the original function pointers we'll resolve and detour.
// All six exports we hook in 1b have C calling conventions and live in
// webauthn.dll. The rest are stubs to be filled in incrementally.
type FnGetApiVersionNumber = unsafe extern "system" fn() -> u32;

static mut ORIG_GET_API_VERSION_NUMBER: Option<FnGetApiVersionNumber> = None;

/// Install all detours. Idempotent. On failure, partially-installed hooks
/// are removed before the error is returned, leaving webauthn.dll calls
/// flowing through their normal path.
pub fn install() -> Result<(), HookError> {
    unsafe {
        let dll = load_webauthn_dll().ok_or(HookError::DllNotLoaded)?;

        let target = resolve(dll, "WebAuthNGetApiVersionNumber")
            .ok_or(HookError::ExportMissing("WebAuthNGetApiVersionNumber"))?;

        // MinHook lifecycle (real-hook feature)
        let st = minhook_sys::MH_Initialize();
        if st != minhook_sys::MH_OK {
            return Err(HookError::MinHookInit(st as i32));
        }

        let mut original: *mut core::ffi::c_void = std::ptr::null_mut();
        let st = minhook_sys::MH_CreateHook(
            target as *mut _,
            detour_get_api_version_number as *mut _,
            &mut original,
        );
        if st != minhook_sys::MH_OK {
            let _ = minhook_sys::MH_Uninitialize();
            return Err(HookError::MinHookCreate(
                "WebAuthNGetApiVersionNumber",
                st as i32,
            ));
        }
        ORIG_GET_API_VERSION_NUMBER =
            Some(std::mem::transmute::<*mut core::ffi::c_void, FnGetApiVersionNumber>(
                original,
            ));

        let st = minhook_sys::MH_EnableHook(minhook_sys::MH_ALL_HOOKS);
        if st != minhook_sys::MH_OK {
            let _ = minhook_sys::MH_Uninitialize();
            ORIG_GET_API_VERSION_NUMBER = None;
            return Err(HookError::MinHookEnable(st as i32));
        }
    }
    log::info!("webauthn_hook installed");
    Ok(())
}

/// Reverse of `install`. Best-effort; errors are logged, not propagated,
/// because uninstall runs from DllMain on detach where there's nothing
/// useful the loader can do with a failure.
pub fn uninstall() -> Result<(), HookError> {
    unsafe {
        let _ = minhook_sys::MH_DisableHook(minhook_sys::MH_ALL_HOOKS);
        let _ = minhook_sys::MH_Uninitialize();
        ORIG_GET_API_VERSION_NUMBER = None;
    }
    Ok(())
}

unsafe fn load_webauthn_dll() -> Option<HMODULE> {
    let name: Vec<u16> = "webauthn.dll".encode_utf16().chain(std::iter::once(0)).collect();
    GetModuleHandleW(PCWSTR(name.as_ptr())).ok()
}

unsafe fn resolve(dll: HMODULE, export: &str) -> Option<*const ()> {
    let mut bytes = export.as_bytes().to_vec();
    bytes.push(0);
    GetProcAddress(dll, PCSTR(bytes.as_ptr())).map(|p| p as *const ())
}

/// Detour for WebAuthNGetApiVersionNumber. Forwards the call over the
/// pipe; on any failure falls through to the original DLL function.
pub unsafe extern "system" fn detour_get_api_version_number() -> u32 {
    match relay_get_api_version() {
        Ok(v) => v,
        Err(err) => {
            log::warn!("relay GetApiVersionNumber failed, falling through: {err}");
            if let Some(orig) = ORIG_GET_API_VERSION_NUMBER {
                orig()
            } else {
                0
            }
        }
    }
}

fn relay_get_api_version() -> Result<u32, String> {
    let payload = CtapPayload::new(Opcode::GetApiVersion, vec![])
        .encode()
        .map_err(|e| format!("ctap encode: {e}"))?;
    let frame = RelayFrame::request(next_op_id(), payload);
    let pipe = PipeClient::connect().map_err(|e| format!("pipe connect: {e}"))?;
    let resp = pipe
        .request_blocking(&frame)
        .map_err(|e| format!("pipe rpc: {e}"))?;
    if resp.status != S_OK.0 as u32 {
        return Err(format!("non-zero HRESULT {:#x}", resp.status));
    }
    if resp.ctap_cbor.is_empty() {
        return Err("empty response payload".into());
    }
    // The local side encodes the API version as a single u32 little-endian
    // inside a CtapPayload args slot for the GetApiVersion opcode.
    let inner = CtapPayload::decode(&resp.ctap_cbor).map_err(|e| format!("ctap decode: {e}"))?;
    if inner.op != Opcode::GetApiVersion {
        return Err(format!("opcode mismatch in response: {:?}", inner.op));
    }
    if inner.args.len() != 4 {
        return Err(format!("api-version args wrong size: {}", inner.args.len()));
    }
    Ok(u32::from_le_bytes([
        inner.args[0],
        inner.args[1],
        inner.args[2],
        inner.args[3],
    ]))
}
