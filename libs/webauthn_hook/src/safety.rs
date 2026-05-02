// Pipe peer validation.
// Author: Mason Witt
//
// The hook DLL is loaded into untrusted browser processes. Before it
// hands any WebAuthn args off to the named-pipe peer it MUST verify
// that the peer is the RustDesk service running on the same machine.
// We do this by retrieving the server's PID from the kernel (which
// cannot be forged from user space without already owning the service
// process) and comparing the server's image path against an allowlist.

use std::path::{Path, PathBuf};
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[derive(thiserror::Error, Debug)]
pub enum PeerError {
    #[error("GetNamedPipeServerProcessId failed: {0:?}")]
    PidLookup(windows::core::Error),
    #[error("OpenProcess({pid}) failed: {err:?}")]
    OpenProcess {
        pid: u32,
        err: windows::core::Error,
    },
    #[error("QueryFullProcessImageNameW failed: {0:?}")]
    QueryName(windows::core::Error),
    #[error("server image path not on allowlist: {0:?}")]
    NotAllowed(PathBuf),
}

/// Validate that the process on the other end of `pipe` is the RustDesk
/// service. On any failure the caller MUST close the pipe and fall through
/// to the original webauthn.dll function.
pub fn validate_pipe_peer(pipe: HANDLE) -> Result<(), PeerError> {
    let mut pid: u32 = 0;
    unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) }.map_err(PeerError::PidLookup)?;

    let proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|err| PeerError::OpenProcess { pid, err })?;
    let result = (|| -> Result<(), PeerError> {
        let mut buf = vec![0u16; 32_768];
        let mut size: u32 = buf.len() as u32;
        unsafe {
            QueryFullProcessImageNameW(
                proc,
                PROCESS_NAME_FORMAT(0),
                PWSTR(buf.as_mut_ptr()),
                &mut size,
            )
        }
        .map_err(PeerError::QueryName)?;
        buf.truncate(size as usize);
        let path = String::from_utf16_lossy(&buf);
        let pb = PathBuf::from(path);
        if !is_allowed_image(&pb) {
            return Err(PeerError::NotAllowed(pb));
        }
        Ok(())
    })();
    unsafe {
        let _ = CloseHandle(proc);
    }
    result
}

/// Return true if `path` is one of the RustDesk service binaries.
/// We match on the file name (case-insensitive) because the install
/// directory varies (Program Files, per-user, portable, etc.).
fn is_allowed_image(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = file_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "rustdesk.exe" | "service.exe"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn rustdesk_exe_is_allowed() {
        assert!(is_allowed_image(&PathBuf::from(r"C:\Program Files\RustDesk\rustdesk.exe")));
        assert!(is_allowed_image(&PathBuf::from(r"C:\\Foo\\service.exe")));
    }

    #[test]
    fn random_browser_not_allowed() {
        assert!(!is_allowed_image(&PathBuf::from(r"C:\Program Files\Google\Chrome\chrome.exe")));
        assert!(!is_allowed_image(&PathBuf::from(r"C:\\Bad\\rustdesk.dll")));
        assert!(!is_allowed_image(&PathBuf::from("")));
    }

    #[test]
    fn case_insensitive() {
        assert!(is_allowed_image(&PathBuf::from(r"C:\X\RustDesk.EXE")));
    }
}
