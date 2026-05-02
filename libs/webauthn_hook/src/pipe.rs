// Synchronous named-pipe client used by the injected hook DLL.
// Author: Mason Witt
//
// Each detour function calls `request_blocking()` once per webauthn.dll
// call. The implementation is intentionally synchronous: the original
// webauthn.dll APIs are blocking, so the detour must block too.

use crate::relay::{frame_with_length_prefix, RelayFrame};
use crate::{MAX_FRAME_BYTES, PIPE_NAME};
use std::io::{self, Error, ErrorKind};
use std::os::raw::c_void;
use std::time::Duration;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, GetLastError, ERROR_PIPE_BUSY, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE, OPEN_EXISTING,
};
use windows::Win32::System::Pipes::{SetNamedPipeHandleState, WaitNamedPipeW, PIPE_READMODE_MESSAGE};

const CONNECT_TIMEOUT: Duration = Duration::from_millis(2000);

pub struct PipeClient {
    handle: HANDLE,
}

impl PipeClient {
    /// Open the relay pipe and verify the server's image path.
    pub fn connect() -> io::Result<Self> {
        let wide: Vec<u16> = PIPE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
        let pcwstr = PCWSTR(wide.as_ptr());

        let deadline = std::time::Instant::now() + CONNECT_TIMEOUT;
        loop {
            let h = unsafe {
                CreateFileW(
                    pcwstr,
                    (GENERIC_READ.0 | GENERIC_WRITE.0) as u32,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(0),
                    None,
                )
            };
            match h {
                Ok(handle) => {
                    let mut mode = PIPE_READMODE_MESSAGE;
                    let _ = unsafe {
                        SetNamedPipeHandleState(handle, Some(&mut mode), None, None)
                    };
                    let client = Self { handle };
                    crate::safety::validate_pipe_peer(handle).map_err(|e| {
                        Error::new(ErrorKind::PermissionDenied, format!("peer validation: {e}"))
                    })?;
                    return Ok(client);
                }
                Err(err) => {
                    let last = unsafe { GetLastError() };
                    if last.0 != ERROR_PIPE_BUSY.0 {
                        return Err(Error::new(
                            ErrorKind::ConnectionRefused,
                            format!("CreateFileW({PIPE_NAME}): {err:?}"),
                        ));
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(Error::new(ErrorKind::TimedOut, "pipe busy"));
                    }
                    let _ = unsafe { WaitNamedPipeW(pcwstr, 50) };
                }
            }
        }
    }

    /// Send a single relay frame and block for its matching response.
    /// `op_id` must be unique within the lifetime of the pipe connection.
    pub fn request_blocking(&self, frame: &RelayFrame) -> io::Result<RelayFrame> {
        let payload = frame
            .encode()
            .map_err(|e| Error::new(ErrorKind::InvalidData, format!("encode: {e}")))?;
        if payload.len() > MAX_FRAME_BYTES {
            return Err(Error::new(ErrorKind::InvalidData, "frame too large"));
        }
        let framed = frame_with_length_prefix(&payload);
        self.write_all(&framed)?;
        let resp = self.read_one_frame()?;
        if resp.op_id != frame.op_id {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("op_id mismatch: sent {}, got {}", frame.op_id, resp.op_id),
            ));
        }
        if resp.is_request {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "expected response, got request",
            ));
        }
        Ok(resp)
    }

    fn write_all(&self, buf: &[u8]) -> io::Result<()> {
        let mut pos = 0usize;
        while pos < buf.len() {
            let mut written: u32 = 0;
            unsafe {
                WriteFile(
                    self.handle,
                    Some(&buf[pos..]),
                    Some(&mut written),
                    None,
                )
                .map_err(|e| Error::new(ErrorKind::Other, format!("WriteFile: {e:?}")))?;
            }
            if written == 0 {
                return Err(Error::new(ErrorKind::WriteZero, "WriteFile returned 0"));
            }
            pos += written as usize;
        }
        Ok(())
    }

    fn read_exact(&self, buf: &mut [u8]) -> io::Result<()> {
        let mut pos = 0usize;
        while pos < buf.len() {
            let mut got: u32 = 0;
            unsafe {
                ReadFile(
                    self.handle,
                    Some(&mut buf[pos..]),
                    Some(&mut got),
                    None,
                )
                .map_err(|e| Error::new(ErrorKind::UnexpectedEof, format!("ReadFile: {e:?}")))?;
            }
            if got == 0 {
                return Err(Error::new(ErrorKind::UnexpectedEof, "ReadFile returned 0"));
            }
            pos += got as usize;
        }
        Ok(())
    }

    fn read_one_frame(&self) -> io::Result<RelayFrame> {
        let mut len_buf = [0u8; 4];
        self.read_exact(&mut len_buf)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > MAX_FRAME_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("invalid length prefix {len}"),
            ));
        }
        let mut payload = vec![0u8; len];
        self.read_exact(&mut payload)?;
        RelayFrame::decode(&payload)
            .map_err(|e| Error::new(ErrorKind::InvalidData, format!("decode: {e}")))
    }

    /// Raw handle for tests / safety module.
    pub fn handle(&self) -> HANDLE {
        self.handle
    }
}

impl Drop for PipeClient {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

// SendSync marker: the handle is owned exclusively by this struct and is
// only used from the calling detour thread. No interior mutability across
// threads is permitted.
#[allow(dead_code)]
fn _assert_size<T>() -> usize {
    std::mem::size_of::<T>()
}
#[allow(dead_code)]
fn _suppress_unused_void(p: *mut c_void) -> *mut c_void {
    p
}
