// Outer relay frame shared by:
//   * the named pipe between the hook DLL and the RustDesk service, and
//   * the WebAuthnRelay protobuf message that rides the encrypted peer
//     connection.
// Author: Mason Witt
//
// Wire format on the pipe:
//   [u32 LE length][CBOR-encoded RelayFrame]
//
// The CBOR map mirrors the protobuf field tags one-for-one so that
// translation in webauthn_proxy is a near-direct copy. Keys are integer
// CBOR keys to keep frames small.

use crate::cbor::CborError;
use ciborium::value::Value;

const KEY_OP_ID: i64 = 1;
const KEY_CTAP: i64 = 2;
const KEY_IS_REQ: i64 = 3;
const KEY_STATUS: i64 = 4;
const KEY_IS_CANCEL: i64 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayFrame {
    pub op_id: u32,
    pub ctap_cbor: Vec<u8>,
    pub is_request: bool,
    pub status: u32,
    pub is_cancel: bool,
}

impl RelayFrame {
    pub fn request(op_id: u32, ctap_cbor: Vec<u8>) -> Self {
        Self {
            op_id,
            ctap_cbor,
            is_request: true,
            status: 0,
            is_cancel: false,
        }
    }

    pub fn response(op_id: u32, ctap_cbor: Vec<u8>, status: u32) -> Self {
        Self {
            op_id,
            ctap_cbor,
            is_request: false,
            status,
            is_cancel: false,
        }
    }

    pub fn cancel(op_id: u32) -> Self {
        Self {
            op_id,
            ctap_cbor: Vec::new(),
            is_request: true,
            status: 0,
            is_cancel: true,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, CborError> {
        let map = Value::Map(vec![
            (
                Value::Integer(KEY_OP_ID.into()),
                Value::Integer(self.op_id.into()),
            ),
            (
                Value::Integer(KEY_CTAP.into()),
                Value::Bytes(self.ctap_cbor.clone()),
            ),
            (Value::Integer(KEY_IS_REQ.into()), Value::Bool(self.is_request)),
            (
                Value::Integer(KEY_STATUS.into()),
                Value::Integer(self.status.into()),
            ),
            (Value::Integer(KEY_IS_CANCEL.into()), Value::Bool(self.is_cancel)),
        ]);
        let mut buf = Vec::with_capacity(32 + self.ctap_cbor.len());
        ciborium::ser::into_writer(&map, &mut buf).map_err(|e| CborError::Ser(e.to_string()))?;
        Ok(buf)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CborError> {
        let v: Value = ciborium::de::from_reader(bytes).map_err(|e| CborError::De(e.to_string()))?;
        let entries = match v {
            Value::Map(m) => m,
            _ => return Err(CborError::NotMap("non-map RelayFrame")),
        };
        let mut out = RelayFrame {
            op_id: 0,
            ctap_cbor: Vec::new(),
            is_request: false,
            status: 0,
            is_cancel: false,
        };
        let mut have_op_id = false;
        for (k, val) in entries {
            let Value::Integer(k_int) = k else { continue };
            let k_i128: i128 = k_int.into();
            let Ok(k_i64) = i64::try_from(k_i128) else { continue };
            match k_i64 {
                KEY_OP_ID => {
                    if let Value::Integer(i) = val {
                        let v: i128 = i.into();
                        if !(0..=u32::MAX as i128).contains(&v) {
                            return Err(CborError::OpcodeRange(v));
                        }
                        out.op_id = v as u32;
                        have_op_id = true;
                    }
                }
                KEY_CTAP => {
                    if let Value::Bytes(b) = val {
                        out.ctap_cbor = b;
                    } else {
                        return Err(CborError::ArgsNotBytes);
                    }
                }
                KEY_IS_REQ => {
                    if let Value::Bool(b) = val {
                        out.is_request = b;
                    }
                }
                KEY_STATUS => {
                    if let Value::Integer(i) = val {
                        let v: i128 = i.into();
                        out.status = v.clamp(0, u32::MAX as i128) as u32;
                    }
                }
                KEY_IS_CANCEL => {
                    if let Value::Bool(b) = val {
                        out.is_cancel = b;
                    }
                }
                _ => {}
            }
        }
        if !have_op_id {
            return Err(CborError::MissingKey(KEY_OP_ID.into()));
        }
        Ok(out)
    }
}

/// Length-prefixed pipe framing helpers. The length is u32 little-endian and
/// covers the CBOR payload only. Frames larger than `max` bytes are rejected
/// — see `crate::MAX_FRAME_BYTES` for the enforced ceiling on the pipe.
pub fn frame_with_length_prefix(payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_request() {
        let f = RelayFrame::request(42, vec![0xa1, 0xb2, 0xc3]);
        let bytes = f.encode().expect("encode");
        let back = RelayFrame::decode(&bytes).expect("decode");
        assert_eq!(f, back);
    }

    #[test]
    fn roundtrip_response() {
        let f = RelayFrame::response(42, vec![0x01, 0x02], 0);
        let bytes = f.encode().expect("encode");
        let back = RelayFrame::decode(&bytes).expect("decode");
        assert_eq!(f, back);
    }

    #[test]
    fn roundtrip_cancel() {
        let f = RelayFrame::cancel(42);
        let bytes = f.encode().expect("encode");
        let back = RelayFrame::decode(&bytes).expect("decode");
        assert!(back.is_cancel);
        assert_eq!(back.ctap_cbor.len(), 0);
        assert_eq!(back.op_id, 42);
    }

    #[test]
    fn length_prefix() {
        let f = RelayFrame::request(1, vec![0xff]);
        let payload = f.encode().expect("encode");
        let framed = frame_with_length_prefix(&payload);
        assert_eq!(&framed[0..4], &(payload.len() as u32).to_le_bytes());
        assert_eq!(&framed[4..], &payload[..]);
    }
}
