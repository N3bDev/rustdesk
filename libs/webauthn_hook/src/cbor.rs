// MS-RDPEWA-style CBOR framing for WebAuthn relay payloads.
// Author: Mason Witt
//
// The wire schema below is a deliberately minimal subset of the MS-RDPEWA
// CBOR messages described at
//   https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpewa/
// We follow the structural shape (a small CBOR map keyed by short integer
// keys, with an opcode and an opaque arg payload) so future work can move
// to bit-compatible MS-RDPEWA framing without reshaping callers.
//
// Inner `ctap_cbor` payload (what crosses both the named pipe and the
// peer connection):
//   {
//     1: <opcode: u8>,
//     2: <args:   bytes>,   // opaque, opcode-specific
//   }
//
// For the API-version opcode the args slot is empty.

use ciborium::value::Value;

/// Inner CBOR map keys. Keys are small integers, not strings, to keep the
/// payload short and the parsing branch-free.
const KEY_OPCODE: i128 = 1;
const KEY_ARGS: i128 = 2;

/// CTAPCBOR opcodes. These integers are local to the relay protocol; they
/// are NOT the MS-RDPEWA wire values and will be remapped when bit-level
/// compatibility lands.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Opcode {
    GetApiVersion = 0x01,
    IsUvPlatformAuthAvailable = 0x02,
    MakeCredential = 0x03,
    GetAssertion = 0x04,
    GetPlatformCredentialList = 0x05,
    GetErrorName = 0x06,
    GetCancellationId = 0x07,
    FreeCredentialAttestation = 0x08,
    FreeAssertion = 0x09,
    FreePlatformCredentialList = 0x0a,
    CancelCurrentOp = 0xfe,
}

impl Opcode {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0x01 => Self::GetApiVersion,
            0x02 => Self::IsUvPlatformAuthAvailable,
            0x03 => Self::MakeCredential,
            0x04 => Self::GetAssertion,
            0x05 => Self::GetPlatformCredentialList,
            0x06 => Self::GetErrorName,
            0x07 => Self::GetCancellationId,
            0x08 => Self::FreeCredentialAttestation,
            0x09 => Self::FreeAssertion,
            0x0a => Self::FreePlatformCredentialList,
            0xfe => Self::CancelCurrentOp,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtapPayload {
    pub op: Opcode,
    pub args: Vec<u8>,
}

#[derive(thiserror::Error, Debug)]
pub enum CborError {
    #[error("ciborium serialise: {0}")]
    Ser(String),
    #[error("ciborium parse: {0}")]
    De(String),
    #[error("expected CBOR map, got {0:?}")]
    NotMap(&'static str),
    #[error("missing key {0}")]
    MissingKey(i128),
    #[error("unknown opcode {0}")]
    UnknownOpcode(u8),
    #[error("opcode out of u8 range: {0}")]
    OpcodeRange(i128),
    #[error("args field is not a byte string")]
    ArgsNotBytes,
}

impl CtapPayload {
    pub fn new(op: Opcode, args: Vec<u8>) -> Self {
        Self { op, args }
    }

    pub fn encode(&self) -> Result<Vec<u8>, CborError> {
        let map = Value::Map(vec![
            (
                Value::Integer((KEY_OPCODE as i64).into()),
                Value::Integer((self.op as u8).into()),
            ),
            (
                Value::Integer((KEY_ARGS as i64).into()),
                Value::Bytes(self.args.clone()),
            ),
        ]);
        let mut buf = Vec::with_capacity(8 + self.args.len());
        ciborium::ser::into_writer(&map, &mut buf).map_err(|e| CborError::Ser(e.to_string()))?;
        Ok(buf)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CborError> {
        let v: Value = ciborium::de::from_reader(bytes).map_err(|e| CborError::De(e.to_string()))?;
        let entries = match v {
            Value::Map(m) => m,
            Value::Null => return Err(CborError::NotMap("Null")),
            Value::Bool(_) => return Err(CborError::NotMap("Bool")),
            Value::Integer(_) => return Err(CborError::NotMap("Integer")),
            Value::Float(_) => return Err(CborError::NotMap("Float")),
            Value::Bytes(_) => return Err(CborError::NotMap("Bytes")),
            Value::Text(_) => return Err(CborError::NotMap("Text")),
            Value::Array(_) => return Err(CborError::NotMap("Array")),
            Value::Tag(..) => return Err(CborError::NotMap("Tag")),
            _ => return Err(CborError::NotMap("Other")),
        };
        let mut op_raw: Option<i128> = None;
        let mut args: Option<Vec<u8>> = None;
        for (k, val) in entries {
            let Value::Integer(k_int) = k else { continue };
            let k_i128: i128 = k_int.into();
            match k_i128 {
                v if v == KEY_OPCODE => {
                    if let Value::Integer(i) = val {
                        op_raw = Some(i.into());
                    }
                }
                v if v == KEY_ARGS => {
                    if let Value::Bytes(b) = val {
                        args = Some(b);
                    } else {
                        return Err(CborError::ArgsNotBytes);
                    }
                }
                _ => {}
            }
        }
        let op_i = op_raw.ok_or(CborError::MissingKey(KEY_OPCODE))?;
        if !(0..=u8::MAX as i128).contains(&op_i) {
            return Err(CborError::OpcodeRange(op_i));
        }
        let op = Opcode::from_u8(op_i as u8).ok_or(CborError::UnknownOpcode(op_i as u8))?;
        Ok(Self {
            op,
            args: args.unwrap_or_default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_get_api_version() {
        let p = CtapPayload::new(Opcode::GetApiVersion, vec![]);
        let bytes = p.encode().expect("encode");
        let back = CtapPayload::decode(&bytes).expect("decode");
        assert_eq!(p, back);
    }

    #[test]
    fn roundtrip_with_args() {
        let p = CtapPayload::new(Opcode::MakeCredential, vec![1, 2, 3, 4, 5]);
        let bytes = p.encode().expect("encode");
        let back = CtapPayload::decode(&bytes).expect("decode");
        assert_eq!(p, back);
    }

    #[test]
    fn rejects_unknown_opcode() {
        let map = ciborium::value::Value::Map(vec![
            (
                ciborium::value::Value::Integer(1.into()),
                ciborium::value::Value::Integer(0x55.into()),
            ),
            (
                ciborium::value::Value::Integer(2.into()),
                ciborium::value::Value::Bytes(vec![]),
            ),
        ]);
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&map, &mut buf).unwrap();
        let err = CtapPayload::decode(&buf).unwrap_err();
        assert!(matches!(err, CborError::UnknownOpcode(0x55)));
    }
}
