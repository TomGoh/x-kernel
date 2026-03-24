use serde::{Serialize, de::DeserializeOwned};
use std::io::{self, Read, Write};

const MAX_MESSAGE_SIZE: u32 = 4 * 1024 * 1024; // 4 MB

pub fn write_message<W: Write>(stream: &mut W, msg: &impl Serialize) -> io::Result<()> {
    let payload = serde_json::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let len = payload.len() as u32;
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(&payload)?;
    stream.flush()
}

pub fn read_message<T: DeserializeOwned, R: Read>(stream: &mut R) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf);

    if len > MAX_MESSAGE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("message too large: {len} bytes"),
        ));
    }

    let mut payload = vec![0u8; len as usize];
    stream.read_exact(&mut payload)?;

    serde_json::from_slice(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn roundtrip_over_unix_stream() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let original = serde_json::json!({"hello": "world", "n": 42});
        write_message(&mut a, &original).unwrap();
        let decoded: serde_json::Value = read_message(&mut b).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn rejects_oversized_message() {
        let fake_len: u32 = MAX_MESSAGE_SIZE + 1;
        let mut buf = Vec::new();
        buf.extend_from_slice(&fake_len.to_le_bytes());
        buf.extend_from_slice(&[0u8; 8]); // some trailing bytes
        let mut cursor = io::Cursor::new(buf);
        let result: io::Result<serde_json::Value> = read_message(&mut cursor);
        assert!(result.is_err());
    }
}
