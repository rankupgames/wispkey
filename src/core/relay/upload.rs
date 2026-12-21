//! Request bodies for reviewed API uploads.
//!
//! The signed target carries only public review facts: content type, size and
//! SHA-256. The sealed payload carries the bytes. A body that fits in the 8 KiB
//! sealed request travels inline. A larger body is split into 1 MiB chunks, each
//! sealed with AES-256-GCM under a fresh per-upload key. The key, upload ID and
//! chunk count travel only inside the sealed request, so Cloud stores opaque
//! ciphertext it cannot open, reorder or swap.

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{Result, decode_b64url, encode_b64url, rejected};

/// Plaintext bytes per sealed chunk. The last chunk may be shorter.
pub(crate) const UPLOAD_CHUNK_BYTES: usize = 1 << 20;
pub(crate) const MAX_UPLOAD_CHUNKS: usize = 32;
pub(crate) const MAX_UPLOAD_BYTES: u64 = (UPLOAD_CHUNK_BYTES * MAX_UPLOAD_CHUNKS) as u64;
const TAG_BYTES: usize = 16;
/// Largest sealed chunk Cloud accepts.
pub(crate) const MAX_SEALED_CHUNK_BYTES: usize = UPLOAD_CHUNK_BYTES + TAG_BYTES;
/// Bodies above this cannot fit inline in an 8 KiB envelope; larger ones skip the attempt.
pub(crate) const MAX_INLINE_ATTEMPT_BYTES: usize = 8192;

/// Public review facts for an upload, bound into the signed target.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct UploadMeta {
    #[serde(rename = "type")]
    pub content_type: String,
    pub size: u64,
    /// Lowercase hex SHA-256 of the exact body.
    pub sha256: String,
}

impl UploadMeta {
    pub(crate) fn for_body(content_type: &str, body: &[u8]) -> Self {
        Self {
            content_type: content_type.to_owned(),
            size: body.len() as u64,
            sha256: sha256_hex(body),
        }
    }

    pub(crate) fn valid(&self) -> bool {
        valid_content_type(&self.content_type)
            && (1..=MAX_UPLOAD_BYTES).contains(&self.size)
            && self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    fn chunk_count(&self) -> usize {
        (self.size as usize).div_ceil(UPLOAD_CHUNK_BYTES)
    }

    pub(crate) fn matches(&self, body: &[u8]) -> bool {
        body.len() as u64 == self.size && sha256_hex(body) == self.sha256
    }
}

/// A media type with optional parameters, such as a multipart boundary.
/// Printable ASCII only, so it is a valid header value and reads plainly.
fn valid_content_type(value: &str) -> bool {
    let essence = value.split(';').next().unwrap_or_default();
    let token = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
    };
    (3..=200).contains(&value.len())
        && value.bytes().all(|b| (0x20..0x7f).contains(&b))
        && value.trim() == value
        && essence
            .split_once('/')
            .is_some_and(|(kind, sub)| token(kind) && token(sub))
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Wire form of the body location inside the signed request JSON. An inline
/// body follows the JSON as raw bytes in the same signed plaintext, which avoids
/// base64 overhead in the 8 KiB envelope.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum UploadWire {
    Inline,
    Chunks { id: String, key: String, count: u32 },
}

/// Where the owner finds the body. It exists only in memory; never log it.
pub(crate) enum UploadSource {
    Inline(Zeroizing<Vec<u8>>),
    /// Sealed chunks stored in Cloud for this one request.
    Chunks {
        id: String,
        key: Zeroizing<String>,
        count: u32,
    },
}

impl std::fmt::Debug for UploadSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inline(_) => f.write_str("UploadSource::Inline([redacted])"),
            Self::Chunks { id, count, .. } => f
                .debug_struct("UploadSource::Chunks")
                .field("id", id)
                .field("count", count)
                .finish_non_exhaustive(),
        }
    }
}

impl UploadSource {
    pub(crate) fn inline(body: &[u8]) -> Self {
        Self::Inline(Zeroizing::new(body.to_vec()))
    }

    pub(super) fn to_wire(&self) -> (UploadWire, &[u8]) {
        match self {
            Self::Inline(body) => (UploadWire::Inline, body),
            Self::Chunks { id, key, count } => (
                UploadWire::Chunks {
                    id: id.clone(),
                    key: key.as_str().to_owned(),
                    count: *count,
                },
                &[],
            ),
        }
    }

    /// `tail` is the signed raw bytes after the request JSON.
    pub(super) fn from_wire(wire: UploadWire, tail: &[u8]) -> Result<Self> {
        match wire {
            UploadWire::Inline if !tail.is_empty() => Ok(Self::inline(tail)),
            UploadWire::Chunks { id, key, count } if tail.is_empty() => Ok(Self::Chunks {
                id,
                key: Zeroizing::new(key),
                count,
            }),
            _ => Err(rejected("relay upload invalid")),
        }
    }

    /// The upload ID and chunk count Cloud must serve, if any.
    pub(crate) fn chunks(&self) -> Option<(uuid::Uuid, u32)> {
        match self {
            Self::Inline(_) => None,
            Self::Chunks { id, count, .. } => uuid::Uuid::parse_str(id).ok().map(|id| (id, *count)),
        }
    }

    /// Checks the source against the signed review facts without chunk IO.
    pub(crate) fn validate(&self, meta: &UploadMeta) -> Result<()> {
        let invalid = || rejected("relay upload invalid");
        if !meta.valid() {
            return Err(invalid());
        }
        match self {
            Self::Inline(body) if meta.matches(body) => {}
            Self::Inline(_) => return Err(invalid()),
            Self::Chunks { id, key, count } => {
                let parsed = uuid::Uuid::parse_str(id).map_err(|_| invalid())?;
                if parsed.get_version_num() != 4
                    || parsed.hyphenated().to_string() != *id
                    || *count as usize != meta.chunk_count()
                {
                    return Err(invalid());
                }
                chunk_key(key)?;
            }
        }
        Ok(())
    }

    /// Opens and joins the body, then checks size and digest. `chunks` must be
    /// empty for an inline body and hold every sealed chunk in order otherwise.
    pub(crate) fn body(&self, meta: &UploadMeta, chunks: &[Vec<u8>]) -> Result<Zeroizing<Vec<u8>>> {
        self.validate(meta)?;
        let invalid = || rejected("relay upload invalid");
        let body = match self {
            Self::Inline(body) if chunks.is_empty() => body.clone(),
            Self::Chunks { id, key, count } if chunks.len() == *count as usize => {
                let key = chunk_key(key)?;
                let mut body = Zeroizing::new(Vec::with_capacity(meta.size as usize));
                for (index, sealed) in chunks.iter().enumerate() {
                    let expected = if index + 1 == chunks.len() {
                        meta.size as usize - index * UPLOAD_CHUNK_BYTES
                    } else {
                        UPLOAD_CHUNK_BYTES
                    };
                    if sealed.len() != expected + TAG_BYTES {
                        return Err(invalid());
                    }
                    let mut buffer = Zeroizing::new(sealed.clone());
                    let plain = key
                        .open_in_place(
                            nonce(index),
                            Aad::from(chunk_aad(id, index, *count)),
                            &mut buffer,
                        )
                        .map_err(|_| invalid())?;
                    body.extend_from_slice(plain);
                }
                body
            }
            _ => return Err(invalid()),
        };
        if !meta.matches(&body) {
            return Err(invalid());
        }
        Ok(body)
    }
}

/// Seals a body as chunks under a fresh key. Returns the sealed source and the
/// ciphertext chunks to store in Cloud before the request is created.
pub(crate) fn seal_chunks(body: &[u8]) -> Result<(UploadSource, Vec<Vec<u8>>)> {
    if body.is_empty() || body.len() as u64 > MAX_UPLOAD_BYTES {
        return Err(rejected("relay upload invalid"));
    }
    let id = uuid::Uuid::new_v4().hyphenated().to_string();
    let key_bytes = super::device::random_32()?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key_bytes.as_ref())
            .map_err(|_| rejected("relay seal failed"))?,
    );
    let count = body.len().div_ceil(UPLOAD_CHUNK_BYTES) as u32;
    let mut sealed = Vec::with_capacity(count as usize);
    for (index, plain) in body.chunks(UPLOAD_CHUNK_BYTES).enumerate() {
        let mut buffer = Vec::with_capacity(plain.len() + TAG_BYTES);
        buffer.extend_from_slice(plain);
        key.seal_in_place_append_tag(
            nonce(index),
            Aad::from(chunk_aad(&id, index, count)),
            &mut buffer,
        )
        .map_err(|_| rejected("relay seal failed"))?;
        sealed.push(buffer);
    }
    Ok((
        UploadSource::Chunks {
            id,
            key: Zeroizing::new(encode_b64url(key_bytes.as_ref())),
            count,
        },
        sealed,
    ))
}

fn chunk_key(encoded: &str) -> Result<LessSafeKey> {
    let bytes = Zeroizing::new(decode_b64url(encoded, 32)?);
    if bytes.len() != 32 {
        return Err(rejected("relay upload invalid"));
    }
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &bytes).map_err(|_| rejected("relay upload invalid"))?,
    ))
}

/// Each key seals at most `MAX_UPLOAD_CHUNKS` chunks, so the index is a unique nonce.
fn nonce(index: usize) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[8..].copy_from_slice(&(index as u32).to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

fn chunk_aad(id: &str, index: usize, count: u32) -> Vec<u8> {
    format!("wispkey-relay-upload-v1\0{id}\0{index}\0{count}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    #[test]
    fn review_facts_accept_media_types_and_reject_header_injection() {
        let meta = |content_type: &str| UploadMeta::for_body(content_type, b"x").valid();
        for ok in [
            "application/zip",
            "application/octet-stream",
            "multipart/form-data; boundary=wk-synthetic-boundary",
            "application/vnd.synthetic+json",
        ] {
            assert!(meta(ok), "{ok}");
        }
        for bad in [
            "zip",
            "text/",
            " application/zip",
            "a/b\r\nx: y",
            "a/b\u{7f}",
            "\u{e9}/x",
        ] {
            assert!(!meta(bad), "{bad:?}");
        }
        let mut big = UploadMeta::for_body("application/zip", b"x");
        big.size = MAX_UPLOAD_BYTES + 1;
        assert!(!big.valid());
        big.size = 1;
        big.sha256 = big.sha256.to_ascii_uppercase();
        assert!(!big.valid());
    }

    #[test]
    fn chunks_open_only_in_order_unaltered_and_complete() {
        let plain = body(2 * UPLOAD_CHUNK_BYTES + 17);
        let meta = UploadMeta::for_body("application/zip", &plain);
        let (source, sealed) = seal_chunks(&plain).unwrap();
        assert_eq!(sealed.len(), 3);
        assert!(
            sealed
                .iter()
                .all(|chunk| chunk.len() <= MAX_SEALED_CHUNK_BYTES)
        );
        assert!(
            !sealed[0]
                .windows(64)
                .any(|w| plain.windows(64).next() == Some(w))
        );
        assert_eq!(*source.body(&meta, &sealed).unwrap(), plain);

        let mut flipped = sealed.clone();
        flipped[1][9] ^= 1;
        let mut swapped = sealed.clone();
        swapped.swap(0, 1);
        let (other, foreign) = seal_chunks(&plain).unwrap();
        let mut mixed = sealed.clone();
        mixed[2] = foreign[2].clone();
        for broken in [flipped, swapped, mixed, sealed[..2].to_vec(), Vec::new()] {
            assert!(source.body(&meta, &broken).is_err());
        }
        assert!(other.body(&meta, &foreign).is_ok());
        let mut changed = meta.clone();
        changed.sha256 = sha256_hex(b"other");
        assert!(source.body(&changed, &sealed).is_err());
    }

    #[test]
    fn inline_and_wire_forms_reject_mismatches() {
        let plain = body(100);
        let meta = UploadMeta::for_body("application/octet-stream", &plain);
        let inline = UploadSource::inline(&plain);
        assert_eq!(*inline.body(&meta, &[]).unwrap(), plain);
        assert!(inline.body(&meta, &[vec![1]]).is_err());
        assert!(UploadSource::inline(&plain[1..]).validate(&meta).is_err());
        assert!(UploadSource::from_wire(UploadWire::Inline, &[]).is_err());
        let (chunks, _) = seal_chunks(&plain).unwrap();
        let (wire, tail) = chunks.to_wire();
        assert!(tail.is_empty());
        assert!(UploadSource::from_wire(wire, b"extra").is_err());
        assert!(format!("{chunks:?}{inline:?}").contains("redacted"));
        assert!(!format!("{chunks:?}").contains("key"));
    }
}
