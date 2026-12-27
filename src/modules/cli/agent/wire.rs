//! Only list and sign. Never accept identities, PINs or arbitrary data.
use super::Purpose;
use russh::keys::{PrivateKey, signature::Signer, ssh_encoding::Encode, ssh_key::Signature};

pub(super) const FAILURE: u8 = 5;

fn field<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (size, rest) = input.split_at_checked(4)?;
    let (value, tail) = rest.split_at_checked(u32::from_be_bytes(size.try_into().ok()?) as usize)?;
    *input = tail;
    Some(value)
}

fn permitted(mut data: &[u8], purpose: Purpose, public: &[u8]) -> Option<()> {
    match purpose {
        Purpose::Git => {
            data = data.strip_prefix(b"SSHSIG")?;
            if field(&mut data)? != b"git" || !field(&mut data)?.is_empty() {
                return None;
            }
            let size = match field(&mut data)? {
                b"sha256" => 32,
                b"sha512" => 64,
                _ => return None,
            };
            if field(&mut data)?.len() != size {
                return None;
            }
        }
        Purpose::Auth => {
            if !matches!(field(&mut data)?.len(), 32 | 48 | 64) {
                return None;
            }
            data = data.strip_prefix(&[50])?; // SSH_MSG_USERAUTH_REQUEST
            if field(&mut data)?.is_empty()
                || field(&mut data)? != b"ssh-connection"
                || field(&mut data)? != b"publickey"
            {
                return None;
            }
            data = data.strip_prefix(&[1])?;
            if field(&mut data)? != b"ssh-ed25519" || field(&mut data)? != public {
                return None;
            }
        }
    }
    data.is_empty().then_some(())
}

// We do not claim host binding. Close connections marked as forwarded by OpenSSH.
pub(super) fn forwarded(mut data: &[u8]) -> bool {
    if data.first() != Some(&27) {
        return false;
    }
    data = &data[1..];
    field(&mut data) != Some(b"session-bind@openssh.com")
        || (0..3).any(|_| field(&mut data).is_none())
        || data != [0]
}

pub(super) fn reply(
    input: &[u8],
    purpose: Purpose,
    public: &[u8],
    key: &PrivateKey,
) -> Option<Vec<u8>> {
    if input == [11] {
        let mut response = vec![12, 0, 0, 0, 1];
        public.encode(&mut response).ok()?;
        "WispKey".encode(&mut response).ok()?;
        return Some(response);
    }
    let mut request = input.strip_prefix(&[13])?;
    if field(&mut request)? != public {
        return None;
    }
    let data = field(&mut request)?;
    if request != [0; 4] {
        return None;
    }
    permitted(data, purpose, public)?;
    let signature: Signature = key.try_sign(data).ok()?;
    let mut response = vec![14];
    signature.encode_prefixed(&mut response).ok()?;
    Some(response)
}
