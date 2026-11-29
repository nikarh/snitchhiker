//! The ClientHello in a QUIC connection's first packets. A client's Initial packets are encrypted with keys derived
//! from their destination connection id and a salt the specification publishes (RFC 9001 §5.2, RFC 9369 for version
//! 2): anyone on the way can read them, as here. Their CRYPTO frames carry the TLS ClientHello, whose server name
//! ([`crate::sni::handshake`]) names the connection; it may span two packets.
//!
//! Decryption works on a copy in a buffer the caller keeps; nothing here allocates.

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::{AeadInOut, Aes128Gcm, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;

const V1: u32 = 1;
const V2: u32 = 0x6b33_43cf;
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
const TAG: usize = 16;
/// A connection id is at most this long.
pub const MAX_CID: usize = 20;

/// A client's Initial keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

/// HKDF-Expand-Label (RFC 8446 §7.1) with an empty context.
fn expand_label(secret: &[u8], label: &[u8], out: &mut [u8]) -> Option<()> {
    let hkdf = Hkdf::<Sha256>::from_prk(secret).ok()?;
    let mut info = [0_u8; 64];
    let full = 6 + label.len();
    let length = u16::try_from(out.len()).ok()?.to_be_bytes();
    let parts: [&[u8]; 5] = [&length, &[u8::try_from(full).ok()?], b"tls13 ", label, &[0]];
    let mut at = 0;
    for part in parts {
        info.get_mut(at..at + part.len())?.copy_from_slice(part);
        at += part.len();
    }
    hkdf.expand(info.get(..at)?, out).ok()
}

/// The client's Initial keys for a destination connection id, in `version` (1 or 2).
#[must_use]
pub fn client_keys(version: u32, dcid: &[u8]) -> Option<Keys> {
    let (salt, key_label, iv_label, hp_label): (&[u8], &[u8], &[u8], &[u8]) = match version {
        V1 => (&SALT_V1, b"quic key", b"quic iv", b"quic hp"),
        V2 => (&SALT_V2, b"quicv2 key", b"quicv2 iv", b"quicv2 hp"),
        _ => return None,
    };
    let (initial, _) = Hkdf::<Sha256>::extract(Some(salt), dcid);
    let mut client = [0_u8; 32];
    expand_label(&initial, b"client in", &mut client)?;
    let mut keys = Keys {
        key: [0; 16],
        iv: [0; 12],
        hp: [0; 16],
    };
    expand_label(&client, key_label, &mut keys.key)?;
    expand_label(&client, iv_label, &mut keys.iv)?;
    expand_label(&client, hp_label, &mut keys.hp)?;
    Some(keys)
}

/// A variable-length integer (RFC 9000 §16) at the start of `data`, and how long it is.
fn varint(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let length = 1 << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for byte in data.get(1..length)? {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, length))
}

/// A client's Initial packet, decrypted: its destination connection id and the frames' plaintext (in the caller's
/// buffer).
#[derive(Debug, PartialEq, Eq)]
pub struct Initial<'a> {
    pub version: u32,
    pub dcid: &'a [u8],
    pub plaintext: &'a [u8],
}

/// Decrypts the Initial packet a datagram starts with into `buffer`: `None` when it isn't one, isn't whole, or doesn't
/// decrypt.
pub fn initial<'a>(datagram: &[u8], buffer: &'a mut [u8]) -> Option<Initial<'a>> {
    let first = *datagram.first()?;
    // A long header, with the fixed bit.
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes(datagram.get(1..5)?.try_into().ok()?);
    let initial_type = match version {
        V1 => 0,
        V2 => 1,
        _ => return None,
    };
    if (first >> 4) & 0x03 != initial_type {
        return None;
    }
    let dcid_length = usize::from(*datagram.get(5)?);
    if dcid_length > MAX_CID {
        return None;
    }
    let mut at = 6;
    let dcid_at = at;
    at += dcid_length;
    let scid_length = usize::from(*datagram.get(at)?);
    at += 1 + scid_length;
    let (token_length, n) = varint(datagram.get(at..)?)?;
    at += n + usize::try_from(token_length).ok()?;
    let (length, n) = varint(datagram.get(at..)?)?;
    at += n;
    let pn_at = at;
    let end = pn_at.checked_add(usize::try_from(length).ok()?)?;
    if end > datagram.len() || end > buffer.len() {
        return None;
    }
    let keys = client_keys(version, datagram.get(dcid_at..dcid_at + dcid_length)?)?;
    // Header protection: a mask from a sample of the payload.
    let mut sample = aes::Block::default();
    sample.copy_from_slice(datagram.get(pn_at + 4..pn_at + 20)?);
    Aes128::new(&keys.hp.into()).encrypt_block(&mut sample);
    let packet = buffer.get_mut(..end)?;
    packet.copy_from_slice(datagram.get(..end)?);
    let first = packet.first_mut()?;
    *first ^= sample.first()? & 0x0f;
    let pn_length = usize::from(*first & 0x03) + 1;
    let mut nonce = keys.iv;
    for i in 0..pn_length {
        let byte = packet.get_mut(pn_at + i)?;
        *byte ^= sample.get(1 + i)?;
        // The packet number, into the nonce's last bytes.
        *nonce.get_mut(12 - pn_length + i)? ^= *byte;
    }
    let payload_at = pn_at + pn_length;
    if end < payload_at + TAG {
        return None;
    }
    let (header, rest) = packet.split_at_mut(payload_at);
    let (ciphertext, tag) = rest.split_at_mut(end - payload_at - TAG);
    let tag = Tag::try_from(&*tag).ok()?;
    Aes128Gcm::new(&keys.key.into())
        .decrypt_inout_detached(&Nonce::from(nonce), header, (&mut *ciphertext).into(), &tag)
        .ok()?;
    let plaintext_end = end - TAG;
    let buffer = &*buffer;
    Some(Initial {
        version,
        dcid: buffer.get(dcid_at..dcid_at + dcid_length)?,
        plaintext: buffer.get(payload_at..plaintext_end)?,
    })
}

/// The CRYPTO frames of an Initial's plaintext, as (offset in the crypto stream, data): given to `each` until another
/// frame than PADDING, PING or CRYPTO (a client's first Initials carry no others; an ACK comes once the server has
/// answered, when the connection is decided).
pub fn crypto(plaintext: &[u8], mut each: impl FnMut(u64, &[u8])) {
    let mut at = 0;
    while let Some((kind, n)) = plaintext.get(at..).and_then(varint) {
        at += n;
        match kind {
            // PADDING, PING.
            0x00 | 0x01 => {}
            // CRYPTO.
            0x06 => {
                let Some((offset, n)) = plaintext.get(at..).and_then(varint) else {
                    return;
                };
                at += n;
                let Some((length, n)) = plaintext.get(at..).and_then(varint) else {
                    return;
                };
                at += n;
                let Some(data) = usize::try_from(length)
                    .ok()
                    .and_then(|length| plaintext.get(at..at + length))
                else {
                    return;
                };
                at += data.len();
                each(offset, data);
            }
            _ => return,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 9001, appendix A.1: the keys of the client's Initial for connection id 8394c8f03e515708.
    #[test]
    fn keys_are_those_of_the_specification() {
        let keys = client_keys(V1, &hex("8394c8f03e515708")).unwrap();
        assert_eq!(keys.key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(keys.iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(keys.hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
    }

    /// RFC 9001, appendix A.2: the header protection mask for the client's Initial.
    #[test]
    fn header_protection_is_that_of_the_specification() {
        let keys = client_keys(V1, &hex("8394c8f03e515708")).unwrap();
        let mut sample = aes::Block::default();
        sample.copy_from_slice(&hex("d1b1c98dd7689fb8ec11d242b123dc9b"));
        Aes128::new(&keys.hp.into()).encrypt_block(&mut sample);
        assert_eq!(sample[..5].to_vec(), hex("437b9aec36"));
    }

    /// A client's Initial carrying `frames`, encrypted as a client would (the inverse of [`initial`]), padded to
    /// 1200 bytes.
    pub(crate) fn encrypt(version: u32, dcid: &[u8], frames: &[u8]) -> Vec<u8> {
        let keys = client_keys(version, dcid).unwrap();
        let initial_type = u8::from(version == V2);
        let mut header = vec![0xc0 | (initial_type << 4) | 0x01];
        header.extend(version.to_be_bytes());
        header.push(u8::try_from(dcid.len()).unwrap());
        header.extend(dcid);
        header.extend([0, 0]);
        let pn: [u8; 2] = [0, 1];
        let mut plaintext = frames.to_vec();
        let target = 1200 - header.len() - 2 - pn.len() - TAG;
        plaintext.resize(target.max(plaintext.len()), 0);
        let length = u16::try_from(pn.len() + plaintext.len() + TAG).unwrap() | 0x4000;
        header.extend(length.to_be_bytes());
        let pn_at = header.len();
        header.extend(pn);
        let mut nonce = keys.iv;
        nonce[10] ^= pn[0];
        nonce[11] ^= pn[1];
        let tag = Aes128Gcm::new(&keys.key.into())
            .encrypt_inout_detached(
                &Nonce::from(nonce),
                &header,
                plaintext.as_mut_slice().into(),
            )
            .unwrap();
        let mut packet = header;
        packet.extend(plaintext);
        packet.extend(tag.as_slice());
        let mut sample = aes::Block::default();
        sample.copy_from_slice(&packet[pn_at + 4..pn_at + 20]);
        Aes128::new(&keys.hp.into()).encrypt_block(&mut sample);
        packet[0] ^= sample[0] & 0x0f;
        packet[pn_at] ^= sample[1];
        packet[pn_at + 1] ^= sample[2];
        packet
    }

    /// A CRYPTO frame.
    pub(crate) fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x06];
        frame.extend((u16::try_from(offset).unwrap() | 0x4000).to_be_bytes());
        frame.extend((u16::try_from(data.len()).unwrap() | 0x4000).to_be_bytes());
        frame.extend(data);
        frame
    }

    #[test]
    fn a_client_hello_is_read_from_initial_packets() {
        let hello = crate::sni::tests::client_hello(&[
            (51, vec![9; 1250]),
            crate::sni::tests::server_name("quic.example.com"),
        ]);
        let (first, second) = hello.split_at(900);
        for version in [V1, V2] {
            let dcid = hex("0011223344556677");
            // Two packets, the second's frame first in the datagram, as clients may send them.
            let packets = [
                encrypt(
                    version,
                    &dcid,
                    &[vec![0x01], crypto_frame(0, first)].concat(),
                ),
                encrypt(version, &dcid, &crypto_frame(900, second)),
            ];
            let mut stream = vec![0_u8; hello.len()];
            let mut buffer = [0_u8; 1500];
            for packet in &packets {
                let initial = initial(packet, &mut buffer).unwrap();
                assert_eq!((initial.version, initial.dcid), (version, dcid.as_slice()));
                crypto(initial.plaintext, |offset, data| {
                    let at = usize::try_from(offset).unwrap();
                    stream[at..at + data.len()].copy_from_slice(data);
                });
            }
            assert_eq!(
                crate::sni::handshake(&stream[..900]),
                crate::sni::Found::More
            );
            assert_eq!(
                crate::sni::handshake(&stream),
                crate::sni::Found::Name("quic.example.com")
            );
        }
    }

    #[test]
    fn what_isnt_an_initial_is_left_alone() {
        let mut buffer = [0_u8; 1500];
        assert!(initial(b"\x40short header", &mut buffer).is_none());
        let mut packet = encrypt(V1, &hex("0011223344556677"), &crypto_frame(0, b"x"));
        let last = packet.len() - 1;
        packet[last] ^= 1;
        assert!(
            initial(&packet, &mut buffer).is_none(),
            "a packet that doesn't decrypt"
        );
    }
}
