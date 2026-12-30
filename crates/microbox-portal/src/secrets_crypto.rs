use std::fmt;

use aes::Aes128;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use hkdf::Hkdf;
use num_bigint::BigUint;
use sha2::Sha256;

/// RFC 2409 Second Oakley Group (1024-bit MODP) prime `P` for
/// Freedesktop Secret Service 0.2 `dh-ietf1024-sha256-aes128-cbc-pkcs7`.
pub const IETF1024_PRIME_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381",
    "FFFFFFFFFFFFFFFF"
);

const IETF1024_LEN_BYTES: usize = 128;
const AES128_KEY_LEN: usize = 16;
const AES128_IV_LEN: usize = 16;

/// Session cipher for Secret Service `org.freedesktop.Secret.Session`.
#[derive(Clone)]
pub enum SessionCipher {
    Plain,
    Aes128Cbc([u8; AES128_KEY_LEN]),
}

impl fmt::Debug for SessionCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain => f.write_str("SessionCipher::Plain"),
            Self::Aes128Cbc(_) => f.write_str("SessionCipher::Aes128Cbc([REDACTED])"),
        }
    }
}

impl SessionCipher {
    /// Opens a `"plain"` Secret Service session.
    pub fn open_plain() -> Self {
        Self::Plain
    }

    /// Performs the server half of `dh-ietf1024-sha256-aes128-cbc-pkcs7`.
    ///
    /// Returns `(session_cipher, server_public_key_be)`.
    pub fn open_dh_ietf1024(client_pub_be: &[u8]) -> Result<(Self, Vec<u8>), String> {
        if client_pub_be.is_empty() {
            return Err("empty client DH public key".to_string());
        }

        let p = BigUint::parse_bytes(IETF1024_PRIME_HEX.as_bytes(), 16)
            .ok_or_else(|| "invalid IETF1024 prime constant".to_string())?;
        let one = BigUint::from(1u8);
        let two = BigUint::from(2u8);
        let p_minus_one = &p - &one;

        let client_pub = BigUint::from_bytes_be(client_pub_be);
        if client_pub <= one || client_pub >= p_minus_one {
            return Err("client DH public key out of valid range (1 < pub < p - 1)".to_string());
        }

        let mut priv_bytes = [0u8; IETF1024_LEN_BYTES];
        getrandom::fill(&mut priv_bytes)
            .map_err(|e| format!("failed to generate DH private key: {e}"))?;
        let mut priv_key = BigUint::from_bytes_be(&priv_bytes);
        if priv_key < two {
            priv_key += &two;
        }

        let server_pub = two.modpow(&priv_key, &p);
        let shared = client_pub.modpow(&priv_key, &p);
        let shared_128 = left_pad_128(&shared.to_bytes_be())?;

        let key = derive_aes128_key(&shared_128)?;
        Ok((Self::Aes128Cbc(key), server_pub.to_bytes_be()))
    }

    /// Encrypts `plaintext`, returning `(parameters, value)`.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        match self {
            Self::Plain => Ok((Vec::new(), plaintext.to_vec())),
            Self::Aes128Cbc(key) => {
                let mut iv = [0u8; AES128_IV_LEN];
                getrandom::fill(&mut iv)
                    .map_err(|e| format!("failed to generate AES-128-CBC IV: {e}"))?;
                let encryptor = cbc::Encryptor::<Aes128>::new_from_slices(key, &iv)
                    .map_err(|e| format!("AES-128-CBC encryptor init failed: {e}"))?;
                let ciphertext = encryptor.encrypt_padded_vec::<Pkcs7>(plaintext);
                Ok((iv.to_vec(), ciphertext))
            }
        }
    }

    /// Decrypts `ciphertext` using session `parameters`.
    pub fn decrypt(&self, parameters: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Self::Plain => {
                if !parameters.is_empty() {
                    return Err("plain session requires empty parameters".to_string());
                }
                Ok(ciphertext.to_vec())
            }
            Self::Aes128Cbc(key) => {
                if parameters.len() != AES128_IV_LEN {
                    return Err(format!(
                        "AES-128-CBC requires {AES128_IV_LEN}-byte IV parameters, got {} bytes",
                        parameters.len()
                    ));
                }
                let decryptor = cbc::Decryptor::<Aes128>::new_from_slices(key, parameters)
                    .map_err(|e| format!("AES-128-CBC decryptor init failed: {e}"))?;
                decryptor
                    .decrypt_padded_vec::<Pkcs7>(ciphertext)
                    .map_err(|e| format!("AES-128-CBC PKCS#7 decryption failed: {e}"))
            }
        }
    }
}

fn left_pad_128(bytes: &[u8]) -> Result<[u8; IETF1024_LEN_BYTES], String> {
    if bytes.len() > IETF1024_LEN_BYTES {
        return Err(format!(
            "DH shared secret exceeds {IETF1024_LEN_BYTES} bytes: {}",
            bytes.len()
        ));
    }
    let mut padded = [0u8; IETF1024_LEN_BYTES];
    let offset = IETF1024_LEN_BYTES - bytes.len();
    padded[offset..].copy_from_slice(bytes);
    Ok(padded)
}

fn derive_aes128_key(shared_128: &[u8; IETF1024_LEN_BYTES]) -> Result<[u8; AES128_KEY_LEN], String> {
    let hk = Hkdf::<Sha256>::new(None, shared_128);
    let mut key = [0u8; AES128_KEY_LEN];
    hk.expand(&[], &mut key)
        .map_err(|e| format!("HKDF-SHA256 key expansion failed: {e}"))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_aes_key() {
        let plain = SessionCipher::open_plain();
        assert_eq!(format!("{plain:?}"), "SessionCipher::Plain");

        let aes = SessionCipher::Aes128Cbc([0x42; AES128_KEY_LEN]);
        let rendered = format!("{aes:?}");
        assert_eq!(rendered, "SessionCipher::Aes128Cbc([REDACTED])");
        assert!(!rendered.contains("42"));
    }

    #[test]
    fn plain_session_roundtrip_and_rejects_nonempty_params() {
        let cipher = SessionCipher::open_plain();
        for payload in [&b""[..], &b"secret-token-123"[..], &[0u8, 255, 1, 2]] {
            let (params, value) = cipher.encrypt(payload).expect("plain encrypt");
            assert!(params.is_empty());
            assert_eq!(value, payload);

            let decrypted = cipher.decrypt(&params, &value).expect("plain decrypt");
            assert_eq!(decrypted, payload);
        }

        let err = cipher
            .decrypt(&[1u8, 2, 3], b"abc")
            .expect_err("non-empty params must fail");
        assert!(err.contains("empty parameters"));
    }

    #[test]
    fn dh_ietf1024_handshake_and_aes128_cbc_roundtrip() {
        let p = BigUint::parse_bytes(IETF1024_PRIME_HEX.as_bytes(), 16).unwrap();
        let g = BigUint::from(2u8);

        // Reject invalid client public keys
        assert!(SessionCipher::open_dh_ietf1024(&[]).is_err());
        assert!(SessionCipher::open_dh_ietf1024(&[0]).is_err());
        assert!(SessionCipher::open_dh_ietf1024(&[1]).is_err());
        let p_minus_one = (&p - BigUint::from(1u8)).to_bytes_be();
        assert!(SessionCipher::open_dh_ietf1024(&p_minus_one).is_err());
        assert!(SessionCipher::open_dh_ietf1024(&p.to_bytes_be()).is_err());

        // Client keypair
        let mut client_priv_bytes = [0u8; IETF1024_LEN_BYTES];
        getrandom::fill(&mut client_priv_bytes).unwrap();
        let mut client_priv = BigUint::from_bytes_be(&client_priv_bytes);
        if client_priv < g {
            client_priv += &g;
        }
        let client_pub = g.modpow(&client_priv, &p);

        let (server_cipher, server_pub_be) =
            SessionCipher::open_dh_ietf1024(&client_pub.to_bytes_be()).expect("server DH");
        let server_pub = BigUint::from_bytes_be(&server_pub_be);
        assert!(server_pub > BigUint::from(1u8));
        assert!(server_pub < &p - BigUint::from(1u8));

        // Client-side shared secret + HKDF-SHA256
        let client_shared = server_pub.modpow(&client_priv, &p);
        let client_shared_128 = left_pad_128(&client_shared.to_bytes_be()).unwrap();
        let client_key = derive_aes128_key(&client_shared_128).unwrap();
        let client_cipher = SessionCipher::Aes128Cbc(client_key);

        match (&server_cipher, &client_cipher) {
            (SessionCipher::Aes128Cbc(sk), SessionCipher::Aes128Cbc(ck)) => {
                assert_eq!(sk, ck, "client and server derived keys must match");
            }
            _ => panic!("expected Aes128Cbc ciphers"),
        }

        // Encrypt/decrypt empty, 16-byte (exact block), and 45-byte payloads both ways
        let payloads: &[&[u8]] = &[
            b"",
            b"0123456789abcdef",
            b"0123456789abcdef0123456789abcdef0123456789abc",
        ];

        for &payload in payloads {
            // Client -> Server
            let (iv, ct) = client_cipher.encrypt(payload).expect("client encrypt");
            assert_eq!(iv.len(), 16);
            let pt = server_cipher.decrypt(&iv, &ct).expect("server decrypt");
            assert_eq!(pt, payload);

            // Server -> Client
            let (iv2, ct2) = server_cipher.encrypt(payload).expect("server encrypt");
            assert_eq!(iv2.len(), 16);
            let pt2 = client_cipher.decrypt(&iv2, &ct2).expect("client decrypt");
            assert_eq!(pt2, payload);
        }

        // Wrong IV length and wrong IV bytes
        let (iv, mut ct) = client_cipher.encrypt(b"secret-payload").unwrap();
        assert!(server_cipher.decrypt(&iv[..15], &ct).is_err());
        assert!(server_cipher.decrypt(&[], &ct).is_err());

        let mut wrong_iv = iv.clone();
        wrong_iv[0] ^= 0xff;
        let decrypted_with_wrong_iv = server_cipher.decrypt(&wrong_iv, &ct);
        if let Ok(pt) = decrypted_with_wrong_iv {
            assert_ne!(pt, b"secret-payload");
        }

        // Corrupted padding / last byte
        let last = ct.len() - 1;
        ct[last] ^= 0xff;
        assert!(server_cipher.decrypt(&iv, &ct).is_err());
    }
}
