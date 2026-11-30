use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use rand::{Rng, RngCore};
use crate::algorithm::JwEnc;
use crate::modules::encryption::error::JweError;
use crate::modules::encryption::{JweCompression, JweContentEncryption, JweKeyAgreement, JweKeyWrap};
use crate::modules::header::JoseHeader;

pub fn encrypt_compact<A, E, C>(
    header: JoseHeader,
    plaintext: &[u8],
    algorithm: &A,
    encoding: &E,
    compression: &C,
) -> Result<String, JweError>
where
    A : JweKeyWrap,
    E : JwEnc + JweContentEncryption,
    C : JweCompression,
{
    let header = header.or(JoseHeader {
        enc: Some(E::ENC.to_string()),
        alg: Some(A::ALG.to_string()),
        zip: if C::ZIP.is_empty() {
            None
        } else {
            Some(C::ZIP.to_string())
        },
        ..Default::default()
    });

    let cek = algorithm.cek(E::CEK_LENGTH)
        .unwrap();

    if cek.len() != E::CEK_LENGTH {
        return Err(JweError::InvalidCekLength);
    }

    let jwe_encrypted_key = algorithm.wrap(&cek).unwrap();
    let encoded_key = BASE64_URL_SAFE_NO_PAD.encode(jwe_encrypted_key);

    let nonce = encoding.nonce().unwrap();
    let encoded_nonce = BASE64_URL_SAFE_NO_PAD.encode(&nonce);

    let target = compression.compress(plaintext).unwrap();

    let header_string = serde_json::to_string(&header).unwrap();
    let encoded_header = BASE64_URL_SAFE_NO_PAD.encode(header_string);

    let output = encoding.encrypt(
        &cek,
        &nonce,
        &encoded_header.as_bytes(),
        &target,
    ).unwrap();

    let encoded_ciphertext = BASE64_URL_SAFE_NO_PAD.encode(&output.ciphertext);
    let encoded_tag = BASE64_URL_SAFE_NO_PAD.encode(&output.tag);

    Ok(format!("{}.{}.{}.{}.{}", encoded_header, encoded_key, encoded_nonce, encoded_ciphertext, encoded_tag))
}

#[cfg(test)]
mod tests {
    use crate::modules::encryption::algorithm::DirectEncryption;
    use crate::modules::encryption::encoding::aes_gcm::Aes256GmcEncoding;
    use crate::modules::encryption::functions::encrypt_compact::encrypt_compact;
    use crate::modules::encryption::{random_cek, NoneCompression};
    use crate::modules::header::JoseHeader;

    #[test]
    fn test_encrypt_compact() {
        let encrypted = encrypt_compact(
            JoseHeader::default(),
            b"Hello world",
            &DirectEncryption::new(random_cek(16)),
            &Aes256GmcEncoding::default(),
            &NoneCompression,
        ).unwrap();

        dbg!(encrypted);
    }
}