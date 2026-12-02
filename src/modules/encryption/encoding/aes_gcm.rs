use crate::algorithm::JwEnc;
use crate::modules::encryption::{EncryptionResult, JweEncoding};
use aes::Aes256;
use aes::cipher::array::ArraySize;
use aes::cipher::{BlockCipherEncrypt, InOutBuf, KeyInit, KeySizeUser};
use aes_gcm::aead::common::Generate;
use aes_gcm::{AeadInOut, AesGcm, Key, Nonce};
use digest::common::BlockSizeUser;
use digest::typenum::{U12, U16, Unsigned};
use std::marker::PhantomData;

pub type Aes256GmcEncoding = AesGcmEncoding<Aes256, U12>;

impl JwEnc for Aes256GmcEncoding {
    const ENC: &'static str = "A256GCM";
}

#[derive(Debug)]
pub struct AesGcmEncoding<A, N>
where
    A: KeySizeUser + KeyInit + BlockCipherEncrypt + BlockSizeUser<BlockSize = U16>,
    N: ArraySize,
{
    _a: PhantomData<A>,
    _n: PhantomData<N>,
}

impl Default for Aes256GmcEncoding {
    fn default() -> Self {
        Self {
            _a: PhantomData,
            _n: PhantomData,
        }
    }
}

impl<A, N> JweEncoding for AesGcmEncoding<A, N>
where
    A: KeySizeUser + KeyInit + BlockCipherEncrypt + BlockSizeUser<BlockSize = U16>,
    N: ArraySize,
{
    type Error = !;
    // const ENC: &'static str = "";
    const CEK_LENGTH: usize = A::KeySize::USIZE;

    fn nonce(&self) -> Result<Vec<u8>, Self::Error> {
        let nonce = Nonce::<N>::generate();
        Ok(nonce.to_vec())
    }

    fn encrypt(
        &self,
        cek: &[u8],
        nonce: &[u8],
        additional: &[u8],
        data: &[u8],
    ) -> Result<EncryptionResult, Self::Error> {
        dbg!(&cek.len());
        dbg!(A::KeySize::USIZE);
        let key = Key::<A>::try_from(cek).unwrap();
        let nonce = Nonce::<N>::try_from(nonce).unwrap();

        let cipher = AesGcm::<A, N>::new(&key);
        let mut output = vec![0; data.len()];
        let in_out = InOutBuf::new(&data, &mut output).unwrap();

        let tag = cipher
            .encrypt_inout_detached(&nonce, additional, in_out)
            .unwrap();

        Ok(EncryptionResult {
            ciphertext: output,
            tag: tag.to_vec(),
        })
    }
}
