use aes::Aes256;
use aes::cipher::typenum::U12;
use crate::algorithm::JwEnc;
use crate::modules::encryption::encoding::aes_gcm::AesGcmEncoding;

pub type Aes256GmcEncoding = AesGcmEncoding<Aes256, U12>;

impl JwEnc for Aes256GmcEncoding {
    const ENC: &'static str = "A256GCM";
}