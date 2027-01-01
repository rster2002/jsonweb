use aes::Aes128;
use aes::cipher::typenum::U12;
use crate::algorithm::JwEnc;
use crate::modules::encryption::aes_gcm::AesGcmEncoding;

pub type Aes128GmcEncoding = AesGcmEncoding<Aes128, U12>;

impl JwEnc for Aes128GmcEncoding {
    const ENC: &'static str = "A128GCM";
}