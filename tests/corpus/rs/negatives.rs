fn fine() {
    let _ = sha2::Sha256::new();
    let _ = hmac::Hmac::<sha2::Sha256>::new_from_slice(key);
    let _ = aes_gcm::Aes128Gcm::new(key);
    let _ = scrypt::scrypt(password, salt, &params, &mut out);
    let _ = argon2::Argon2::default();
    // use rsa::RsaPrivateKey;
}
