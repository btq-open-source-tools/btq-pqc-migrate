use rsa::RsaPrivateKey;  // btq-expect: rs.rsa_import
p256::ecdsa::SigningKey::random(&mut rng)  // btq-expect: rs.ecdsa
p256::ecdh::EphemeralSecret::random(&mut rng)  // btq-expect: rs.ecdh
ed25519_dalek::SigningKey::generate(&mut rng)  // btq-expect: rs.eddsa
x25519_dalek::EphemeralSecret::random_from_rng(rng)  // btq-expect: rs.xdh
dsa::SigningKey::generate(&mut rng)  // btq-expect: rs.dsa
dh::DiffieHellman::new()  // btq-expect: rs.dh
md5::Md5::new()  // btq-expect: rs.md5
sha1::Sha1::new()  // btq-expect: rs.sha1
des::Des::new_from_slice(key)  // btq-expect: rs.des
tdes::TdesEde3::new_from_slice(key)  // btq-expect: rs.3des
rc4::Key::from_slice(key)  // btq-expect: rs.rc4
