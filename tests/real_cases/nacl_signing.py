class SigningKey(encoding.Encodable, encoder.Encoder, lib.BasePrivateKey):
    SIZE = nacl.bindings.crypto_sign_PUBLICKEYBYTES
