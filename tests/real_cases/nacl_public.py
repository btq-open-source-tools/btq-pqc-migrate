class PrivateKey(encoding.Encodable, encoder.Encoder, lib.BasePrivateKey):
    SIZE = nacl.bindings.crypto_box_PUBLICKEYBYTES
