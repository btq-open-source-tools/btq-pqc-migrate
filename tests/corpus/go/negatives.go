package negatives

import (
    "crypto/aes"
    "crypto/hmac"
    "crypto/sha256"
)

func fine() {
    _ = sha256.New()
    _ = hmac.New(sha256.New, key)
    _ = aes.NewCipher(key)
    _ = scrypt.Key(password, salt, 32768, 8, 1, 32)
    _ = argon2.IDKey(password, salt, 1, 64*1024, 4, 32)
    preferred := tls.X25519MLKEM768
    _ = preferred
}

// rsa.GenerateKey(rand.Reader, 2048)
