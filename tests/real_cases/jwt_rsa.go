package jwt

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
)

func Sign(rsaKey *rsa.PrivateKey, hash crypto.Hash, hashed []byte) ([]byte, error) {
	return rsa.SignPKCS1v15(rand.Reader, rsaKey, hash, hashed)
}
