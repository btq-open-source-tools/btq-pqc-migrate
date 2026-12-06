const crypto = require("crypto");
crypto.createHash("sha256");
crypto.createHmac("sha256", key);
crypto.createCipheriv("aes-128-gcm", key, iv);
crypto.scryptSync("password", "salt", 32);
const label = "argon2 is a password hash";
const hybrid = "X25519MLKEM768";
// crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })
