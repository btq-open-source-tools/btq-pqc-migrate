class Negatives {
    void demo() {
        /*
        KeyPairGenerator.getInstance("RSA")
        Cipher.getInstance("DES/CBC/PKCS5Padding")
        */
        Cipher.getInstance("AES/GCM/NoPadding");
        MessageDigest.getInstance("SHA-256");
        Mac.getInstance("HmacSHA256");
        ssl.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3"});
        String hybrid = "X25519MLKEM768";
    }
}
