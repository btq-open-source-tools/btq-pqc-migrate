def box_pair(c):
    pk, sk = c.crypto_box_keypair()
    return pk, sk


def sign_pair(c):
    pk, sk = c.crypto_sign_keypair()
    return pk, sk
