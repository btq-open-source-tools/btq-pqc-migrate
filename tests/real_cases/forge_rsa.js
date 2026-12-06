pki.rsa.generateKeyPair = function(bits, e, options, callback) {
  var key = {
    algorithm: {
      name: 'RSASSA-PKCS1-v1_5',
    },
  };
  return key;
};
