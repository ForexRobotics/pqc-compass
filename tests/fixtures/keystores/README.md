Test keystores for `tests/test_keystores.py`. **Neither file holds a private key.**

- `rc2-40-certs-only.p12`: `openssl pkcs12 -export -nokeys -legacy`, password `test`
  (certificates encrypted with pbeWithSHA1And40BitRC2-CBC, the pre-OpenSSL-3 default).
- `truststore.jks`: `keytool -importcert -storetype JKS`, password `changeit`.

Both hold one self-signed ECDSA P-384 certificate, CN=pqc-compass test, SHA-256
fingerprint 0b0b7175c51a727b917584fb3d13a6cd401cb3ce44ab3ba5367fdc22b34886ce.
