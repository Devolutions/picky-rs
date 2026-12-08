# Composite ML-DSA test vectors

These files come from the test vectors of [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073) Appendix E, "Test Vectors".
The vectors are an IETF Trust code component, available under the Revised BSD License.

Each `<name>.crt` is the self-signed certificate (`x5c`) of the `id-<name>` vector, wrapped in PEM.
Each `<name>.pk` is the raw composite public key (`pk`) of the same vector, in base64.
