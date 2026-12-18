# Cosign bundle fixtures

These fixtures let `sigstore_rust_compatibility.rs` run without network access.

`policy.sigstore.json` is the published keyless signature for
`ghcr.io/kubewarden/policies/pod-privileged@sha256:8b87332e6eacf1bf1ea3a812e42f5467db69f5c4820956fb0b27e9bca383d0e0`.
The registry lists its signature manifest at `sha256:68503d7947887024b6bafc9985885b3d33fe4f43e860d0ea3852400c29792e51` through the OCI referrers tag fallback.
The bundle layer is `sha256:a684ee32c02d4feb19ba5789f7cec682f02fd2f77d5708fd241b6329b002fd2f`.
`policy-manifest.json` contains the exact manifest bytes at the signed digest.
The registry test uses those bytes to check a local Wasm checksum.

`managed.sigstore.json` contains a test signature with an annotation but no
transparency log entry or signed timestamp. To reproduce it with a new test
key, run these commands with Cosign 3.1.6 in a temporary directory:

```sh
export COSIGN_PASSWORD='disposable-fixture'
cosign generate-key-pair --output-key-prefix managed
cosign signing-config create --out signing-config.json
cosign sign --key managed.key --signing-config signing-config.json \
  --upload=false --bundle managed.sigstore.json -a fixture=managed-key \
  example.com/policy@sha256:8b87332e6eacf1bf1ea3a812e42f5467db69f5c4820956fb0b27e9bca383d0e0
```

Keep only the bundle and the public key (`managed.pub`).

`managed-timestamp.sigstore.json` adds an RFC 3161 timestamp to the same
Cosign signature. OpenSSL issued the timestamp over the decoded DSSE signature
bytes with an ECDSA P-256 timestamp signer and a private test CA. The signer
certificate has `timeStamping` as its only extended key usage. The OpenSSL
configuration sets `tsa_name=no`. `tsa-trust-config.json` contains the root
from `cosign trusted-root create --tsa` and the signing configuration from
`cosign signing-config create --tsa`. It wraps them in the same
`ClientTrustConfig` format as the private Sigstore integration tests. These
fixtures do not contain private keys.

## Compatibility limits in sigstore-verify 0.18.0

Kubewarden's bundle verifier rejects signatures with no verifiable Rekor or
timestamp evidence, including signatures made with a pinned public key. The
private timestamp fixture tests the offline path when the policy does not
require Rekor.

`private-certificate.sigstore.json` contains a custom leaf signed by
`intermediate.pem`, which chains to `ca.pem`. OpenSSL issued `signing.pem`
for the same key as `managed.pub`. Cosign 3.1.6 signed the bundle with
`--certificate signing.pem`, without `--certificate-chain`. The private
TSA then issued the timestamp. `same-key-tls.pem` contains the same public
key but permits TLS server authentication instead of code signing.

`expired-leaf-timestamp.b64` contains a timestamp from the same private TSA.
It covers the DSSE signature in `policy.sigstore.json`, but the timestamp date
falls after the signing certificate expired. `sigstore-verify` accepts it
when it skips the certificate chain. Kubewarden's certificate helper rejects
it because it checks the leaf at every verified signing time, even without a
chain. If the caller supplies a chain, WebPKI checks that chain at those times.
These tests run without a full private Sigstore instance.
