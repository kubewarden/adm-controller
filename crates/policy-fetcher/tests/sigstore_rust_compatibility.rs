use std::{collections::BTreeMap, path::Path};

use policy_fetcher::verify::{
    bundles::{
        BundleVerificationError, CertificateSignaturePolicy, verify_certificate, verify_public_key,
    },
    trust::{TrustError, load_bundle_verifier},
};
use rstest::rstest;
use serde_json::Value;
use sigstore_verify::{
    CertificateError, Error, PublicKeyVerificationPolicy, VerificationPolicy, Verifier,
    bundle::Error as BundleError,
    trust_root::{SIGSTORE_PRODUCTION_TRUSTED_ROOT, TrustedRoot},
    types::{Artifact, Bundle, DerPublicKey, Sha256Hash, SignatureContent},
};

const MANIFEST_SHA256: &str = "8b87332e6eacf1bf1ea3a812e42f5467db69f5c4820956fb0b27e9bca383d0e0";
const PREDICATE_TYPE: &str = "https://sigstore.dev/cosign/sign/v1";
const RELEASE_WORKFLOW: &str = "https://github.com/kubewarden/github-actions/.github/workflows/reusable-release-policy-rust.yml@247608f0b5a1562a6fd2576e5b2e6cbe62551baf";
const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";
const PUBLISHED_BUNDLE: &str = include_str!("test_data/sigstore-rust/policy.sigstore.json");
const MANAGED_BUNDLE: &str = include_str!("test_data/sigstore-rust/managed.sigstore.json");
const MANAGED_TIMESTAMP_BUNDLE: &str =
    include_str!("test_data/sigstore-rust/managed-timestamp.sigstore.json");
const PRIVATE_TSA_TRUST_CONFIG: &str = "tests/test_data/sigstore-rust/tsa-trust-config.json";

fn artifact() -> Artifact<'static> {
    Artifact::from_digest(Sha256Hash::from_hex(MANIFEST_SHA256).expect("valid manifest digest"))
}

fn statement(bundle: &Bundle) -> Value {
    let SignatureContent::DsseEnvelope(envelope) = &bundle.content else {
        panic!("Cosign image signature must use DSSE");
    };
    serde_json::from_slice(envelope.payload.as_bytes()).expect("valid in-toto statement")
}

#[test]
fn published_policy_verifies_against_its_manifest_digest() {
    let bundle = Bundle::from_json(PUBLISHED_BUNDLE).expect("parse the published Cosign bundle");
    let root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT)
        .expect("parse the public Sigstore trust root");
    let verifier = Verifier::new(&root).expect("load public Sigstore trust material");
    let policy = VerificationPolicy::new(RELEASE_WORKFLOW, GITHUB_ISSUER);

    let result = verifier
        .verify(artifact(), &bundle, &policy)
        .expect("verify the published bundle without downloading the policy");
    assert!(result.certificate_verified());
    assert!(result.sct_verified());
    assert!(result.tlog_verified());
    assert!(!result.verified_timestamps().is_empty());
    assert_eq!(statement(&bundle)["predicateType"], PREDICATE_TYPE);

    let wrong_digest = Artifact::from_digest(Sha256Hash::new([0; 32]));
    assert!(matches!(
        verifier.verify(wrong_digest, &bundle, &policy),
        Err(Error::ArtifactMismatch { .. })
    ));

    let wrong_signer = VerificationPolicy::new("https://example.com/other-workflow", GITHUB_ISSUER);
    assert!(matches!(
        verifier.verify(artifact(), &bundle, &wrong_signer),
        Err(Error::IdentityMismatch { .. })
    ));
}

#[test]
fn certificate_without_rekor_still_needs_verified_signing_time() {
    let mut bundle =
        Bundle::from_json(PUBLISHED_BUNDLE).expect("parse the published Cosign bundle");
    bundle.verification_material.tlog_entries.clear();
    let root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT)
        .expect("parse the public Sigstore trust root");
    let verifier = Verifier::new(&root).expect("load public Sigstore trust material");
    let policy = VerificationPolicy::new(RELEASE_WORKFLOW, GITHUB_ISSUER);

    assert!(matches!(
        verifier.verify(artifact(), &bundle, &policy),
        Err(Error::Bundle(BundleError::MissingInclusionProof(_)))
    ));

    let policy = policy.skip_tlog_unsafe();
    let result = verifier
        .verify(artifact(), &bundle, &policy)
        .expect("the signed timestamp establishes when the certificate was valid");
    assert!(result.certificate_verified());
    assert!(!result.tlog_verified());

    bundle
        .verification_material
        .timestamp_verification_data
        .rfc3161_timestamps
        .clear();
    assert!(matches!(
        verifier.verify(artifact(), &bundle, &policy),
        Err(Error::Bundle(BundleError::MissingSigningTimeEvidence))
    ));
}

#[test]
fn pinned_key_bundle_without_signing_time_evidence_is_not_supported() {
    let bundle = Bundle::from_json(MANAGED_BUNDLE).expect("parse the managed-key Cosign bundle");
    let key = DerPublicKey::from_pem(include_str!("test_data/sigstore-rust/managed.pub"))
        .expect("parse the configured public key");
    let root = TrustedRoot::from_json(
        r#"{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}"#,
    )
    .expect("parse a root without trust anchors");
    let verifier = Verifier::new(&root).expect("load an empty trust root for a pinned public key");
    let policy = PublicKeyVerificationPolicy::new(key).skip_tlog_unsafe();
    assert!(matches!(
        verifier.verify(artifact(), &bundle, &policy),
        Err(Error::Bundle(BundleError::MissingSigningTimeEvidence))
    ));

    // This is the payload layout produced by Cosign. These claims are not verified.
    let payload = statement(&bundle);
    assert_eq!(payload["predicateType"], PREDICATE_TYPE);
    assert_eq!(payload["subject"][0]["digest"]["sha256"], MANIFEST_SHA256);
    assert_eq!(
        payload["subject"][0]["annotations"]["fixture"],
        "managed-key"
    );
}

#[tokio::test]
async fn pinned_key_accepts_a_private_timestamp_offline() {
    let mut bundle =
        Bundle::from_json(MANAGED_TIMESTAMP_BUNDLE).expect("parse the timestamped bundle");
    let untimestamped = Bundle::from_json(MANAGED_BUNDLE).expect("parse the original bundle");
    let key = DerPublicKey::from_pem(include_str!("test_data/sigstore-rust/managed.pub"))
        .expect("parse the configured public key");
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(PRIVATE_TSA_TRUST_CONFIG);
    let temp_dir = tempfile::tempdir().expect("create a temporary directory");
    let cache_dir = temp_dir.path().join("unused-tuf-cache");
    let verifier = load_bundle_verifier(Some(&path), &cache_dir)
        .await
        .expect("load the private TSA trust material from Cosign ClientTrustConfig");
    assert!(!cache_dir.exists());
    let digest = format!("sha256:{MANIFEST_SHA256}");
    let annotations = BTreeMap::from([("fixture".to_owned(), "managed-key".to_owned())]);
    let verify = |bundle: &Bundle, require_rekor, annotations: &BTreeMap<String, String>| {
        verify_public_key(
            &verifier,
            &digest,
            bundle,
            key.clone(),
            require_rekor,
            annotations,
        )
    };

    let result =
        verify(&bundle, false, &annotations).expect("verify using the pinned key and private TSA");
    assert!(!result.tlog_verified());
    assert_eq!(result.verified_timestamps().len(), 1);
    assert!(matches!(
        verify(&bundle, true, &annotations),
        Err(BundleVerificationError::MissingRekorEvidence)
    ));
    assert!(matches!(
        verify(&untimestamped, false, &annotations),
        Err(BundleVerificationError::MissingEvidence)
    ));

    let wrong = BTreeMap::from([("fixture".to_owned(), "wrong-value".to_owned())]);
    assert!(matches!(
        verify(&bundle, false, &wrong),
        Err(BundleVerificationError::AnnotationsMismatch)
    ));

    // A public root does not authorize the private timestamp signer.
    let public_root =
        TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT).expect("parse the public root");
    let public_verifier = Verifier::new(&public_root).expect("load the public trust material");
    assert!(matches!(
        verify_public_key(
            &public_verifier,
            &digest,
            &bundle,
            key.clone(),
            false,
            &annotations
        ),
        Err(BundleVerificationError::Sigstore(Error::Timestamp(_)))
    ));

    // Presenting an unrelated Rekor entry must not cause a retry without Rekor.
    let other_bundle = Bundle::from_json(PUBLISHED_BUNDLE).expect("parse the published bundle");
    bundle.verification_material.tlog_entries = other_bundle.verification_material.tlog_entries;
    assert!(matches!(
        verify(&bundle, false, &annotations),
        Err(BundleVerificationError::Sigstore(Error::TransparencyLog(_)))
    ));
}

#[test]
fn skipping_the_certificate_chain_also_skips_the_leaf_validity_window() {
    let mut wire: Value =
        serde_json::from_str(PUBLISHED_BUNDLE).expect("parse the published bundle");
    let late_timestamp = include_str!("test_data/sigstore-rust/expired-leaf-timestamp.b64").trim();
    wire["verificationMaterial"]["tlogEntries"] = serde_json::json!([]);
    wire["verificationMaterial"]["timestampVerificationData"] =
        serde_json::json!({"rfc3161Timestamps": [{"signedTimestamp": late_timestamp}]});
    let bundle: Bundle =
        serde_json::from_value(wire).expect("parse the bundle with the late timestamp");

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(PRIVATE_TSA_TRUST_CONFIG);
    let config: Value =
        serde_json::from_slice(&std::fs::read(path).expect("read the trust configuration"))
            .expect("parse the trust configuration");
    let private = TrustedRoot::from_json(&config["trustedRoot"].to_string())
        .expect("parse the private TSA root");
    let mut root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT)
        .expect("parse the production root");
    root.timestamp_authorities
        .extend(private.timestamp_authorities);
    let verifier = Verifier::new(&root).expect("load public and private trust material");
    let policy = VerificationPolicy::new(RELEASE_WORKFLOW, GITHUB_ISSUER).skip_tlog_unsafe();
    assert!(matches!(
        verifier.verify(artifact(), &bundle, &policy),
        Err(Error::Certificate(CertificateError::Expired { .. }))
    ));

    // Upstream skips its leaf expiry check along with the Fulcio chain check.
    // Kubewarden must skip Fulcio for a caller-supplied certificate, but must
    // still reject a verified timestamp outside the leaf's validity window.
    let result = verifier
        .verify(artifact(), &bundle, &policy.skip_certificate_chain())
        .expect("the upstream skip policy also skips the leaf validity window");
    assert!(!result.certificate_verified());
    let certificate = result.certificate().expect("certificate from the bundle");
    assert!(result.verified_timestamps()[0] > certificate.not_after);

    let published = Bundle::from_json(PUBLISHED_BUNDLE).expect("parse the published bundle");
    let encoded =
        serde_json::from_str::<Value>(PUBLISHED_BUNDLE).expect("parse the public bundle JSON");
    let encoded = encoded["verificationMaterial"]["certificate"]["rawBytes"]
        .as_str()
        .expect("base64 signing certificate");
    let pem = format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n");
    let digest = format!("sha256:{MANIFEST_SHA256}");
    let mut pinned = CertificateSignaturePolicy {
        leaf_pem: pem.as_bytes(),
        chain_pem: None,
        require_rekor: true,
    };
    verify_certificate(&verifier, &digest, &published, &pinned, &BTreeMap::new())
        .expect("verify the pinned certificate and its Rekor evidence");
    pinned.require_rekor = false;
    assert!(matches!(
        verify_certificate(&verifier, &digest, &bundle, &pinned, &BTreeMap::new()),
        Err(BundleVerificationError::CertificateOutsideValidity)
    ));
}

#[tokio::test]
async fn verifies_a_private_leaf_and_its_optional_chain_offline() {
    let bundle = Bundle::from_json(include_str!(
        "test_data/sigstore-rust/private-certificate.sigstore.json"
    ))
    .expect("parse the private certificate bundle");
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(PRIVATE_TSA_TRUST_CONFIG);
    let temp_dir = tempfile::tempdir().expect("create a temporary directory");
    let verifier = load_bundle_verifier(Some(&path), temp_dir.path())
        .await
        .expect("load the private TSA trust material");
    let digest = format!("sha256:{MANIFEST_SHA256}");
    let leaf = include_bytes!("test_data/sigstore-rust/signing.pem");
    let intermediate = include_bytes!("test_data/sigstore-rust/intermediate.pem").to_vec();
    let root = include_bytes!("test_data/sigstore-rust/ca.pem").to_vec();
    let annotations = BTreeMap::from([("fixture".to_owned(), "private-certificate".to_owned())]);
    let chain = [intermediate, root.clone()];
    let key = DerPublicKey::from_pem(include_str!("test_data/sigstore-rust/managed.pub"))
        .expect("parse the pinned public key");
    verify_public_key(&verifier, &digest, &bundle, key, false, &annotations)
        .expect("a public key rule also accepts a bundle that carries a matching certificate");

    for chain_pem in [None, Some(chain.as_slice())] {
        let policy = CertificateSignaturePolicy {
            leaf_pem: leaf,
            chain_pem,
            require_rekor: false,
        };
        verify_certificate(&verifier, &digest, &bundle, &policy, &annotations)
            .expect("verify the private leaf against the trusted timestamp");
    }

    let missing_intermediate = [root];
    let mut policy = CertificateSignaturePolicy {
        leaf_pem: leaf,
        chain_pem: Some(&missing_intermediate),
        require_rekor: false,
    };
    assert!(matches!(
        verify_certificate(&verifier, &digest, &bundle, &policy, &annotations),
        Err(BundleVerificationError::InvalidCertificateChain(_))
    ));
    policy.chain_pem = Some(&[]);
    assert!(matches!(
        verify_certificate(&verifier, &digest, &bundle, &policy, &annotations),
        Err(BundleVerificationError::InvalidCertificate(_))
    ));
    policy.chain_pem = None;
    policy.require_rekor = true;
    assert!(matches!(
        verify_certificate(&verifier, &digest, &bundle, &policy, &annotations),
        Err(BundleVerificationError::MissingRekorEvidence)
    ));
    // A different certificate for the same public key does not match the pin.
    let tls_leaf = include_bytes!("test_data/sigstore-rust/same-key-tls.pem");
    policy.leaf_pem = tls_leaf;
    assert!(matches!(
        verify_certificate(&verifier, &digest, &bundle, &policy, &annotations),
        Err(BundleVerificationError::CertificateMismatch)
    ));

    // Even an exact pin cannot authorize a certificate restricted to TLS.
    let mut wire = serde_json::to_value(bundle).expect("serialize the private bundle");
    let tls_der: String = std::str::from_utf8(tls_leaf)
        .expect("PEM text")
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    wire["verificationMaterial"]["certificate"]["rawBytes"] = serde_json::json!(tls_der);
    let tls_bundle =
        serde_json::from_value(wire).expect("parse the bundle with the TLS certificate");
    policy.require_rekor = false;
    assert!(matches!(
        verify_certificate(&verifier, &digest, &tls_bundle, &policy, &annotations),
        Err(BundleVerificationError::InvalidCertificate(
            "codeSigning extended key usage is required"
        ))
    ));
}

#[rstest]
#[case::missing(r#"{"signingConfig": {}}"#, true)]
#[case::null(r#"{"trustedRoot": null}"#, true)]
#[case::wrong_type(r#"{"trustedRoot": "invalid"}"#, false)]
#[case::empty(r#"{"trustedRoot": {"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1"}}"#, false)]
#[case::malformed_certificate(r#"{"trustedRoot": {"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1", "timestampAuthorities": [{"subject": {"commonName": "test"}, "uri": "https://tsa.example.test", "certChain": {"certificates": [{"rawBytes": "AA=="}]}}]}}"#, false)]
#[tokio::test]
async fn invalid_trust_config_does_not_fall_back_to_public_tuf(
    #[case] json: &str,
    #[case] missing: bool,
) {
    let temp_dir = tempfile::tempdir().expect("create a temporary directory");
    let path = temp_dir.path().join("trust-config.json");
    let cache_dir = temp_dir.path().join("unused-tuf-cache");
    std::fs::write(&path, json).expect("write the invalid trust configuration");
    let result = load_bundle_verifier(Some(&path), &cache_dir).await;
    if missing {
        assert!(matches!(result, Err(TrustError::MissingRoot(p)) if p == path));
    } else {
        assert!(matches!(result, Err(TrustError::ConfiguredRoot { path: p, .. }) if p == path));
    }
    assert!(!cache_dir.exists());
}

// Run explicitly to test the real public TUF service and the configured cache.
#[tokio::test]
#[ignore = "requires network access to the public Sigstore TUF service"]
async fn public_tuf_uses_the_configured_cache() {
    let temp_dir = tempfile::tempdir().expect("create a temporary directory");
    let cache_dir = temp_dir.path().join("tuf-cache");
    let verifier = load_bundle_verifier(None, &cache_dir)
        .await
        .expect("refresh public Sigstore trust with TUF");
    assert!(
        cache_dir
            .read_dir()
            .expect("open TUF cache")
            .next()
            .is_some()
    );
    let bundle = Bundle::from_json(PUBLISHED_BUNDLE).expect("parse the published bundle");
    let policy = VerificationPolicy::new(RELEASE_WORKFLOW, GITHUB_ISSUER);
    verifier
        .verify(artifact(), &bundle, &policy)
        .expect("verify using the refreshed trust root");
}
