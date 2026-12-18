//! Verification of modern Cosign image signature bundles.

use std::collections::BTreeMap;

use sigstore_verify::{
    PublicKeyVerificationPolicy, VerificationPolicy, VerificationResult, Verifier,
    crypto::CertificateInfo,
    types::{Artifact, ArtifactDigest, Bundle, DerPublicKey, Digest, HashAlgorithm},
};
use thiserror::Error;

use crate::registry::cosign::{ImageSignatureSubject, image_signature_subjects};

mod certificate;
pub use certificate::{CertificateSignaturePolicy, verify_certificate};

#[derive(Debug, Error)]
pub enum BundleVerificationError {
    #[error("Invalid OCI manifest digest: {0}")]
    InvalidDigest(String),
    #[error("The bundle does not contain a Cosign image signature")]
    NotImageSignature,
    #[error("The bundle does not contain the required Rekor evidence")]
    MissingRekorEvidence,
    #[error("The bundle does not contain a verifiable signing timestamp or Rekor entry")]
    MissingEvidence,
    #[error("The signed subject for the manifest digest does not contain the required annotations")]
    AnnotationsMismatch,
    #[error("Invalid signing certificate: {0}")]
    InvalidCertificate(&'static str),
    #[error("The bundle does not contain the supplied signing certificate")]
    CertificateMismatch,
    #[error("The signing certificate does not contain the supplied public key")]
    PublicKeyMismatch,
    #[error("The signing certificate was not valid at a verified signing time")]
    CertificateOutsideValidity,
    #[error("The supplied certificate chain is invalid: {0}")]
    InvalidCertificateChain(#[from] webpki::Error),
    #[error(transparent)]
    Sigstore(#[from] sigstore_verify::Error),
}

/// Verify a modern image signature with a public key supplied by the caller.
/// If Rekor is optional and the bundle has no log entry, require a trusted
/// timestamp. A log entry that is present must verify, even if Rekor is optional.
pub fn verify_public_key(
    verifier: &Verifier,
    manifest_digest: &str,
    bundle: &Bundle,
    key: DerPublicKey,
    require_rekor: bool,
    annotations: &BTreeMap<String, String>,
) -> Result<VerificationResult, BundleVerificationError> {
    if bundle.signing_certificate().is_some() {
        let result = certificate::verify_pinned_certificate_bundle(
            verifier,
            manifest_digest,
            bundle,
            require_rekor,
            annotations,
        )?;
        if !result
            .certificate()
            .is_some_and(|cert| cert.public_key == key)
        {
            return Err(BundleVerificationError::PublicKeyMismatch);
        }
        return Ok(result);
    }
    verify_image_signature(
        manifest_digest,
        bundle,
        require_rekor,
        annotations,
        |artifact, has_rekor| {
            let mut policy = PublicKeyVerificationPolicy::new(key);
            if !has_rekor {
                policy = policy.skip_tlog_unsafe();
            }
            verifier.verify(artifact, bundle, &policy)
        },
    )
}

/// An image signature whose cryptography, certificate and trust evidence were verified.
///
/// Authentication does not check the signed annotations or the signer identity. The caller
/// must check both with [`Self::matches_annotations`] and [`Self::certificate`] before it
/// trusts the signature for a rule.
pub(crate) struct AuthenticatedImageSignature {
    result: VerificationResult,
    artifact_digest: ArtifactDigest,
    subjects: Vec<ImageSignatureSubject>,
}

impl AuthenticatedImageSignature {
    pub(crate) fn certificate(&self) -> Option<&CertificateInfo> {
        self.result.certificate()
    }

    pub(crate) fn matches_annotations(&self, annotations: &BTreeMap<String, String>) -> bool {
        matches_subject(&self.subjects, &self.artifact_digest, annotations)
    }

    /// Bind the authenticated signature to the required annotations.
    fn require_annotations(
        self,
        annotations: &BTreeMap<String, String>,
    ) -> Result<VerificationResult, BundleVerificationError> {
        if !self.matches_annotations(annotations) {
            return Err(BundleVerificationError::AnnotationsMismatch);
        }
        Ok(self.result)
    }
}

/// Verify a keyless image signature for any identity.
///
/// The result is not bound to a rule yet: see [`AuthenticatedImageSignature`].
pub(crate) fn authenticate_keyless(
    verifier: &Verifier,
    manifest_digest: &str,
    bundle: &Bundle,
) -> Result<AuthenticatedImageSignature, BundleVerificationError> {
    authenticate_image_signature(manifest_digest, bundle, false, |artifact, has_rekor| {
        let mut policy = VerificationPolicy::any_identity();
        if !has_rekor {
            policy = policy.skip_tlog_unsafe();
        }
        verifier.verify(artifact, bundle, &policy)
    })
}

/// Verify an image signature that carries its own signing certificate, for any public key.
///
/// The result is not bound to a rule yet: see [`AuthenticatedImageSignature`]. A public-key
/// rule must also compare its key with the key of [`AuthenticatedImageSignature::certificate`].
pub(crate) fn authenticate_pinned_certificate(
    verifier: &Verifier,
    manifest_digest: &str,
    bundle: &Bundle,
) -> Result<AuthenticatedImageSignature, BundleVerificationError> {
    certificate::authenticate_pinned_certificate_bundle(verifier, manifest_digest, bundle, false)
}

fn verify_image_signature(
    manifest_digest: &str,
    bundle: &Bundle,
    require_rekor: bool,
    annotations: &BTreeMap<String, String>,
    verify: impl FnOnce(Artifact<'static>, bool) -> Result<VerificationResult, sigstore_verify::Error>,
) -> Result<VerificationResult, BundleVerificationError> {
    authenticate_image_signature(manifest_digest, bundle, require_rekor, verify)?
        .require_annotations(annotations)
}

fn authenticate_image_signature(
    manifest_digest: &str,
    bundle: &Bundle,
    require_rekor: bool,
    verify: impl FnOnce(Artifact<'static>, bool) -> Result<VerificationResult, sigstore_verify::Error>,
) -> Result<AuthenticatedImageSignature, BundleVerificationError> {
    let subjects =
        image_signature_subjects(bundle).ok_or(BundleVerificationError::NotImageSignature)?;
    let artifact_digest = parse_digest(manifest_digest)
        .ok_or_else(|| BundleVerificationError::InvalidDigest(manifest_digest.to_owned()))?;

    let has_rekor = !bundle.verification_material.tlog_entries.is_empty();
    if !has_rekor {
        if require_rekor {
            return Err(BundleVerificationError::MissingRekorEvidence);
        }
        if bundle
            .verification_material
            .timestamp_verification_data
            .rfc3161_timestamps
            .is_empty()
        {
            return Err(BundleVerificationError::MissingEvidence);
        }
    }
    // Never skip checking a log entry that came with the bundle.
    let result = verify(Artifact::from_digest(artifact_digest.clone()), has_rekor)?;
    if (has_rekor && !result.tlog_verified())
        || (!has_rekor && result.verified_timestamps().is_empty())
    {
        return Err(BundleVerificationError::MissingEvidence);
    }

    Ok(AuthenticatedImageSignature {
        result,
        artifact_digest,
        subjects,
    })
}

fn matches_subject(
    subjects: &[ImageSignatureSubject],
    artifact_digest: &ArtifactDigest,
    annotations: &BTreeMap<String, String>,
) -> bool {
    subjects.iter().any(|subject| {
        matches_digest(&subject.digest, artifact_digest)
            && annotations.iter().all(|(name, expected)| {
                subject
                    .annotations
                    .get(name)
                    .and_then(serde_json::Value::as_str)
                    == Some(expected.as_str())
            })
    })
}

fn parse_digest(digest: &str) -> Option<ArtifactDigest> {
    let (algorithm, value) = digest.split_once(':')?;
    let algorithm = match algorithm {
        "sha256" => HashAlgorithm::Sha2256,
        "sha512" => HashAlgorithm::Sha2512,
        _ => return None,
    };
    ArtifactDigest::new(algorithm, hex::decode(value).ok()?).ok()
}

fn matches_digest(subject: &Digest, artifact: &ArtifactDigest) -> bool {
    let value = match artifact.algorithm() {
        HashAlgorithm::Sha2256 => subject
            .sha256
            .as_ref()
            .map(|hash| hash.as_bytes().as_slice()),
        HashAlgorithm::Sha2512 => subject
            .sha512
            .as_ref()
            .map(|hash| hash.as_bytes().as_slice()),
        _ => None,
    };
    value == Some(artifact.as_bytes())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn parses_only_supported_digests_of_the_correct_length() {
        for (name, algorithm, len) in [
            ("sha256", HashAlgorithm::Sha2256, 32),
            ("sha512", HashAlgorithm::Sha2512, 64),
        ] {
            let digest =
                parse_digest(&format!("{name}:{}", "ab".repeat(len))).expect("supported digest");
            assert_eq!(digest.algorithm(), algorithm);
            assert_eq!(digest.as_bytes(), vec![0xab; len]);
            assert!(parse_digest(&format!("{name}:{}", "ab".repeat(len - 1))).is_none());
        }
        assert!(parse_digest(&format!("sha1:{}", "ab".repeat(20))).is_none());
        assert!(parse_digest(&format!("sha256:{}", "zz".repeat(32))).is_none());
        assert!(parse_digest("no-separator").is_none());
    }

    #[test]
    fn sha512_subject_matches_only_the_expected_sha512() {
        let expected = "ab".repeat(64);
        let artifact = parse_digest(&format!("sha512:{expected}")).expect("valid digest");
        let subject: Digest = serde_json::from_value(json!({"sha512": expected})).unwrap();
        assert!(matches_digest(&subject, &artifact));
        let other: Digest = serde_json::from_value(json!({"sha512": "cd".repeat(64)})).unwrap();
        assert!(!matches_digest(&other, &artifact));
        let sha256_only: Digest =
            serde_json::from_value(json!({"sha256": "ab".repeat(32)})).unwrap();
        assert!(!matches_digest(&sha256_only, &artifact));
    }

    #[test]
    fn matching_annotations_must_all_come_from_one_subject_for_the_digest() {
        let expected = "ab".repeat(32);
        let other = "cd".repeat(32);
        let digest = parse_digest(&format!("sha256:{expected}")).expect("valid digest");
        let annotations = BTreeMap::from([
            ("team".to_owned(), "release".to_owned()),
            ("purpose".to_owned(), "production".to_owned()),
        ]);
        let mut subjects: Vec<ImageSignatureSubject> = serde_json::from_value(json!([
            {"digest": {"sha256": expected}, "annotations": {"team": "release"}},
            {"digest": {"sha256": expected}, "annotations": {"purpose": "production"}},
            {"digest": {"sha256": other}, "annotations": {"team": "release", "purpose": "production"}}
        ])).expect("valid image subjects");
        assert!(!matches_subject(&subjects, &digest, &annotations));

        subjects[0]
            .annotations
            .insert("purpose".to_owned(), json!("production"));
        assert!(matches_subject(&subjects, &digest, &annotations));
    }
}
