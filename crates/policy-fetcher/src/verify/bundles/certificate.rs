use std::{collections::BTreeMap, time::Duration};

use const_oid::db::rfc5912::ID_KP_CODE_SIGNING;
use rustls_pki_types::{CertificateDer, UnixTime, pem::PemObject};
use sigstore_verify::{VerificationPolicy, VerificationResult, Verifier, types::Bundle};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::verify::bundles::{
    AuthenticatedImageSignature, BundleVerificationError, authenticate_image_signature,
};

/// Trust the supplied leaf directly, or also require a path through the
/// supplied intermediates to the last certificate in the chain.
pub struct CertificateSignaturePolicy<'a> {
    pub leaf_pem: &'a [u8],
    pub chain_pem: Option<&'a [Vec<u8>]>,
    pub require_rekor: bool,
}

/// Verify a modern image signature made with the exact caller-supplied certificate.
pub fn verify_certificate(
    verifier: &Verifier,
    manifest_digest: &str,
    bundle: &Bundle,
    policy: &CertificateSignaturePolicy<'_>,
    annotations: &BTreeMap<String, String>,
) -> Result<(), BundleVerificationError> {
    let leaf = parse_pem(policy.leaf_pem)?;
    if bundle.signing_certificate().map(|cert| cert.as_bytes()) != Some(leaf.as_ref()) {
        return Err(BundleVerificationError::CertificateMismatch);
    }
    let chain = policy
        .chain_pem
        .map(|chain| {
            chain
                .iter()
                .map(|pem| parse_pem(pem))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;

    let result = verify_pinned_certificate_bundle(
        verifier,
        manifest_digest,
        bundle,
        policy.require_rekor,
        annotations,
    )?;
    check_certificate_chain(&leaf, chain.as_deref(), &result)
}

pub(super) fn verify_pinned_certificate_bundle(
    verifier: &Verifier,
    manifest_digest: &str,
    bundle: &Bundle,
    require_rekor: bool,
    annotations: &BTreeMap<String, String>,
) -> Result<VerificationResult, BundleVerificationError> {
    authenticate_pinned_certificate_bundle(verifier, manifest_digest, bundle, require_rekor)?
        .require_annotations(annotations)
}

/// Verify the bundle and its own signing certificate, but not the annotations.
/// The checks do not depend on a key or on an identity, thus one result serves every rule.
pub(super) fn authenticate_pinned_certificate_bundle(
    verifier: &Verifier,
    manifest_digest: &str,
    bundle: &Bundle,
    require_rekor: bool,
) -> Result<AuthenticatedImageSignature, BundleVerificationError> {
    let leaf = bundle
        .signing_certificate()
        .ok_or(BundleVerificationError::CertificateMismatch)?;
    check_leaf_usage(&CertificateDer::from(leaf.as_bytes()))?;
    let authenticated = authenticate_image_signature(
        manifest_digest,
        bundle,
        require_rekor,
        |artifact, has_rekor| {
            // Fulcio trust and its SCT requirement do not apply to a caller's
            // certificate. Verify its validity and optional chain below using
            // only the signing times authenticated by sigstore-verify.
            let mut policy = VerificationPolicy::any_identity().skip_certificate_chain();
            if !has_rekor {
                policy = policy.skip_tlog_unsafe();
            }
            verifier.verify(artifact, bundle, &policy)
        },
    )?;
    let certificate = authenticated
        .certificate()
        .ok_or(BundleVerificationError::CertificateMismatch)?;
    let times = authenticated.result.verified_timestamps();
    if times.is_empty() {
        return Err(BundleVerificationError::MissingEvidence);
    }
    if times
        .iter()
        .any(|time| *time < certificate.not_before || *time > certificate.not_after)
    {
        return Err(BundleVerificationError::CertificateOutsideValidity);
    }
    Ok(authenticated)
}

fn parse_pem(pem: &[u8]) -> Result<CertificateDer<'static>, BundleVerificationError> {
    CertificateDer::from_pem_slice(pem)
        .map_err(|_| BundleVerificationError::InvalidCertificate("expected a PEM certificate"))
}

fn check_leaf_usage(leaf: &CertificateDer<'_>) -> Result<(), BundleVerificationError> {
    let (remaining, cert) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|_| BundleVerificationError::InvalidCertificate("invalid X.509 data"))?;
    if !remaining.is_empty() || cert.is_ca() {
        return Err(BundleVerificationError::InvalidCertificate(
            "expected an end-entity certificate",
        ));
    }
    if !cert
        .key_usage()
        .is_ok_and(|usage| usage.is_some_and(|ext| ext.value.digital_signature()))
    {
        return Err(BundleVerificationError::InvalidCertificate(
            "digitalSignature key usage is required",
        ));
    }
    if !cert
        .extended_key_usage()
        .is_ok_and(|usage| usage.is_some_and(|ext| ext.value.code_signing))
    {
        return Err(BundleVerificationError::InvalidCertificate(
            "codeSigning extended key usage is required",
        ));
    }
    if !cert
        .subject_alternative_name()
        .is_ok_and(|san| san.is_some_and(|ext| !ext.value.general_names.is_empty()))
    {
        return Err(BundleVerificationError::InvalidCertificate(
            "a subject alternative name is required",
        ));
    }
    Ok(())
}

fn check_certificate_chain(
    leaf: &CertificateDer<'_>,
    chain: Option<&[CertificateDer<'_>]>,
    result: &VerificationResult,
) -> Result<(), BundleVerificationError> {
    if let Some(chain) = chain {
        let (root, intermediates) =
            chain
                .split_last()
                .ok_or(BundleVerificationError::InvalidCertificate(
                    "the supplied chain has no trust anchor",
                ))?;
        let (remaining, root_cert) = X509Certificate::from_der(root.as_ref()).map_err(|_| {
            BundleVerificationError::InvalidCertificate("invalid X.509 data in the trust anchor")
        })?;
        if !remaining.is_empty() || !root_cert.is_ca() {
            return Err(BundleVerificationError::InvalidCertificate(
                "the supplied trust anchor must be a CA certificate",
            ));
        }
        let anchors = [anchor_from_trusted_cert(root)?];
        let cert = EndEntityCert::try_from(leaf)?;
        for time in result.verified_timestamps() {
            let seconds = u64::try_from(time.as_second())
                .map_err(|_| BundleVerificationError::CertificateOutsideValidity)?;
            cert.verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &anchors,
                intermediates,
                UnixTime::since_unix_epoch(Duration::from_secs(seconds)),
                // The leaf's codeSigning usage is mandatory and was checked above.
                // An intermediate may omit EKU, but if present it must permit code signing.
                KeyUsage::required_if_present(ID_KP_CODE_SIGNING.as_bytes()),
                None,
                None,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_pem_certificate_data() {
        assert!(matches!(
            parse_pem(b"not a PEM certificate"),
            Err(BundleVerificationError::InvalidCertificate(
                "expected a PEM certificate"
            ))
        ));
    }

    #[test]
    fn requires_a_code_signing_leaf() {
        let signing = include_bytes!("../../../tests/test_data/sigstore-rust/signing.pem");
        let tls = include_bytes!("../../../tests/test_data/sigstore-rust/same-key-tls.pem");
        let ca = include_bytes!("../../../tests/test_data/sigstore-rust/ca.pem");
        check_leaf_usage(&parse_pem(signing).expect("parse signing leaf"))
            .expect("accept leaf with code signing usage");
        assert!(matches!(
            check_leaf_usage(&parse_pem(tls).expect("parse TLS leaf")),
            Err(BundleVerificationError::InvalidCertificate(
                "codeSigning extended key usage is required"
            ))
        ));
        assert!(matches!(
            check_leaf_usage(&parse_pem(ca).expect("parse CA")),
            Err(BundleVerificationError::InvalidCertificate(
                "expected an end-entity certificate"
            ))
        ));
    }
}
