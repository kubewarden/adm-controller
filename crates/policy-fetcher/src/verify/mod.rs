use std::{collections::BTreeMap, sync::Arc};

use oci_client::manifest::{OciManifest, WASM_LAYER_MEDIA_TYPE};
use tracing::debug;

use crate::{
    Registry,
    policy::Policy,
    registry::{CosignSignatures, build_fully_resolved_reference},
    sources::Sources,
    verify::{
        bundles::CertificateSignaturePolicy,
        config::{LatestVerificationConfig, Signature},
        errors::{VerifyError, VerifyResult},
        trust::BundleVerifier,
    },
};

pub mod bundles;
pub mod config;
pub mod errors;
pub mod trust;
mod verification_constraints;

/// Verifies OCI image signatures and, for policies, checks the local Wasm checksum.
#[derive(Clone)]
pub struct Verifier {
    sigstore_verifier: Option<Arc<BundleVerifier>>,
    sources: Option<Sources>,
}

impl Verifier {
    pub fn new(sources: Option<Sources>, sigstore_verifier: Option<Arc<BundleVerifier>>) -> Self {
        Self {
            sigstore_verifier,
            sources,
        }
    }

    async fn discover(&self, image: &str) -> VerifyResult<CosignSignatures> {
        let discovered = Registry::new()
            .discover_cosign_signatures(image, self.sources.as_ref())
            .await?;
        if discovered.bundles.is_empty() {
            return Err(VerifyError::ImageVerificationError(format!(
                "no signatures found for image: {image} (expected modern Cosign bundles)"
            )));
        }
        Ok(discovered)
    }

    /// Check the configured rules and return the exact manifest digest that was verified.
    pub async fn verify(
        &self,
        image: &str,
        config: &LatestVerificationConfig,
    ) -> VerifyResult<String> {
        let verifier = self
            .sigstore_verifier
            .as_deref()
            .ok_or(VerifyError::TrustUnavailable)?;
        let discovered = self.discover(image).await?;
        let matcher = verification_constraints::RuleMatcher::new(verifier, &discovered);
        verify_rules(config, |rule| matcher.satisfies_rule(rule))?;
        Ok(discovered.manifest_digest)
    }

    /// Verify a signature made with the supplied certificate and return its manifest digest.
    pub async fn verify_certificate(
        &self,
        image: &str,
        policy: &CertificateSignaturePolicy<'_>,
        annotations: &BTreeMap<String, String>,
    ) -> VerifyResult<String> {
        let verifier = self
            .sigstore_verifier
            .as_deref()
            .ok_or(VerifyError::TrustUnavailable)?;
        let discovered = self.discover(image).await?;
        for candidate in &discovered.bundles {
            match bundles::verify_certificate(
                verifier,
                &discovered.manifest_digest,
                &candidate.bundle,
                policy,
                annotations,
            ) {
                Ok(()) => return Ok(discovered.manifest_digest),
                Err(error) => {
                    debug!(digest = %candidate.layer.digest, %error, "certificate rule did not match bundle")
                }
            }
        }
        Err(VerifyError::ImageVerificationError(format!(
            "Image verification failed: no bundle satisfies the certificate rule for {image}"
        )))
    }

    /// Compare the local Wasm checksum with the Wasm layer in the verified manifest.
    pub async fn verify_local_file_checksum(
        &self,
        policy: &Policy,
        verified_manifest_digest: &str,
    ) -> VerifyResult<()> {
        let reference = build_fully_resolved_reference(&policy.uri)?;
        if !policy.local_path.exists() {
            return Err(VerifyError::MissingWasmFileError(
                policy.local_path.display().to_string(),
            ));
        }
        let pinned = format!(
            "registry://{}/{}@{verified_manifest_digest}",
            reference.registry(),
            reference.repository()
        );
        let manifest = Registry::new()
            .manifest(&pinned, self.sources.as_ref())
            .await?;
        let OciManifest::Image(image) = manifest else {
            return Err(VerifyError::ChecksumVerificationError(
                "Cannot verify local file integrity: the signed manifest is an image index"
                    .to_owned(),
            ));
        };
        let mut layers = image
            .layers
            .iter()
            .filter(|layer| layer.media_type == WASM_LAYER_MEDIA_TYPE);
        let wasm = layers.next().filter(|_| layers.next().is_none()).ok_or_else(|| {
            VerifyError::ChecksumVerificationError("Cannot verify local file integrity: the signed manifest does not have exactly one Wasm layer".to_owned())
        })?;
        let expected = wasm.digest.strip_prefix("sha256:").ok_or_else(|| {
            VerifyError::ChecksumVerificationError(
                "Cannot verify local file integrity: the Wasm layer does not use a SHA-256 digest"
                    .to_owned(),
            )
        })?;
        let actual = policy.digest()?;
        if actual != expected {
            return Err(VerifyError::ChecksumVerificationError(format!(
                "The digest of the local file doesn't match with the one reported inside of the signed manifest. Got {actual} instead of {expected}."
            )));
        }
        Ok(())
    }
}

fn verify_rules(
    config: &LatestVerificationConfig,
    matches: impl Fn(&Signature) -> bool,
) -> VerifyResult<()> {
    if config.all_of.is_none() && config.any_of.is_none() {
        return Err(VerifyError::ImageVerificationError(
            "Image verification failed: no signatures to verify".to_owned(),
        ));
    }
    if let Some(all_of) = &config.all_of {
        if all_of.is_empty() {
            return Err(VerifyError::ImageVerificationError(
                "Image verification failed: allOf is empty".to_owned(),
            ));
        }
        // Fail fast: the request has a deadline, and one failed rule is enough to reject.
        if let Some(rule) = all_of.iter().find(|rule| !matches(rule)) {
            return Err(missing_rules(
                "Image verification failed: missing signatures",
                &[rule],
            )?);
        }
    }
    if let Some(any_of) = &config.any_of {
        let minimum = usize::from(any_of.minimum_matches);
        if minimum == 0 || minimum > any_of.signatures.len() {
            return Err(VerifyError::ImageVerificationError(
                "Image verification failed: invalid minimumMatches".to_owned(),
            ));
        }
        // Stop as soon as the quorum is reached, or as soon as it cannot be reached.
        // Each check can run cryptographic verifications, and the request has a deadline.
        let total = any_of.signatures.len();
        let mut matched = 0;
        let mut missing = Vec::new();
        for rule in &any_of.signatures {
            if matches(rule) {
                matched += 1;
                if matched >= minimum {
                    break;
                }
            } else {
                missing.push(rule);
                if total - missing.len() < minimum {
                    return Err(missing_rules(
                        &format!(
                            "Image verification failed: minimum number of signatures not reached: needed {minimum}, got {matched}"
                        ),
                        &missing,
                    )?);
                }
            }
        }
    }
    Ok(())
}

fn missing_rules(message: &str, missing: &[&Signature]) -> VerifyResult<VerifyError> {
    let rules =
        serde_yaml::to_string(missing).map_err(crate::errors::FailedToParseYamlDataError)?;
    Ok(VerifyError::ImageVerificationError(format!(
        "{message}\nThe following constraints were not satisfied:\n{rules}"
    )))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::verify::config::AnyOf;

    fn rule(owner: &str) -> Signature {
        Signature::GithubAction {
            owner: owner.to_owned(),
            repo: None,
            annotations: None,
        }
    }

    #[rstest]
    #[case::all_of_and_quorum("allowed", 1, None)]
    #[case::wrong_all_of("denied", 1, Some("missing signatures"))]
    #[case::insufficient_quorum(
        "allowed",
        2,
        Some("minimum number of signatures not reached: needed 2, got 1")
    )]
    #[case::zero_quorum("allowed", 0, Some("invalid minimumMatches"))]
    fn applies_all_of_and_any_of_independently(
        #[case] required: &str,
        #[case] minimum: u8,
        #[case] expected_error: Option<&str>,
    ) {
        let config = LatestVerificationConfig {
            all_of: Some(vec![rule(required)]),
            any_of: Some(AnyOf {
                minimum_matches: minimum,
                signatures: vec![rule("allowed"), rule("denied")],
            }),
        };
        let result = verify_rules(
            &config,
            |rule| matches!(rule, Signature::GithubAction { owner, .. } if owner == "allowed"),
        );
        match expected_error {
            None => result.expect("the allowed owner satisfies both rules"),
            Some(expected) => {
                let error = result.expect_err("the rules must reject this case");
                assert!(
                    matches!(error, VerifyError::ImageVerificationError(ref message)
                    if message.lines().next() == Some(format!("Image verification failed: {expected}").as_str())),
                    "unexpected verification error: {error}"
                );
            }
        }
    }

    #[rstest]
    #[case::all_of_stops_at_first_failure(
        Some(vec!["denied", "allowed", "allowed"]), None, 1
    )]
    #[case::all_of_checks_every_rule_on_success(
        Some(vec!["allowed", "allowed", "allowed"]), None, 3
    )]
    #[case::any_of_stops_when_quorum_is_reached(
        None, Some((1, vec!["allowed", "allowed", "denied"])), 1
    )]
    #[case::any_of_stops_when_quorum_is_unreachable(
        None, Some((2, vec!["denied", "denied", "allowed"])), 2
    )]
    fn stops_checking_rules_as_soon_as_the_outcome_is_known(
        #[case] all_of: Option<Vec<&str>>,
        #[case] any_of: Option<(u8, Vec<&str>)>,
        #[case] expected_checks: usize,
    ) {
        let config = LatestVerificationConfig {
            all_of: all_of.map(|owners| owners.into_iter().map(rule).collect()),
            any_of: any_of.map(|(minimum_matches, owners)| AnyOf {
                minimum_matches,
                signatures: owners.into_iter().map(rule).collect(),
            }),
        };
        let checks = std::cell::Cell::new(0);
        let _ = verify_rules(&config, |rule| {
            checks.set(checks.get() + 1);
            matches!(rule, Signature::GithubAction { owner, .. } if owner == "allowed")
        });
        assert_eq!(checks.get(), expected_checks);
    }
}
