use std::{cell::OnceCell, collections::BTreeMap};

use sigstore_verify::{SubjectAltName, Verifier, crypto::CertificateInfo, types::DerPublicKey};
use tracing::debug;
use url::Url;

use crate::{
    registry::{CosignBundle, CosignSignatures},
    verify::{
        bundles,
        config::{Signature, Subject},
    },
};

const GITHUB_ACTION_ISSUER: &str = "https://token.actions.githubusercontent.com";

type AuthenticationCell =
    OnceCell<Result<bundles::AuthenticatedImageSignature, bundles::BundleVerificationError>>;

/// The authentication results of one bundle that do not depend on a rule.
/// Each cell is filled only when a rule needs it, and at most once per request.
#[derive(Default)]
struct BundleAuthentication {
    /// The bundle checked as a Fulcio keyless signature, for any identity.
    keyless: AuthenticationCell,
    /// The bundle checked with its own signing certificate, for any public key.
    pinned_certificate: AuthenticationCell,
}

pub(crate) struct RuleMatcher<'a> {
    verifier: &'a Verifier,
    discovered: &'a CosignSignatures,
    // One entry per bundle.
    authentication: Vec<BundleAuthentication>,
}

impl<'a> RuleMatcher<'a> {
    pub(crate) fn new(verifier: &'a Verifier, discovered: &'a CosignSignatures) -> Self {
        Self {
            verifier,
            discovered,
            authentication: discovered
                .bundles
                .iter()
                .map(|_| BundleAuthentication::default())
                .collect(),
        }
    }

    pub(crate) fn satisfies_rule(&self, rule: &Signature) -> bool {
        let (key, annotations) = match rule {
            Signature::PubKey {
                key, annotations, ..
            } => match DerPublicKey::from_pem(key) {
                Ok(key) => (Some(key), annotations),
                Err(error) => {
                    debug!(%error, "cannot parse the configured public key");
                    return false;
                }
            },
            Signature::GenericIssuer { annotations, .. }
            | Signature::GithubAction { annotations, .. } => (None, annotations),
        };
        let empty = BTreeMap::new();
        let annotations = annotations.as_ref().unwrap_or(&empty);
        self.discovered
            .bundles
            .iter()
            .zip(&self.authentication)
            .any(|(candidate, authentication)| match &key {
                Some(key) => self.matches_public_key(candidate, authentication, key, annotations),
                None => self.matches_keyless(candidate, &authentication.keyless, rule, annotations),
            })
    }

    fn matches_public_key(
        &self,
        candidate: &CosignBundle,
        authentication: &BundleAuthentication,
        key: &DerPublicKey,
        annotations: &BTreeMap<String, String>,
    ) -> bool {
        // A bundle with a signing certificate is checked without the key. The rule's key is
        // then compared with the certificate's key, thus one check serves every key rule.
        if candidate.bundle.signing_certificate().is_some() {
            return self.matches_pinned_certificate(
                candidate,
                &authentication.pinned_certificate,
                key,
                annotations,
            );
        }
        // Without a certificate, the key is part of the cryptographic check itself.
        let result = bundles::verify_public_key(
            self.verifier,
            &self.discovered.manifest_digest,
            &candidate.bundle,
            key.clone(),
            false,
            annotations,
        );
        match result {
            Ok(_) => true,
            Err(error) => {
                debug!(digest = %candidate.layer.digest, %error, "signature rule did not match bundle");
                false
            }
        }
    }

    fn matches_pinned_certificate(
        &self,
        candidate: &CosignBundle,
        pinned_certificate: &AuthenticationCell,
        key: &DerPublicKey,
        annotations: &BTreeMap<String, String>,
    ) -> bool {
        let digest = &self.discovered.manifest_digest;
        let authenticated = match pinned_certificate.get_or_init(|| {
            bundles::authenticate_pinned_certificate(self.verifier, digest, &candidate.bundle)
        }) {
            Ok(authenticated) => authenticated,
            Err(error) => {
                debug!(digest = %candidate.layer.digest, %error, "certificate bundle authentication failed");
                return false;
            }
        };
        if !authenticated
            .certificate()
            .is_some_and(|cert| &cert.public_key == key)
        {
            debug!(digest = %candidate.layer.digest, "public key rule did not match: key mismatch");
            return false;
        }
        if !authenticated.matches_annotations(annotations) {
            debug!(digest = %candidate.layer.digest, "public key rule did not match: annotations mismatch");
            return false;
        }
        true
    }

    fn matches_keyless(
        &self,
        candidate: &CosignBundle,
        keyless: &AuthenticationCell,
        rule: &Signature,
        annotations: &BTreeMap<String, String>,
    ) -> bool {
        let digest = &self.discovered.manifest_digest;
        let authenticated = match keyless
            .get_or_init(|| bundles::authenticate_keyless(self.verifier, digest, &candidate.bundle))
        {
            Ok(authenticated) => authenticated,
            Err(error) => {
                debug!(digest = %candidate.layer.digest, %error, "keyless bundle authentication failed");
                return false;
            }
        };
        if !authenticated.matches_annotations(annotations) {
            debug!(digest = %candidate.layer.digest, "keyless rule did not match: annotations mismatch");
            return false;
        }
        let identity_matches = authenticated
            .certificate()
            .is_some_and(|cert| matches_identity(rule, cert));
        if !identity_matches {
            debug!(digest = %candidate.layer.digest, "keyless rule did not match: identity mismatch");
        }
        identity_matches
    }
}

fn matches_identity(rule: &Signature, cert: &CertificateInfo) -> bool {
    match rule {
        Signature::GenericIssuer { issuer, subject, .. } => {
            cert.issuer.as_ref() == Some(issuer) && cert.identity.as_ref().is_some_and(|identity| match subject {
                Subject::Equal(expected) => expected == identity.as_str(),
                Subject::UrlPrefix(prefix) => matches!(identity, SubjectAltName::Uri(uri) if matches_url_prefix(prefix, uri)),
            })
        }
        Signature::GithubAction { owner, repo, .. } => {
            if cert.issuer.as_deref() != Some(GITHUB_ACTION_ISSUER)
                || !matches!(&cert.identity, Some(SubjectAltName::Uri(uri)) if github_path(uri).is_some_and(|parts| parts.len() >= 2))
            {
                return false;
            }
            // A reusable workflow's subject can point at a different repository.
            // Match the source repository claim, not the repository in the SAN.
            let claims = &cert.ci_claims;
            let source = if let Some(uri) = &claims.source_repository_uri {
                github_path(uri)
            } else {
                claims.deprecated_github.workflow_repository.as_ref().and_then(|path| github_path(&format!("https://github.com/{path}")))
            };
            matches!(source.as_deref(), Some([actual_owner, actual_repo]) if actual_owner == owner && repo.as_ref().is_none_or(|repo| repo == actual_repo))
        }
        Signature::PubKey { .. } => false,
    }
}

fn matches_url_prefix(prefix: &Url, uri: &str) -> bool {
    let mut prefix = prefix.clone();
    if !prefix.path().ends_with('/') {
        prefix.set_path(&format!("{}/", prefix.path()));
    }
    uri.starts_with(prefix.as_str())
}

fn github_path(uri: &str) -> Option<Vec<String>> {
    let url = Url::parse(uri).ok()?;
    if url.scheme() != "https"
        || url.host_str() != Some("github.com")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    Some(
        url.path_segments()?
            .filter(|segment| !segment.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use serde_json::json;
    use sigstore_verify::trust_root::{SIGSTORE_PRODUCTION_TRUSTED_ROOT, TrustedRoot};

    use super::*;

    #[rstest]
    #[case("https://github.com/org/repo", true)]
    #[case("https://github.com/org/repo/.github/workflows/release.yml@main", true)]
    #[case("https://github.com.evil.example/org/repo", false)]
    #[case("https://evil@github.com/org/repo", false)]
    #[case("http://github.com/org/repo", false)]
    fn accepts_github_urls(#[case] uri: &str, #[case] expected: bool) {
        assert_eq!(github_path(uri).is_some(), expected);
    }

    fn release_certificate() -> CertificateInfo {
        let bundle = sigstore_verify::types::Bundle::from_json(include_str!(
            "../../tests/test_data/sigstore-rust/policy.sigstore.json"
        ))
        .expect("parse the release bundle");
        sigstore_verify::crypto::parse_certificate_info(
            bundle.signing_certificate().expect("release certificate"),
        )
        .expect("parse the release certificate")
    }

    #[test]
    fn keyless_authentication_is_cached_separately_from_rule_matches() {
        let root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT)
            .expect("parse the public Sigstore trust root");
        let verifier = Verifier::new(&root).expect("load public Sigstore trust material");
        let bundle = sigstore_verify::types::Bundle::from_json(include_str!(
            "../../tests/test_data/sigstore-rust/policy.sigstore.json"
        ))
        .expect("parse the release bundle");
        let discovered = CosignSignatures {
            manifest_digest:
                "sha256:8b87332e6eacf1bf1ea3a812e42f5467db69f5c4820956fb0b27e9bca383d0e0".to_owned(),
            bundles: vec![CosignBundle {
                layer: serde_json::from_value(json!({
                    "digest": "sha256:fixture",
                    "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                    "size": 1,
                }))
                .expect("parse the layer descriptor"),
                bundle,
            }],
        };
        let matcher = RuleMatcher::new(&verifier, &discovered);
        assert!(matcher.authentication[0].keyless.get().is_none());

        let rule = |owner: &str, annotations| Signature::GithubAction {
            owner: owner.to_owned(),
            repo: Some("pod-privileged-policy".to_owned()),
            annotations,
        };
        assert!(!matcher.satisfies_rule(&rule(
            "kubewarden",
            Some(BTreeMap::from([("missing".to_owned(), "value".to_owned())])),
        )));
        // The cell is filled once. A later rule must reuse the same stored value: the same
        // address proves that the cryptographic verification did not run again.
        let first = matcher.authentication[0]
            .keyless
            .get()
            .expect("the bundle is authenticated");
        assert!(first.is_ok());
        let first_address = std::ptr::from_ref(first);
        assert!(!matcher.satisfies_rule(&rule("wrong-owner", None)));
        assert!(matcher.satisfies_rule(&rule("kubewarden", None)));
        assert!(std::ptr::eq(
            first_address,
            matcher.authentication[0]
                .keyless
                .get()
                .expect("the bundle stays authenticated")
        ));

        let mut discovered = discovered;
        discovered.manifest_digest = format!("sha256:{}", "00".repeat(32));
        let matcher = RuleMatcher::new(&verifier, &discovered);
        assert!(!matcher.satisfies_rule(&rule("kubewarden", None)));
        assert!(matches!(
            matcher.authentication[0].keyless.get(),
            Some(Err(_))
        ));
    }

    #[tokio::test]
    async fn pinned_certificate_authentication_is_shared_by_public_key_rules() {
        // A P-256 key that did not sign the fixture.
        const OTHER_KEY: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE9WufB1Q04qMJqD+FgDhJ/uYaiE4P
LzPJOEyzVjBOl1cdNVXNqpRNwPK4R/6Es69ZbT0ap6HUPXwBTRLI5JMTOg==
-----END PUBLIC KEY-----
";
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/test_data/sigstore-rust/tsa-trust-config.json");
        let temp_dir = tempfile::tempdir().expect("create a temporary directory");
        let verifier = crate::verify::trust::load_bundle_verifier(Some(&path), temp_dir.path())
            .await
            .expect("load the private TSA trust material");
        let bundle = sigstore_verify::types::Bundle::from_json(include_str!(
            "../../tests/test_data/sigstore-rust/private-certificate.sigstore.json"
        ))
        .expect("parse the private certificate bundle");
        let discovered = CosignSignatures {
            manifest_digest:
                "sha256:8b87332e6eacf1bf1ea3a812e42f5467db69f5c4820956fb0b27e9bca383d0e0".to_owned(),
            bundles: vec![CosignBundle {
                layer: serde_json::from_value(json!({
                    "digest": "sha256:fixture",
                    "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                    "size": 1,
                }))
                .expect("parse the layer descriptor"),
                bundle,
            }],
        };
        let matcher = RuleMatcher::new(&verifier, &discovered);
        let rule = |key: &str, annotation: &str| Signature::PubKey {
            owner: None,
            key: key.to_owned(),
            annotations: Some(BTreeMap::from([(
                "fixture".to_owned(),
                annotation.to_owned(),
            )])),
        };
        let signer = include_str!("../../tests/test_data/sigstore-rust/managed.pub");

        assert!(!matcher.satisfies_rule(&rule(OTHER_KEY, "private-certificate")));
        let first = matcher.authentication[0]
            .pinned_certificate
            .get()
            .expect("the certificate bundle is authenticated");
        assert!(first.is_ok());
        let first_address = std::ptr::from_ref(first);
        assert!(!matcher.satisfies_rule(&rule(signer, "other-value")));
        assert!(matcher.satisfies_rule(&rule(signer, "private-certificate")));
        // The same stored value proves that the cryptographic verification ran only once.
        assert!(std::ptr::eq(
            first_address,
            matcher.authentication[0]
                .pinned_certificate
                .get()
                .expect("the certificate bundle stays authenticated")
        ));
        assert!(matcher.authentication[0].keyless.get().is_none());
    }

    #[test]
    fn generic_issuer_requires_both_issuer_and_subject() {
        let cert = release_certificate();
        let subject = cert
            .identity
            .as_ref()
            .expect("certificate identity")
            .as_str();
        let issuer = cert.issuer.as_deref().expect("certificate issuer");
        for (issuer, subject, expected) in [
            (issuer, subject, true),
            ("https://example.com", subject, false),
            (issuer, "https://github.com/kubewarden/other", false),
        ] {
            let rule = Signature::GenericIssuer {
                issuer: issuer.to_owned(),
                subject: Subject::Equal(subject.to_owned()),
                annotations: None,
            };
            assert_eq!(matches_identity(&rule, &cert), expected);
        }
    }

    #[test]
    fn github_rule_uses_the_source_repository_and_requires_the_github_issuer() {
        let mut cert = release_certificate();
        let rule = Signature::GithubAction {
            owner: "kubewarden".to_owned(),
            repo: Some("pod-privileged-policy".to_owned()),
            annotations: None,
        };
        assert!(matches_identity(&rule, &cert));
        cert.ci_claims.source_repository_uri = None;
        cert.ci_claims.deprecated_github.workflow_repository =
            Some("kubewarden/pod-privileged-policy".to_owned());
        assert!(matches_identity(&rule, &cert));
        cert.ci_claims.source_repository_uri =
            Some("https://github.com/kubewarden/other".to_owned());
        assert!(!matches_identity(&rule, &cert));
        cert.ci_claims.source_repository_uri = None;
        cert.issuer = Some("https://example.com".to_owned());
        assert!(!matches_identity(&rule, &cert));
    }

    #[test]
    fn url_prefix_requires_a_path_boundary() {
        let prefix = Url::parse("https://github.com/org").expect("valid URL prefix");
        assert!(matches_url_prefix(&prefix, "https://github.com/org/policy"));
        assert!(!matches_url_prefix(&prefix, "https://github.com/other"));
        assert!(!matches_url_prefix(
            &prefix,
            "https://github.com/org-lookalike/policy"
        ));
    }
}
