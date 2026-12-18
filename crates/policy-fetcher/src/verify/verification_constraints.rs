use std::collections::BTreeMap;

use sigstore_verify::{SubjectAltName, Verifier, crypto::CertificateInfo, types::DerPublicKey};
use tracing::debug;
use url::Url;

use crate::{
    registry::CosignSignatures,
    verify::{
        bundles,
        config::{Signature, Subject},
    },
};

const GITHUB_ACTION_ISSUER: &str = "https://token.actions.githubusercontent.com";

pub(crate) fn satisfies_rule(
    verifier: &Verifier,
    discovered: &CosignSignatures,
    rule: &Signature,
) -> bool {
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
    discovered.bundles.iter().any(|candidate| {
        let digest = &discovered.manifest_digest;
        let result = if let Some(key) = &key {
            bundles::verify_public_key(verifier, digest, &candidate.bundle, key.clone(), false, annotations)
        } else {
            bundles::verify_keyless(verifier, digest, &candidate.bundle, annotations)
        };
        match result {
            Ok(result) => key.is_some() || result.certificate().is_some_and(|cert| matches_identity(rule, cert)),
            Err(error) => {
                debug!(digest = %candidate.layer.digest, %error, "signature rule did not match bundle");
                false
            }
        }
    })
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
