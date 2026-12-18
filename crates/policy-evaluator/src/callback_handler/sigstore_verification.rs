use std::{collections::BTreeMap, sync::Arc, time::Duration};

use anyhow::{Result, anyhow};
use kubewarden_policy_sdk::host_capabilities::verification::{
    KeylessInfo, KeylessPrefixInfo, VerificationResponse,
};
use policy_fetcher::{
    sources::Sources,
    verify::{
        Verifier,
        bundles::CertificateSignaturePolicy,
        config::{LatestVerificationConfig, Signature, Subject},
        trust::BundleVerifier,
    },
};
use sha2::{Digest, Sha256};

use crate::callback_handler::cache_return::{Return, try_cached};

// Builds one time-bound verification cache.
fn new_verification_cache() -> moka::future::Cache<String, VerificationResponse> {
    moka::future::Cache::builder()
        .time_to_live(Duration::from_secs(60))
        .build()
}

#[derive(Clone)]
pub(crate) struct Client {
    verifier: Verifier,
    // A sigstore verification is slow. These caches keep the verification results.
    // They are time bound: moka removes entries 60 seconds after insertion, thus the memory
    // usage follows the current request rate (issue #1950).
    // The key is the image plus the verification parameters, because these values select the
    // verification result.
    // Only successful results enter the cache.
    pub_key_verification_cache: moka::future::Cache<String, VerificationResponse>,
    keyless_verification_cache: moka::future::Cache<String, VerificationResponse>,
    keyless_prefix_verification_cache: moka::future::Cache<String, VerificationResponse>,
    github_actions_verification_cache: moka::future::Cache<String, VerificationResponse>,
    certificate_verification_cache: moka::future::Cache<String, VerificationResponse>,
}

impl Client {
    pub fn new(sources: Option<Sources>, sigstore_verifier: Option<Arc<BundleVerifier>>) -> Self {
        Client {
            verifier: Verifier::new(sources, sigstore_verifier),
            pub_key_verification_cache: new_verification_cache(),
            keyless_verification_cache: new_verification_cache(),
            keyless_prefix_verification_cache: new_verification_cache(),
            github_actions_verification_cache: new_verification_cache(),
            certificate_verification_cache: new_verification_cache(),
        }
    }

    pub async fn verify_public_key(
        &self,
        image: String,
        pub_keys: Vec<String>,
        annotations: Option<BTreeMap<String, String>>,
    ) -> Result<VerificationResponse> {
        if pub_keys.is_empty() {
            return Err(anyhow!("Must provide at least one pub key"));
        }
        let mut signatures_all_of: Vec<Signature> = Vec::new();
        for k in pub_keys.iter() {
            let signature = Signature::PubKey {
                owner: None,
                key: k.clone(),
                annotations: annotations.clone(),
            };
            signatures_all_of.push(signature);
        }
        let verification_config = LatestVerificationConfig {
            all_of: Some(signatures_all_of),
            any_of: None,
        };

        let result = self.verifier.verify(&image, &verification_config).await;
        match result {
            Ok(digest) => Ok(VerificationResponse {
                digest,
                is_trusted: true,
            }),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn verify_keyless(
        &self,
        image: String,
        keyless: Vec<KeylessInfo>,
        annotations: Option<BTreeMap<String, String>>,
    ) -> Result<VerificationResponse> {
        if keyless.is_empty() {
            return Err(anyhow!("Must provide keyless info"));
        }
        // Build interim VerificationConfig:
        //
        let mut signatures_all_of: Vec<Signature> = Vec::new();
        for k in keyless.iter() {
            let signature = Signature::GenericIssuer {
                issuer: k.issuer.clone(),
                subject: Subject::Equal(k.subject.clone()),
                annotations: annotations.clone(),
            };
            signatures_all_of.push(signature);
        }
        let verification_config = LatestVerificationConfig {
            all_of: Some(signatures_all_of),
            any_of: None,
        };

        let result = self.verifier.verify(&image, &verification_config).await;
        match result {
            Ok(digest) => Ok(VerificationResponse {
                digest,
                is_trusted: true,
            }),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn verify_keyless_prefix(
        &self,
        image: String,
        keyless_prefix: Vec<KeylessPrefixInfo>,
        annotations: Option<BTreeMap<String, String>>,
    ) -> Result<VerificationResponse> {
        if keyless_prefix.is_empty() {
            return Err(anyhow!("Must provide keyless info"));
        }
        // Build interim VerificationConfig:
        //
        let mut signatures_all_of: Vec<Signature> = Vec::new();
        for k in keyless_prefix.iter() {
            let prefix = url::Url::parse(&k.url_prefix)?;
            let signature = Signature::GenericIssuer {
                issuer: k.issuer.clone(),
                subject: Subject::UrlPrefix(prefix),
                annotations: annotations.clone(),
            };
            signatures_all_of.push(signature);
        }
        let verification_config = LatestVerificationConfig {
            all_of: Some(signatures_all_of),
            any_of: None,
        };

        let result = self.verifier.verify(&image, &verification_config).await;
        match result {
            Ok(digest) => Ok(VerificationResponse {
                digest,
                is_trusted: true,
            }),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn verify_github_actions(
        &self,
        image: String,
        owner: String,
        repo: Option<String>,
        annotations: Option<BTreeMap<String, String>>,
    ) -> Result<VerificationResponse> {
        if owner.is_empty() {
            return Err(anyhow!("Must provide owner info"));
        }
        // Build interim VerificationConfig:
        //
        let mut signatures_all_of: Vec<Signature> = Vec::new();
        let signature = Signature::GithubAction {
            owner: owner.clone(),
            repo: repo.clone(),
            annotations: annotations.clone(),
        };
        signatures_all_of.push(signature);
        let verification_config = LatestVerificationConfig {
            all_of: Some(signatures_all_of),
            any_of: None,
        };

        let result = self.verifier.verify(&image, &verification_config).await;
        match result {
            Ok(digest) => Ok(VerificationResponse {
                digest,
                is_trusted: true,
            }),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn verify_certificate(
        &self,
        image: &str,
        certificate: &[u8],
        certificate_chain: Option<&[Vec<u8>]>,
        require_rekor_bundle: bool,
        annotations: Option<BTreeMap<String, String>>,
    ) -> Result<VerificationResponse> {
        let policy = CertificateSignaturePolicy {
            leaf_pem: certificate,
            chain_pem: certificate_chain,
            require_rekor: require_rekor_bundle,
        };
        let digest = self
            .verifier
            .verify_certificate(image, &policy, &annotations.unwrap_or_default())
            .await?;
        Ok(VerificationResponse {
            digest,
            is_trusted: true,
        })
    }
}

pub(crate) async fn get_sigstore_pub_key_verification_cached(
    client: &Client,
    image: String,
    pub_keys: Vec<String>,
    annotations: Option<BTreeMap<String, String>>,
) -> Result<Return<VerificationResponse>> {
    let key = format!("{image}{pub_keys:?}{annotations:?}");
    try_cached(
        &client.pub_key_verification_cache,
        key,
        client.verify_public_key(image, pub_keys, annotations),
    )
    .await
}

pub(crate) async fn get_sigstore_keyless_verification_cached(
    client: &Client,
    image: String,
    keyless: Vec<KeylessInfo>,
    annotations: Option<BTreeMap<String, String>>,
) -> Result<Return<VerificationResponse>> {
    let key = format!("{image}{keyless:?}{annotations:?}");
    try_cached(
        &client.keyless_verification_cache,
        key,
        client.verify_keyless(image, keyless, annotations),
    )
    .await
}

pub(crate) async fn get_sigstore_keyless_prefix_verification_cached(
    client: &Client,
    image: String,
    keyless_prefix: Vec<KeylessPrefixInfo>,
    annotations: Option<BTreeMap<String, String>>,
) -> Result<Return<VerificationResponse>> {
    let key = format!("{image}{keyless_prefix:?}{annotations:?}");
    try_cached(
        &client.keyless_prefix_verification_cache,
        key,
        client.verify_keyless_prefix(image, keyless_prefix, annotations),
    )
    .await
}

pub(crate) async fn get_sigstore_github_actions_verification_cached(
    client: &Client,
    image: String,
    owner: String,
    repo: Option<String>,
    annotations: Option<BTreeMap<String, String>>,
) -> Result<Return<VerificationResponse>> {
    let key = format!("{image}{owner:?}{repo:?}{annotations:?}");
    try_cached(
        &client.github_actions_verification_cache,
        key,
        client.verify_github_actions(image, owner, repo, annotations),
    )
    .await
}

fn get_sigstore_certificate_verification_cache_key(
    image: &str,
    certificate: &[u8],
    certificate_chain: Option<&[Vec<u8>]>,
    require_rekor_bundle: bool,
    annotations: Option<&BTreeMap<String, String>>,
) -> String {
    let mut hasher = Sha256::new();

    update_cache_key_part(&mut hasher, image.as_bytes());
    update_cache_key_part(&mut hasher, certificate);

    match certificate_chain {
        None => hasher.update([0]),
        Some(certs) => {
            hasher.update([1]);
            hasher.update((certs.len() as u64).to_be_bytes());
            for cert in certs {
                update_cache_key_part(&mut hasher, cert);
            }
        }
    };

    hasher.update([u8::from(require_rekor_bundle)]);

    let annotations = annotations
        .into_iter()
        .flat_map(BTreeMap::iter);
    for (key, value) in annotations {
        update_cache_key_part(&mut hasher, key.as_bytes());
        update_cache_key_part(&mut hasher, value.as_bytes());
    }

    hex::encode(hasher.finalize())
}

fn update_cache_key_part(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

pub(crate) async fn get_sigstore_certificate_verification_cached(
    client: &Client,
    image: &str,
    certificate: &[u8],
    certificate_chain: Option<&[Vec<u8>]>,
    require_rekor_bundle: bool,
    annotations: Option<BTreeMap<String, String>>,
) -> Result<Return<VerificationResponse>> {
    let key = get_sigstore_certificate_verification_cache_key(
        image,
        certificate,
        certificate_chain,
        require_rekor_bundle,
        annotations.as_ref(),
    );
    try_cached(
        &client.certificate_verification_cache,
        key,
        client.verify_certificate(
            image,
            certificate,
            certificate_chain,
            require_rekor_bundle,
            annotations,
        ),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::get_sigstore_certificate_verification_cache_key;

    #[test]
    fn certificate_cache_key_preserves_chain_presence_and_boundaries() {
        let without_chain =
            get_sigstore_certificate_verification_cache_key("image", b"leaf", None, false, None);
        let empty_chain = get_sigstore_certificate_verification_cache_key(
            "image",
            b"leaf",
            Some(&[]),
            false,
            None,
        );
        assert_ne!(without_chain, empty_chain);

        let first = get_sigstore_certificate_verification_cache_key(
            "image",
            b"ab",
            Some(&[b"c".to_vec()]),
            false,
            None,
        );
        let second = get_sigstore_certificate_verification_cache_key(
            "image",
            b"a",
            Some(&[b"bc".to_vec()]),
            false,
            None,
        );
        assert_ne!(first, second);
    }
}
