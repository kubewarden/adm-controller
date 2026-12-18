use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Result, anyhow};
use policy_evaluator::{
    policy_fetcher,
    policy_fetcher::{
        sources::Sources,
        verify::{Verifier, config::LatestVerificationConfig, trust::BundleVerifier},
    },
    policy_metadata::Metadata,
};
use tracing::{debug, error, info};

use crate::config::PolicyOrPolicyGroup;

/// A Map with the `policy.url` as key,
/// and a `PathBuf` as value. The `PathBuf` points to the location where
/// the WebAssembly module has been downloaded.
pub(crate) type FetchedPolicies = HashMap<String, Result<PathBuf>>;

/// Handles download and verification of policies
pub(crate) struct Downloader {
    verifier: Verifier,
    sources: Option<Sources>,
    enable_http_policies: bool,
}

impl Downloader {
    pub fn new(
        sources: Option<Sources>,
        sigstore_verifier: Option<Arc<BundleVerifier>>,
        enable_http_policies: bool,
    ) -> Self {
        Downloader {
            verifier: Verifier::new(sources.clone(), sigstore_verifier),
            sources,
            enable_http_policies,
        }
    }

    /// Download all the policies to the given destination
    pub async fn download_policies(
        &mut self,
        policies: &HashMap<String, PolicyOrPolicyGroup>,
        destination: impl AsRef<Path>,
        verification_config: Option<&LatestVerificationConfig>,
    ) -> FetchedPolicies {
        let policies = policies_to_download(policies);
        let policies_total = policies.len();
        info!(
            download_dir = destination
                .as_ref()
                .to_str()
                .expect("cannot convert path to string"),
            policies_count = policies_total,
            status = "init",
            "policies download",
        );

        // The same WebAssembly module can be referenced by multiple policies,
        // there's no need to keep downloading and verifying it

        // List of policies that we have already tried to download & verify.
        // Note: this Set includes both successful downloads and ones that
        // failed.
        let mut processed_policies: HashSet<&str> = HashSet::new();

        // List of policies that have been successfully fetched.
        // This can be a subset of `processed_policies`
        let mut fetched_policies: FetchedPolicies = HashMap::new();

        for (name, policy_url) in policies.iter() {
            debug!(policy = name.as_str(), "download");
            if !processed_policies.insert(policy_url) {
                debug!(
                    policy = name.as_str(),
                    "skipping, wasm module already processed"
                );

                continue;
            }

            let mut verified_manifest_digest: Option<String> = None;

            if let Some(verification_config) = verification_config {
                info!(
                    policy = name.as_str(),
                    "verifying policy authenticity and integrity using sigstore"
                );
                verified_manifest_digest =
                    match self.verifier.verify(policy_url, verification_config).await {
                        Ok(d) => Some(d),
                        Err(e) => {
                            error!(policy = name.as_str(), error =?e, "policy cannot be verified");
                            fetched_policies.insert(
                                policy_url.to_owned(),
                                Err(anyhow!("Policy '{}' cannot be verified: {}", name, e)),
                            );

                            continue;
                        }
                    };
                info!(
                    name = name.as_str(),
                    sha256sum = verified_manifest_digest
                        .as_ref()
                        .unwrap_or(&"unknown".to_string())
                        .as_str(),
                    status = "verified-signatures",
                    "policy download",
                );
            }

            let fetched_policy = match policy_fetcher::fetch_policy(
                policy_url,
                policy_fetcher::PullDestination::Store(destination.as_ref().to_path_buf()),
                self.sources.as_ref(),
                self.enable_http_policies,
            )
            .await
            {
                Ok(fetched_policy) => fetched_policy,
                Err(e) => {
                    error!(
                        policy = name.as_str(),
                        error =? e,
                        "policy download failed"
                    );
                    fetched_policies.insert(
                        policy_url.to_owned(),
                        Err(anyhow!(
                            "Error while downloading policy '{}' from {}: {}",
                            name,
                            policy_url,
                            e
                        )),
                    );

                    continue;
                }
            };

            if let Some(digest) = &verified_manifest_digest {
                if let Err(e) = self
                    .verifier
                    .verify_local_file_checksum(&fetched_policy, digest)
                    .await
                {
                    error!(
                        policy = name.as_str(),
                        error =? e,
                        "verification failed"
                    );

                    fetched_policies.insert(
                        policy_url.to_owned(),
                        Err(anyhow!("Verification of policy {} failed: {}", name, e)),
                    );
                    continue;
                }

                info!(
                    name = name.as_str(),
                    sha256sum = verified_manifest_digest
                        .as_ref()
                        .unwrap_or(&"unknown".to_string())
                        .as_str(),
                    status = "verified-local-checksum",
                    "policy download",
                );
            }

            if let Ok(Some(policy_metadata)) = Metadata::from_path(&fetched_policy.local_path) {
                info!(
                    name = name.as_str(),
                    path = fetched_policy.local_path.clone().into_os_string().to_str(),
                    sha256sum = fetched_policy
                        .digest()
                        .unwrap_or_else(|_| "unknown".to_string())
                        .as_str(),
                    mutating = policy_metadata.mutating,
                    "policy download",
                );
            } else {
                info!(
                    name = name.as_str(),
                    path = fetched_policy.local_path.clone().into_os_string().to_str(),
                    sha256sum = fetched_policy
                        .digest()
                        .unwrap_or_else(|_| "unknown".to_string())
                        .as_str(),
                    "policy download",
                );
            }

            fetched_policies.insert(policy_url.to_owned(), Ok(fetched_policy.local_path));
        }

        fetched_policies
    }
}

/// Group policies need to be flattened into a single list of policies to download
///
/// Return a map with the name of the policy as key, and the its download url as value.
/// Sub-policies are named as `group_name/sub_policy_name`
fn policies_to_download(
    policies: &HashMap<String, PolicyOrPolicyGroup>,
) -> HashMap<String, String> {
    let mut flattened_policies: HashMap<String, String> = HashMap::new();

    for (name, policy) in policies {
        match policy {
            PolicyOrPolicyGroup::Policy { module: url, .. } => {
                flattened_policies.insert(name.to_owned(), url.to_owned());
            }
            PolicyOrPolicyGroup::PolicyGroup { policies, .. } => {
                for (sub_policy_name, sub_policy) in policies {
                    flattened_policies.insert(
                        format!("{name}/#{sub_policy_name}"),
                        sub_policy.module.to_owned(),
                    );
                }
            }
        }
    }

    flattened_policies
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[tokio::test]
    async fn verify_success() {
        let verification_cfg_yml = r#"allOf:
  - kind: githubAction
    owner: kubewarden
    repo: pod-privileged-policy
"#;
        let verification_config =
            serde_yaml::from_str::<LatestVerificationConfig>(verification_cfg_yml)
                .expect("Cannot convert verification config");

        let image = "registry://ghcr.io/kubewarden/policies/pod-privileged@sha256:8b87332e6eacf1bf1ea3a812e42f5467db69f5c4820956fb0b27e9bca383d0e0";
        let policies_cfg = format!(
            r#"pod-privileged:
  module: {image}
another-pod-privileged:
  module: {image}
"#
        );
        let policies: HashMap<String, PolicyOrPolicyGroup> =
            serde_yaml::from_str(&policies_cfg).expect("parse the policy configuration");
        let policy_download_dir = TempDir::new().expect("create a download directory");
        let mut untrusted = Downloader::new(None, None, false);
        let failed = untrusted
            .download_policies(
                &policies,
                policy_download_dir.path(),
                Some(&verification_config),
            )
            .await;
        assert!(
            matches!(failed.get(image), Some(Err(error)) if error.to_string().contains("Sigstore trust material is unavailable"))
        );

        let trust = policy_fetcher::verify::trust::load_bundle_verifier(
            None,
            &policy_download_dir.path().join("tuf"),
        )
        .await
        .expect("load public Sigstore trust material");
        let mut downloader = Downloader::new(None, Some(Arc::new(trust)), false);

        let fetched_policies = downloader
            .download_policies(
                &policies,
                policy_download_dir.path().to_str().unwrap(),
                Some(&verification_config),
            )
            .await;

        // There are 2 policies defined, but they both reference the same
        // WebAssembly module. Hence, just one `.wasm` file is going to be
        // be downloaded
        assert_eq!(fetched_policies.len(), 1);

        assert!(fetched_policies[image].is_ok(), "{fetched_policies:?}");
    }

    #[tokio::test]
    async fn http_policies_disabled() {
        let policies_cfg = r#"
    http-policy:
      module: https://127.0.0.1:1/policy.wasm
    "#;
        let policies: HashMap<String, PolicyOrPolicyGroup> =
            serde_yaml::from_str(policies_cfg).expect("Cannot parse policy cfg");
        let policy_download_dir = TempDir::new().expect("Cannot create temp dir");
        let mut downloader = Downloader::new(None, None, false);

        let fetched_policies = downloader
            .download_policies(&policies, policy_download_dir.path(), None)
            .await;

        assert!(matches!(
            fetched_policies.get("https://127.0.0.1:1/policy.wasm"),
            Some(Err(error)) if error.to_string().contains("'http-policy'")
                && error.to_string().contains("--enable-http-policies")
        ));
    }

    #[tokio::test]
    async fn verify_error() {
        let verification_cfg_yml = r#"---
    allOf:
      - kind: githubAction
        owner: kubewarden
       "#;
        let verification_config =
            serde_yaml::from_str::<LatestVerificationConfig>(verification_cfg_yml)
                .expect("Cannot convert verification config");

        let policies_cfg = r#"
    pod-privileged:
      module: registry://ghcr.io/kubewarden/tests/pod-privileged:v0.1.9
    "#;

        let policies: HashMap<String, PolicyOrPolicyGroup> =
            serde_yaml::from_str(policies_cfg).expect("Cannot parse policy cfg");

        let policy_download_dir = TempDir::new().expect("Cannot create temp dir");
        let trust_root =
            policy_fetcher::verify::trust::load_bundle_verifier(None, policy_download_dir.path())
                .await
                .expect("load public trust material");
        let mut downloader = Downloader::new(None, Some(Arc::new(trust_root)), false);

        let fetched_policies = downloader
            .download_policies(
                &policies,
                policy_download_dir.path().to_str().unwrap(),
                Some(&verification_config),
            )
            .await;

        // There are 2 policies defined, but they both reference the same
        // WebAssembly module. Hence, just one `.wasm` file is going to be
        // be downloaded
        assert_eq!(fetched_policies.len(), 1);

        assert!(matches!(
            fetched_policies
                .get("registry://ghcr.io/kubewarden/tests/pod-privileged:v0.1.9")
                .unwrap(),
            Err(error) if error.to_string().contains("Policy 'pod-privileged' cannot be verified: no signatures found for image")
        ));
    }
}
