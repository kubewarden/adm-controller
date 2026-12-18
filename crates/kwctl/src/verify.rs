use std::{collections::BTreeMap, sync::Arc};

use anyhow::Result;
use policy_evaluator::policy_fetcher::{
    policy::Policy,
    sources::Sources,
    verify::{Verifier, config::LatestVerificationConfig, trust::BundleVerifier},
};
use tracing::{debug, info};

pub(crate) type VerificationAnnotations = BTreeMap<String, String>;

pub(crate) async fn verify(
    url: &str,
    sources: Option<&Sources>,
    verification_config: &LatestVerificationConfig,
    sigstore_verifier: Option<Arc<BundleVerifier>>,
) -> Result<String> {
    debug!(
        policy = url,
        ?sources,
        ?verification_config,
        "Verifying policy"
    );
    let verifier = Verifier::new(sources.cloned(), sigstore_verifier);
    let verified_manifest_digest = verifier.verify(url, verification_config).await?;

    info!("Policy successfully verified");
    Ok(verified_manifest_digest)
}

pub(crate) async fn verify_local_checksum(
    policy: &Policy,
    sources: Option<&Sources>,
    verified_manifest_digest: &str,
) -> Result<()> {
    let verifier = Verifier::new(sources.cloned(), None);
    verifier
        .verify_local_file_checksum(policy, verified_manifest_digest)
        .await?;

    info!("Local checksum successfully verified");
    Ok(())
}
