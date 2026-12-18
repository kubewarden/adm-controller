//! Load Sigstore trust material from a Cosign ClientTrustConfig or public TUF.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use serde::Deserialize;
pub use sigstore_verify::Verifier as BundleVerifier;
use sigstore_verify::trust_root::{TrustedRoot, TufConfig};
use thiserror::Error;

const ROOT_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.trustedroot+json;version=0.1";

#[derive(Debug, Error)]
pub enum TrustError {
    #[error("Cannot read Sigstore trust configuration {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("Cannot parse Sigstore trust configuration {path}: {source}")]
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("Sigstore trust configuration {0} has no trustedRoot field")]
    MissingRoot(PathBuf),
    #[error("Cannot load the trustedRoot from {path}: {source}")]
    ConfiguredRoot {
        path: PathBuf,
        source: sigstore_verify::Error,
    },
    #[error("Cannot refresh the Sigstore trust root with TUF: {0}")]
    Tuf(#[from] sigstore_verify::trust_root::Error),
    #[error("Cannot load the public Sigstore trust root: {0}")]
    PublicRoot(#[source] sigstore_verify::Error),
}

/// A configured trust file takes precedence over public TUF, with no network
/// access or fallback to public trust on errors. Protect the file against
/// unauthorized writes: the file itself specifies the trust anchors.
pub async fn load_bundle_verifier(
    trust_config: Option<&Path>,
    cache_dir: &Path,
) -> Result<BundleVerifier, TrustError> {
    if let Some(path) = trust_config {
        let root = read_trusted_root(path)?;
        let result = TrustedRoot::from_json(&root)
            .map_err(sigstore_verify::Error::from)
            .and_then(build_verifier);
        return result.map_err(|source| TrustError::ConfiguredRoot {
            path: path.to_owned(),
            source,
        });
    }

    let root =
        TrustedRoot::from_tuf(TufConfig::production().with_cache_dir(cache_dir.to_owned())).await?;
    build_verifier(root).map_err(TrustError::PublicRoot)
}

fn build_verifier(root: TrustedRoot) -> sigstore_verify::error::Result<BundleVerifier> {
    if root.media_type != ROOT_MEDIA_TYPE {
        return Err(sigstore_verify::Error::InvalidTrustRoot(format!(
            "unsupported media type: {}",
            root.media_type
        )));
    }
    if root.tlogs.is_empty()
        && root.ctlogs.is_empty()
        && root.certificate_authorities.is_empty()
        && root.timestamp_authorities.is_empty()
    {
        return Err(sigstore_verify::Error::InvalidTrustRoot(
            "no trust material configured".to_owned(),
        ));
    }
    BundleVerifier::new(&root)
}

fn read_trusted_root(path: &Path) -> Result<String, TrustError> {
    #[derive(Deserialize)]
    struct ClientTrustConfig {
        #[serde(rename = "trustedRoot", alias = "trusted_root")]
        trusted_root: Option<serde_json::Value>,
    }

    let json = fs::read(path).map_err(|source| TrustError::Read {
        path: path.to_owned(),
        source,
    })?;
    let config: ClientTrustConfig =
        serde_json::from_slice(&json).map_err(|source| TrustError::Json {
            path: path.to_owned(),
            source,
        })?;
    let root = config
        .trusted_root
        .ok_or_else(|| TrustError::MissingRoot(path.to_owned()))?;
    Ok(root.to_string())
}
