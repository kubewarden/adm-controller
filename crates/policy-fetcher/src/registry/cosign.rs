//! Find Cosign signature bundles attached to an OCI image digest.
//!
//! Discovery reads the image's referrers and keeps only layers that contain a
//! Cosign image signature statement. It does not authenticate the statements.

use std::collections::{BTreeMap, HashSet};

use futures::TryStreamExt;
use oci_client::{
    Client, Reference,
    errors::OciDistributionError,
    manifest::{IMAGE_MANIFEST_MEDIA_TYPE, OCI_IMAGE_MEDIA_TYPE, OciDescriptor, OciManifest},
};
use serde::Deserialize;
use sigstore_verify::types::{Bundle, Digest, MediaType, SignatureContent};
use tracing::debug;
use url::Url;

use crate::{
    registry::{
        Registry, build_fully_resolved_reference,
        errors::{RegistryError, RegistryResult},
        try_with_protocols,
    },
    sources::Sources,
};

const COSIGN_SIGNATURE_PREDICATE: &str = "https://sigstore.dev/cosign/sign/v1";
const BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
const OCI_EMPTY_MEDIA_TYPE: &str = "application/vnd.oci.empty.v1+json";
const BUNDLE_PREDICATE_ANNOTATION: &str = "dev.sigstore.bundle.predicateType";
// Limit work and memory used to inspect untrusted registry referrers.
const MAX_REFERRER_DESCRIPTORS: usize = 256;
const MAX_REFERRER_MANIFESTS: usize = 64;
const MAX_BUNDLE_LAYERS: usize = 128;
const MAX_BUNDLES: usize = 64;
const MAX_BUNDLE_BYTES: usize = 1024 * 1024;
const MAX_TOTAL_BUNDLE_BYTES: usize = 4 * 1024 * 1024;

/// The manifest digest and the Cosign image signature bundles discovered for it.
/// No signature or signer identity has been verified.
#[derive(Debug)]
pub struct CosignSignatures {
    pub manifest_digest: String,
    pub bundles: Vec<CosignBundle>,
}

/// A candidate signature bundle and the OCI layer from which it was read.
#[derive(Debug)]
pub struct CosignBundle {
    pub layer: OciDescriptor,
    pub bundle: Bundle,
}

impl Registry {
    /// Discover modern Cosign image signature bundles. This does not verify signatures.
    pub async fn discover_cosign_signatures(
        &self,
        image: &str,
        sources: Option<&Sources>,
    ) -> RegistryResult<CosignSignatures> {
        let reference = build_fully_resolved_reference(image)?;
        let url = Url::parse(&format!("registry://{reference}"))?;
        let auth = Self::auth(reference.registry());
        let default_sources = Sources::default();
        let sources = sources.unwrap_or(&default_sources);

        let (client, digest) = try_with_protocols(&url, sources, |protocol| {
            let reference = &reference;
            let auth = &auth;
            Box::pin(async move {
                let client = Self::client(protocol, sources);
                let digest = client.fetch_manifest_digest(reference, auth).await?;
                Ok((client, digest))
            })
        })
        .await?;
        let manifest_digest = reference.digest().map(str::to_owned).unwrap_or(digest);
        // Keep the same transport and authentication after resolving the tag.
        let pinned = reference_with_digest(&reference, &manifest_digest)?;
        let referrers = client.pull_referrers(&pinned, None).await?;
        let mut seen = HashSet::new();
        let mut bundles = Vec::new();
        let mut total_bundle_bytes = 0;
        let mut referrer_descriptors = 0;
        let mut referrer_manifests = 0;
        let mut bundle_layers = 0;
        let mut seen_referrers = HashSet::new();
        for referrer in referrers.manifests {
            referrer_descriptors += 1;
            if referrer_descriptors > MAX_REFERRER_DESCRIPTORS {
                return Err(discovery_limit_error(
                    "referrer descriptor",
                    MAX_REFERRER_DESCRIPTORS,
                ));
            }
            if !matches!(
                referrer.media_type.as_str(),
                OCI_IMAGE_MEDIA_TYPE | IMAGE_MANIFEST_MEDIA_TYPE
            ) {
                continue;
            }
            if !is_supported_cosign_referrer(
                referrer.artifact_type.as_deref(),
                referrer.annotations.as_ref(),
            ) {
                continue;
            }
            if !seen_referrers.insert(referrer.digest.clone()) {
                continue;
            }
            referrer_manifests += 1;
            if referrer_manifests > MAX_REFERRER_MANIFESTS {
                return Err(discovery_limit_error(
                    "referrer manifest",
                    MAX_REFERRER_MANIFESTS,
                ));
            }
            let artifact = reference_with_digest(&reference, &referrer.digest)?;
            let manifest = match client.pull_manifest(&artifact, &auth).await {
                Ok((manifest, _)) => manifest,
                Err(error) if is_not_found_oci(&error) => {
                    debug!(digest = %referrer.digest, "skipping missing Sigstore referrer");
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            let OciManifest::Image(manifest) = manifest else {
                continue;
            };
            if !is_supported_cosign_referrer(
                manifest.artifact_type.as_deref(),
                manifest.annotations.as_ref(),
            ) {
                continue;
            }
            for layer in manifest.layers {
                if layer.media_type.parse::<MediaType>().is_err()
                    || !seen.insert(layer.digest.clone())
                {
                    continue;
                }
                bundle_layers += 1;
                if bundle_layers > MAX_BUNDLE_LAYERS {
                    return Err(discovery_limit_error("bundle layer", MAX_BUNDLE_LAYERS));
                }
                match read_image_signature_bundle(
                    &client,
                    &artifact,
                    &layer,
                    &mut total_bundle_bytes,
                )
                .await
                {
                    Ok(Some(bundle)) => {
                        if bundles.len() >= MAX_BUNDLES {
                            return Err(discovery_limit_error("bundle", MAX_BUNDLES));
                        }
                        bundles.push(CosignBundle { layer, bundle });
                    }
                    Ok(None) => {}
                    Err(error) if is_not_found(&error) => {
                        debug!(digest = %layer.digest, "skipping missing Sigstore bundle blob");
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(CosignSignatures {
            manifest_digest,
            bundles,
        })
    }
}

fn discovery_limit_error(resource: &'static str, limit: usize) -> RegistryError {
    RegistryError::DiscoveryLimitExceeded { resource, limit }
}

fn is_supported_cosign_referrer(
    artifact_type: Option<&str>,
    annotations: Option<&BTreeMap<String, String>>,
) -> bool {
    artifact_type.is_none_or(|artifact_type| {
        matches!(artifact_type, BUNDLE_MEDIA_TYPE | OCI_EMPTY_MEDIA_TYPE)
    }) && annotations
        .and_then(|annotations| annotations.get(BUNDLE_PREDICATE_ANNOTATION))
        .is_none_or(|predicate| predicate == COSIGN_SIGNATURE_PREDICATE)
}

fn is_not_found_oci(error: &OciDistributionError) -> bool {
    matches!(
        error,
        OciDistributionError::ImageManifestNotFoundError(_)
            | OciDistributionError::RegistryError { code: 404, .. }
            | OciDistributionError::ServerError { code: 404, .. }
    )
}

fn is_not_found(error: &RegistryError) -> bool {
    matches!(error, RegistryError::OCIRegistryError(error) if is_not_found_oci(error))
}

async fn read_image_signature_bundle(
    client: &Client,
    artifact: &Reference,
    layer: &OciDescriptor,
    total_bytes_read: &mut usize,
) -> RegistryResult<Option<Bundle>> {
    // Do not download a bundle that already declares a size over the limit.
    // The registry can still lie, so the stream is checked below as well.
    if usize::try_from(layer.size).map_or(true, |size| size > MAX_BUNDLE_BYTES) {
        debug!(digest = %layer.digest, "skipping oversized Sigstore bundle");
        return Ok(None);
    }
    let mut stream = client.pull_blob_stream(artifact, layer).await?;
    let mut bytes = Vec::new();
    while let Some(chunk) = stream
        .try_next()
        .await
        .map_err(OciDistributionError::from)?
    {
        if chunk.len() > MAX_BUNDLE_BYTES - bytes.len() {
            debug!(digest = %layer.digest, "skipping oversized Sigstore bundle");
            return Ok(None);
        }
        if chunk.len() > MAX_TOTAL_BUNDLE_BYTES - *total_bytes_read {
            return Err(discovery_limit_error(
                "bytes downloaded",
                MAX_TOTAL_BUNDLE_BYTES,
            ));
        }
        *total_bytes_read += chunk.len();
        bytes.extend_from_slice(&chunk);
    }
    let bundle = serde_json::from_slice::<Bundle>(&bytes)
        .ok()
        .filter(|bundle| image_signature_subjects(bundle).is_some());
    if bundle.is_none() {
        debug!(digest = %layer.digest, "layer is not a Cosign image signature");
    }
    Ok(bundle)
}

fn reference_with_digest(reference: &Reference, digest: &str) -> RegistryResult<Reference> {
    build_fully_resolved_reference(&format!(
        "{}/{}@{digest}",
        reference.registry(),
        reference.repository()
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImageSignatureStatement {
    #[serde(rename = "_type")]
    statement_type: String,
    predicate_type: String,
    subject: Vec<ImageSignatureSubject>,
}

#[derive(Deserialize)]
pub(crate) struct ImageSignatureSubject {
    pub(crate) digest: Digest,
    // These claims are only trusted if the corresponding signature verifies.
    #[serde(default)]
    pub(crate) annotations: BTreeMap<String, serde_json::Value>,
}

pub(crate) fn image_signature_subjects(bundle: &Bundle) -> Option<Vec<ImageSignatureSubject>> {
    let SignatureContent::DsseEnvelope(envelope) = &bundle.content else {
        return None;
    };
    let statement: ImageSignatureStatement =
        serde_json::from_slice(envelope.payload.as_bytes()).ok()?;
    (envelope.payload_type == "application/vnd.in-toto+json"
        && statement.statement_type == "https://in-toto.io/Statement/v1"
        && statement.predicate_type == COSIGN_SIGNATURE_PREDICATE)
        .then_some(statement.subject)
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use rstest::rstest;
    use serde_json::{Value, json};

    use super::*;

    #[rstest]
    #[case::wrong_payload_type("application/json", "https://in-toto.io/Statement/v1")]
    #[case::wrong_statement_version(
        "application/vnd.in-toto+json",
        "https://in-toto.io/Statement/v0.1"
    )]
    fn rejects_cosign_predicates_in_unsupported_statements(
        #[case] payload_type: &str,
        #[case] statement_type: &str,
    ) {
        let mut wire: Value = serde_json::from_slice(include_bytes!(
            "../../tests/test_data/sigstore-rust/policy.sigstore.json"
        ))
        .expect("parse fixture JSON");
        let payload = json!({
            "_type": statement_type,
            "predicateType": COSIGN_SIGNATURE_PREDICATE,
            "subject": [],
        });
        wire["dsseEnvelope"]["payloadType"] = json!(payload_type);
        wire["dsseEnvelope"]["payload"] = json!(STANDARD.encode(payload.to_string()));
        let bundle: Bundle = serde_json::from_value(wire).expect("parse the modified bundle");
        assert!(image_signature_subjects(&bundle).is_none());
    }
}
