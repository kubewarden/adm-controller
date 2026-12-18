use std::{collections::BTreeMap, convert::TryFrom, str::FromStr};

use async_trait::async_trait;
use docker_credential::DockerCredential;
use errors::RegistryError;
use futures::future::BoxFuture;
use lazy_static::lazy_static;
use oci_client::{
    Reference,
    client::{
        Certificate as OciCertificate, CertificateEncoding, Client, ClientConfig,
        ClientProtocol as OciClientProtocol, Config, ImageLayer,
    },
    errors::{DigestError, OciDistributionError},
    manifest,
    secrets::RegistryAuth,
};
use regex::Regex;
use sha2::{Digest, Sha256, Sha512};
use tracing::{debug, info, warn};
use url::Url;

use crate::{
    fetcher::{ClientProtocol, PolicyFetcher, TlsVerificationMode},
    registry::errors::RegistryResult,
    sources::{Certificate, SourceError, SourceResult, Sources},
};

pub(crate) mod cosign;
pub mod errors;

pub use cosign::{CosignBundle, CosignSignatures};

lazy_static! {
    static ref SHA256_DIGEST_RE: Regex = Regex::new(r"[A-Fa-f0-9]{64}").unwrap();
    static ref SHA512_DIGEST_RE: Regex = Regex::new(r"[A-Fa-f0-9]{128}").unwrap();
}

// Struct used to reference a WASM module that is hosted on an OCI registry
#[derive(Default)]
pub struct Registry {}

impl From<&Certificate> for OciCertificate {
    fn from(certificate: &Certificate) -> OciCertificate {
        match certificate {
            Certificate::Der(certificate) => OciCertificate {
                encoding: CertificateEncoding::Der,
                data: certificate.clone(),
            },
            Certificate::Pem(certificate) => OciCertificate {
                encoding: CertificateEncoding::Pem,
                data: certificate.clone(),
            },
        }
    }
}

impl From<ClientProtocol> for OciClientProtocol {
    fn from(client_protocol: ClientProtocol) -> OciClientProtocol {
        match client_protocol {
            ClientProtocol::Http => OciClientProtocol::Http,
            ClientProtocol::Https(_) => OciClientProtocol::Https,
        }
    }
}

impl From<ClientProtocol> for ClientConfig {
    fn from(client_protocol: ClientProtocol) -> ClientConfig {
        client_config(client_protocol, &Sources::default())
    }
}

/// Build an OCI [`ClientConfig`] from a [`ClientProtocol`] and proxy/TLS
/// settings derived from `sources`.
pub(crate) fn client_config(client_protocol: ClientProtocol, sources: &Sources) -> ClientConfig {
    let proxy = sources.proxies();
    if proxy.http_proxy.is_some() || proxy.https_proxy.is_some() {
        debug!(
            http_proxy = ?proxy.http_proxy,
            https_proxy = ?proxy.https_proxy,
            no_proxy = ?proxy.no_proxy,
            "Proxy configuration loaded"
        );
    }

    match client_protocol {
        ClientProtocol::Http => ClientConfig {
            protocol: client_protocol.into(),
            http_proxy: proxy.http_proxy,
            https_proxy: proxy.https_proxy,
            no_proxy: proxy.no_proxy,
            ..Default::default()
        },
        ClientProtocol::Https(ref tls_fetch_mode) => {
            let mut client_config = ClientConfig {
                protocol: client_protocol.clone().into(),
                http_proxy: proxy.http_proxy,
                https_proxy: proxy.https_proxy,
                no_proxy: proxy.no_proxy,
                ..Default::default()
            };

            match tls_fetch_mode {
                TlsVerificationMode::SystemCa => {}
                TlsVerificationMode::CustomCaCertificates(certificates) => {
                    client_config.extra_root_certificates =
                        certificates.iter().map(OciCertificate::from).collect();
                }
                TlsVerificationMode::NoTlsVerification => {
                    client_config.accept_invalid_certificates = true;
                }
            };

            client_config
        }
    }
}

/// Perform the given operation using different protocols. This is done because we want to use
/// following behavior:
/// - Try with HTTPS, using either the system CA certificates or the custom ones provided by the user
/// - If the connection fails, check if the destination was marked as insecure. If that's the case,
///   try again, this time disabling TLS verification
/// - If the connection still fails, try one last time, this time using HTTP instead of HTTPS
async fn try_with_protocols<'a, F, T>(
    url: &'a Url,
    sources: &'a Sources,
    operation: F,
) -> RegistryResult<T>
where
    F: Fn(ClientProtocol) -> BoxFuture<'a, RegistryResult<T>>,
{
    let client_protocol = crate::client_protocol(url, sources)?;
    match operation(client_protocol.clone()).await {
        Ok(result) => return Ok(result),
        Err(err) => {
            if !sources.is_insecure_source(&crate::host_and_port(url)?) {
                return Err(err);
            }
            info!(%err, %client_protocol, insecure_source = true, "operation failed");
        }
    }

    // try again, this time disabling TLS verification because this source is marked as insecure
    let client_protocol = ClientProtocol::Https(TlsVerificationMode::NoTlsVerification);
    match operation(client_protocol.clone()).await {
        Ok(result) => return Ok(result),
        Err(err) => {
            info!(%err, %client_protocol, insecure_source = true, "operation failed");
        }
    }

    // try one last time, this time using HTTP instead of HTTPS. That because this source is marked as insecure
    let client_protocol = ClientProtocol::Http;
    operation(client_protocol).await
}

impl Registry {
    pub fn new() -> Registry {
        Registry {}
    }

    fn client(client_protocol: ClientProtocol, sources: &Sources) -> Client {
        Client::new(client_config(client_protocol, sources))
    }

    pub fn auth(registry: &str) -> RegistryAuth {
        match docker_credential::get_credential(registry) {
            Ok(credential) => match credential {
                DockerCredential::IdentityToken(_) => {
                    warn!(%registry, "IdentityToken credential not supported. Using anonymous instead");
                    RegistryAuth::Anonymous
                }
                DockerCredential::UsernamePassword(user_name, password) => {
                    RegistryAuth::Basic(user_name, password)
                }
            },
            Err(error) => {
                debug!(
                    ?error,
                    %registry,
                    "Couldn't fetch credentials. Using anonymous instead"
                );
                RegistryAuth::Anonymous
            }
        }
    }

    /// Fetch the manifest of the OCI object referenced by the given url.
    pub async fn manifest(
        &self,
        url: &str,
        sources: Option<&Sources>,
    ) -> RegistryResult<oci_client::manifest::OciManifest> {
        // Start by building the Reference, this will expand the input url to
        // ensure it contains also the registry. Example: `busybox` ->
        // `docker.io/library/busybox:latest`
        let reference = build_fully_resolved_reference(url)?;
        let url: Url = Url::parse(format!("registry://{reference}").as_str())?;
        let registry_auth = Registry::auth(reference.registry());
        let sources: Sources = sources.cloned().unwrap_or_default();

        let (oci_manifest, _) = try_with_protocols(&url, &sources, |client_protocol| {
            let sources_clone = sources.clone();
            Box::pin({
                let reference = reference.clone();
                let registry_auth = registry_auth.clone();
                async move {
                    let res = Registry::client(client_protocol, &sources_clone)
                        .pull_manifest(&reference, &registry_auth)
                        .await?;
                    Ok(res)
                }
            })
        })
        .await?;

        Ok(oci_manifest)
    }

    /// Fetch the manifest's digest of the OCI object referenced by the given url.
    pub async fn manifest_digest(
        &self,
        url: &str,
        sources: Option<&Sources>,
    ) -> RegistryResult<String> {
        // Start by building the Reference, this will expand the input url to
        // ensure it contains also the registry. Example: `busybox` ->
        // `docker.io/library/busybox:latest`
        let reference = build_fully_resolved_reference(url)?;
        let url: Url = Url::parse(format!("registry://{reference}").as_str())?;
        let registry_auth = Registry::auth(reference.registry());
        let sources: Sources = sources.cloned().unwrap_or_default();

        let digest = try_with_protocols(&url, &sources, |client_protocol| {
            let sources_clone = sources.clone();
            Box::pin({
                let reference = reference.clone();
                let registry_auth = registry_auth.clone();
                async move {
                    let res = Registry::client(client_protocol, &sources_clone)
                        .fetch_manifest_digest(&reference, &registry_auth)
                        .await?;
                    Ok(res)
                }
            })
        })
        .await?;

        Ok(digest)
    }

    /// Push the policy to the OCI registry specified by `url`.
    ///
    /// Returns the immutable reference to the policy (i.e.
    /// `ghcr.io/kubewarden/secure-policy@sha256:72b4569c3daee67abeaa64192fb53895d0edb2d44fa6e1d9d4c5d3f8ece09f6e`)
    pub async fn push(
        &self,
        policy: &[u8],
        destination: &str,
        sources: Option<&Sources>,
        annotations: Option<BTreeMap<String, String>>,
    ) -> RegistryResult<String> {
        let url = Url::parse(destination)
            .map_err(|_| crate::errors::InvalidURLError(destination.to_owned()))?;
        let sources: Sources = sources.cloned().unwrap_or_default();
        let destination = destination
            .strip_prefix("registry://")
            .ok_or_else(|| RegistryError::InvalidDestinationError)?;

        let manifest_digest = try_with_protocols(&url.clone(), &sources, |client_protocol| {
            let sources_clone = sources.clone();
            Box::pin({
                let url = url.clone();
                let annotations = annotations.clone();
                async move {
                    let res = self
                        .do_push(
                            policy,
                            &url,
                            annotations.as_ref(),
                            client_protocol.clone(),
                            &sources_clone,
                        )
                        .await?;
                    Ok(res)
                }
            })
        })
        .await?;
        build_immutable_ref(destination, &manifest_digest)
    }

    async fn do_push(
        &self,
        policy: &[u8],
        url: &Url,
        annotations: Option<&BTreeMap<String, String>>,
        client_protocol: ClientProtocol,
        sources: &Sources,
    ) -> RegistryResult<String> {
        debug!(client_protocol = ?client_protocol, "pushing policy");
        let reference =
            Reference::from_str(url.as_ref().strip_prefix("registry://").unwrap_or_default())?;

        let registry_auth = Registry::auth(reference.registry());

        let layers = vec![ImageLayer::new(
            policy.to_vec(),
            manifest::WASM_LAYER_MEDIA_TYPE.to_string(),
            None,
        )];

        let config = Config {
            data: b"{}"[..].into(),
            media_type: manifest::WASM_CONFIG_MEDIA_TYPE.to_string(),
            annotations: None,
        };

        let image_manifest =
            manifest::OciImageManifest::build(&layers, &config, annotations.cloned());

        let client = Registry::client(client_protocol, sources);
        let error = match client
            .push(
                &reference,
                &layers,
                config,
                &registry_auth,
                Some(image_manifest),
            )
            .await
        {
            Ok(response) => return Ok(response.manifest_digest),
            Err(error) => error,
        };

        // oci-client 0.19 treats a SHA-512 response as a digest mismatch,
        // even for an @sha512 destination. Allow the registry to use a
        // different algorithm only if the stored bytes match both the SHA-256
        // that Client::push computed locally and the SHA-512 from the registry.
        if let OciDistributionError::DigestError(DigestError::VerificationError {
            expected,
            actual,
        }) = &error
            && actual.strip_prefix("sha512:").is_some_and(|digest| {
                digest.len() == 128 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
            && reference.digest().is_none_or(|digest| digest == actual)
        {
            let pinned = reference.clone_with_digest(actual.clone());
            match client
                .pull_manifest_raw(&pinned, &registry_auth, &[manifest::OCI_IMAGE_MEDIA_TYPE])
                .await
            {
                Ok((body, _))
                    if *expected == format!("sha256:{}", hex::encode(Sha256::digest(&body)))
                        && *actual == format!("sha512:{}", hex::encode(Sha512::digest(&body))) =>
                {
                    return Ok(actual.clone());
                }
                Ok(_) => debug!(digest = %actual, "stored manifest does not match the push"),
                Err(error) => {
                    debug!(digest = %actual, %error, "cannot confirm the stored manifest")
                }
            }
        }

        Err(error.into())
    }

    /// Fetch the manifest, its digest and container image configuration of the OCI object referenced by the given url.
    pub async fn manifest_and_config(
        &self,
        url: &str,
        sources: Option<&Sources>,
    ) -> RegistryResult<(
        oci_client::manifest::OciImageManifest,
        String,
        serde_json::Value,
    )> {
        let reference = build_fully_resolved_reference(url)?;
        let url: Url = Url::parse(format!("registry://{reference}").as_str())?;
        let registry_auth = Registry::auth(reference.registry());
        let sources: Sources = sources.cloned().unwrap_or_default();

        let (manifest, digest, config) = try_with_protocols(&url, &sources, |client_protocol| {
            let sources_clone = sources.clone();
            Box::pin({
                let reference = reference.clone();
                let registry_auth = registry_auth.clone();
                async move {
                    let res = Registry::client(client_protocol, &sources_clone)
                        .pull_manifest_and_config(&reference, &registry_auth)
                        .await?;
                    Ok(res)
                }
            })
        })
        .await?;

        let config_json = serde_json::from_str(&config)?;

        Ok((manifest, digest, config_json))
    }
}

pub(crate) fn build_fully_resolved_reference(url: &str) -> RegistryResult<Reference> {
    let image = url.trim_prefix("registry://");
    Ok(Reference::try_from(image)?)
}

#[async_trait]
impl PolicyFetcher for Registry {
    async fn fetch(
        &self,
        url: &Url,
        client_protocol: ClientProtocol,
        sources: &Sources,
    ) -> SourceResult<Vec<u8>> {
        let reference =
            Reference::from_str(url.as_ref().strip_prefix("registry://").unwrap_or_default())?;
        debug!(image=?reference, ?client_protocol, "fetching policy");

        let image_content = Registry::client(client_protocol, sources)
            .pull(
                &reference,
                &Registry::auth(&crate::host_and_port(url)?),
                vec![manifest::WASM_LAYER_MEDIA_TYPE],
            )
            .await?
            .layers
            .into_iter()
            .next()
            .map(|layer| layer.data);

        match image_content {
            Some(image_content) => Ok(image_content.into()),
            None => Err(SourceError::EmptyLayersError(url.to_string())),
        }
    }
}

/// Builds an immutable OCI reference for the given image
///
/// * `image ref`: the mutable image reference. For example: `ghcr.io/kubewarden/secure-policy:latest`
/// * `manifest_digest`: the digest of the pushed manifest, in `algorithm:checksum` form.
fn build_immutable_ref(image_ref: &str, manifest_digest: &str) -> RegistryResult<String> {
    let (algorithm, checksum) = manifest_digest.split_once(':').ok_or_else(|| {
        RegistryError::BuildImmutableReferenceError(format!("Invalid digest: {manifest_digest}"))
    })?;

    let digest_valid = match algorithm {
        "sha256" => Ok(SHA256_DIGEST_RE.is_match(checksum)),
        "sha512" => Ok(SHA512_DIGEST_RE.is_match(checksum)),
        unknown => Err(RegistryError::BuildImmutableReferenceError(format!(
            "unknown algorithm '{unknown}' for manifest {manifest_digest}"
        ))),
    }?;

    if !digest_valid {
        return Err(RegistryError::BuildImmutableReferenceError(format!(
            "The digest of the returned manifest is not valid: {manifest_digest}"
        )));
    }

    let oci_reference = oci_client::Reference::try_from(image_ref)?;
    let mut image_immutable_ref = if oci_reference.registry() == "" {
        oci_reference.repository().to_string()
    } else {
        format!(
            "{}/{}",
            oci_reference.registry(),
            oci_reference.repository()
        )
    };
    image_immutable_ref.push('@');
    image_immutable_ref.push_str(manifest_digest);

    Ok(image_immutable_ref)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest(
        input,
        registry,
        repository,
        tag,
        digest,
        case(
            "registry://containers.local.lan/kubewarden/psp-apparmor:v0.1.0",
            "containers.local.lan",
            "kubewarden/psp-apparmor",
            Some("v0.1.0"),
            None
        ),
        // same as before, but without the registry:// protocol
        case(
            "containers.local.lan/kubewarden/psp-apparmor:v0.1.0",
            "containers.local.lan",
            "kubewarden/psp-apparmor",
            Some("v0.1.0"),
            None
        ),
        // ensure latest is added
        case(
            "containers.local.lan/kubewarden/psp-apparmor",
            "containers.local.lan",
            "kubewarden/psp-apparmor",
            Some("latest"),
            None
        ),
        case(
            "localhost:5000/psp-apparmor",
            "localhost:5000",
            "psp-apparmor",
            Some("latest"),
            None
        ),
        // docker hub is a special place...
        case(
            "busybox",
            "docker.io",
            "library/busybox",
            Some("latest"),
            None
        ),
        case(
            "opensuse/leap:15.3",
            "docker.io",
            "opensuse/leap",
            Some("15.3"),
            None
        ),
        case(
            "registry://busybox",
            "docker.io",
            "library/busybox",
            Some("latest"),
            None
        )
    )]
    fn test_reference_from_url(
        input: &str,
        registry: &str,
        repository: &str,
        tag: Option<&str>,
        digest: Option<&str>,
    ) {
        let reference = build_fully_resolved_reference(input).expect("could not parse reference");
        assert_eq!(registry, reference.registry(), "input was: {input}");
        assert_eq!(repository, reference.repository(), "input was: {input}");
        assert_eq!(tag, reference.tag(), "input was: {input}");
        assert_eq!(digest, reference.digest(), "input was: {input}");
    }

    #[rstest(
        image_ref,
        manifest_digest,
        immutable_ref,
        case(
            "ghcr.io/kubewarden/secure-policy:latest",
            "sha256:72b4569c3daee67abeaa64192fb53895d0edb2d44fa6e1d9d4c5d3f8ece09f6e",
            Ok(String::from("ghcr.io/kubewarden/secure-policy@sha256:72b4569c3daee67abeaa64192fb53895d0edb2d44fa6e1d9d4c5d3f8ece09f6e")),
        ),
        case(
            "ghcr.io/kubewarden/secure-policy:latest",
            "sha512:76ffb94a4cfdc6663b8a268d0c50685e1d2c87477b20f4b31fdff3f990af117b0943d16d0b6e2c197e8e3732876d317ef8bdfa1f82afdcd8ad0a1f62ba53653a",
            Ok(String::from("ghcr.io/kubewarden/secure-policy@sha512:76ffb94a4cfdc6663b8a268d0c50685e1d2c87477b20f4b31fdff3f990af117b0943d16d0b6e2c197e8e3732876d317ef8bdfa1f82afdcd8ad0a1f62ba53653a")),
        ),
        //// Error because invalid digest
        case::invalid_digest(
            "ghcr.io/kubewarden/secure-policy:latest",
            "sha256:XYZ4569c3daee67abeaa64192fb53895d0edb2d44fa6e1d9d4c5d3f8ece09f6e",
            Err(RegistryError::BuildImmutableReferenceError("The digest of the returned manifest is not valid: sha256:XYZ4569c3daee67abeaa64192fb53895d0edb2d44fa6e1d9d4c5d3f8ece09f6e".to_owned())),
        ),
        //// Error because of shorter digest
        case::shorter_digest(
            "ghcr.io/kubewarden/secure-policy:latest",
            "sha256:72b4569c",
            Err(RegistryError::BuildImmutableReferenceError("The digest of the returned manifest is not valid: sha256:72b4569c".to_owned())),
        ),
        //// Error because unknown algorithm
        case::unknown_algorithm(
            "ghcr.io/kubewarden/secure-policy:latest",
            "sha384:72b4569c3daee67abeaa64192fb53895d0edb2d44fa6e1d9d4c5d3f8ece09f6e",
            Err(RegistryError::BuildImmutableReferenceError("unknown algorithm 'sha384' for manifest sha384:72b4569c3daee67abeaa64192fb53895d0edb2d44fa6e1d9d4c5d3f8ece09f6e".to_owned())),
        ),
        case::missing_algorithm(
            "ghcr.io/kubewarden/secure-policy:latest",
            "72b4569c3daee67abeaa64192fb53895d0edb2d44fa6e1d9d4c5d3f8ece09f6e",
            Err(RegistryError::BuildImmutableReferenceError("Invalid digest: 72b4569c3daee67abeaa64192fb53895d0edb2d44fa6e1d9d4c5d3f8ece09f6e".to_owned())),
        )
    )]
    fn test_build_immutable_ref(
        image_ref: &str,
        manifest_digest: &str,
        immutable_ref: RegistryResult<String>,
    ) {
        let actual = build_immutable_ref(image_ref, manifest_digest);
        match immutable_ref {
            Ok(r) => assert_eq!(r, actual.unwrap()),
            Err(RegistryError::BuildImmutableReferenceError(msg)) => {
                assert!(matches!(
                    actual,
                    Err(RegistryError::BuildImmutableReferenceError(..))
                ));
                assert_eq!(msg, actual.unwrap_err().to_string());
            }
            Err(err) => panic!("unknown error: {err:?}"),
        }
    }

    #[test]
    fn test_client_config_proxy_fields_propagated_to_oci_client() {
        let sources = Sources {
            proxies: Some(crate::proxy::ProxyConfig {
                http_proxy: Some("http://http-proxy:3128".to_string()),
                https_proxy: Some("http://https-proxy:3128".to_string()),
                no_proxy: Some("internal.corp".to_string()),
            }),
            ..Default::default()
        };

        let cfg = client_config(ClientProtocol::Http, &sources);
        assert_eq!(cfg.http_proxy.as_deref(), Some("http://http-proxy:3128"));
        assert_eq!(cfg.https_proxy.as_deref(), Some("http://https-proxy:3128"));
        assert_eq!(cfg.no_proxy.as_deref(), Some("internal.corp"));

        let cfg = client_config(
            ClientProtocol::Https(TlsVerificationMode::SystemCa),
            &sources,
        );
        assert_eq!(cfg.http_proxy.as_deref(), Some("http://http-proxy:3128"));
        assert_eq!(cfg.https_proxy.as_deref(), Some("http://https-proxy:3128"));
        assert_eq!(cfg.no_proxy.as_deref(), Some("internal.corp"));
    }

    #[test]
    fn test_client_config_no_proxy_when_sources_empty() {
        let sources = Sources::default();
        // Ensure no proxy leaks in from the environment
        temp_env::with_vars_unset(["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"], || {
            let cfg = client_config(ClientProtocol::Http, &sources);
            assert!(cfg.http_proxy.is_none());
            assert!(cfg.https_proxy.is_none());
            assert!(cfg.no_proxy.is_none());
        });
    }
}
