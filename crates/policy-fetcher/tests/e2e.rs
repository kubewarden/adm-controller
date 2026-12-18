// The test is disabled on macOS because the GitHub Actions runner image
// does not have the docker installed to run the test.
// We encapsulate the test inside the e2e module to avoid warnings when building
// the tests on macOS.
#[cfg(not(target_os = "macos"))]
mod e2e {
    use std::{
        collections::{BTreeMap, HashMap, HashSet},
        fs, path,
    };

    use base64::prelude::{BASE64_STANDARD_NO_PAD, Engine as _};
    use oci_client::{
        Client, Reference,
        client::{ClientConfig, ClientProtocol, Config, ImageData, ImageLayer},
        manifest::{
            self, ImageIndexEntry, OciDescriptor, OciImageIndex, OciImageManifest, OciManifest,
        },
        secrets::RegistryAuth,
    };
    use policy_fetcher::{
        registry::Registry,
        sources::{Certificate, SourceAuthorities, Sources},
    };
    use rcgen::{CertifiedKey, generate_simple_self_signed};
    use tempfile::TempDir;
    use testcontainers::{
        ContainerRequest, GenericImage, ImageExt,
        core::{Mount, WaitFor},
        runners::AsyncRunner,
    };

    const REGISTRY_USER: &str = "user";
    const REGISTRY_PASSWORD: &str = "password";
    const REGISTRY_CREDENTIALS_BCRYPT: &str =
        "user:$2y$05$WRQnMYgFDnzA/wViFUOw6uNgJpjaYemWXRD2pQTrBgfU4abxv1KdO";
    const POLICY_IMAGE_TAG: &str = "ghcr.io/kubewarden/tests/pod-privileged:v0.2.5";
    const REGISTRY_PORT: u16 = 5000;
    const BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

    #[derive(Default)]
    struct RegistryConfiguration {
        enable_auth: bool,
        enable_tls: bool,
    }

    struct RegistryDetails {
        container_request: ContainerRequest<GenericImage>,
        config_dir: Option<TempDir>,
        certificate: Option<Vec<u8>>,
    }

    fn setup_registry_image(config: RegistryConfiguration) -> RegistryDetails {
        let mut env_vars = HashMap::new();

        let config_dir = if config.enable_tls || config.enable_auth {
            Some(TempDir::new().expect("cannot create temp dir"))
        } else {
            None
        };

        // create the directory, regardless of the auth configuration
        if config.enable_auth {
            let auth_dir = config_dir.as_ref().unwrap();
            let htpasswd_path = path::Path::join(auth_dir.path(), "htpasswd");
            fs::write(htpasswd_path, REGISTRY_CREDENTIALS_BCRYPT)
                .expect("cannot write htpasswd file");

            env_vars.insert("REGISTRY_AUTH", "htpasswd");
            env_vars.insert("REGISTRY_AUTH_HTPASSWD_REALM", "Registry Realm");
            env_vars.insert("REGISTRY_AUTH_HTPASSWD_PATH", "/config/htpasswd");
        };

        let certificate = if config.enable_tls {
            let config_dir = config_dir.as_ref().unwrap();
            let subject_alt_names = vec!["localhost".to_string()];

            let CertifiedKey { cert, signing_key } =
                generate_simple_self_signed(subject_alt_names).unwrap();

            fs::write(
                config_dir.path().join("key.pem"),
                signing_key.serialize_pem(),
            )
            .expect("cannot write key.pem");
            fs::write(config_dir.path().join("cert.pem"), cert.pem())
                .expect("cannot write cert.pem");

            env_vars.insert("REGISTRY_HTTP_TLS_CERTIFICATE", "/config/cert.pem");
            env_vars.insert("REGISTRY_HTTP_TLS_KEY", "/config/key.pem");

            Some(cert.pem().as_bytes().to_vec())
        } else {
            None
        };

        let mut container_request = GenericImage::new("docker.io/library/registry", "2")
            .with_wait_for(WaitFor::message_on_stderr("listening on "))
            .with_env_var("REGISTRY_LOG_LEVEL", "debug");

        if let Some(config_dir) = &config_dir {
            let mount =
                Mount::bind_mount(config_dir.path().to_string_lossy().to_string(), "/config");
            container_request = container_request.with_mount(mount);
        }

        for (key, value) in env_vars {
            container_request = container_request.with_env_var(key, value);
        }

        RegistryDetails {
            container_request,
            config_dir,
            certificate,
        }
    }

    async fn pull_image_from_internet(client: Client) -> ImageData {
        // pulling policy image.
        let image: Reference = POLICY_IMAGE_TAG.parse().unwrap();
        let anonymous_auth = &RegistryAuth::Anonymous;

        client
            .pull(
                &image,
                anonymous_auth,
                vec![manifest::WASM_LAYER_MEDIA_TYPE],
            )
            .await
            .expect("failed to pull manifest")
    }

    async fn push_image_to_test_registry(client: Client, port: u16, image: ImageData) -> Reference {
        let push_image: Reference = format!("localhost:{}/test-policy:v1", port)
            .parse()
            .unwrap();
        let registry_auth =
            &RegistryAuth::Basic(REGISTRY_USER.to_string(), REGISTRY_PASSWORD.to_string());
        client
            .push(
                &push_image,
                &image.layers,
                image.config.clone(),
                registry_auth,
                image.manifest.clone(),
            )
            .await
            .expect("failed to push image");
        push_image
    }

    async fn push_signature_bundle(
        client: &Client,
        port: u16,
        image: &Reference,
        auth: &RegistryAuth,
    ) {
        let (image_manifest, image_digest) = client
            .pull_manifest_raw(image, auth, &[manifest::OCI_IMAGE_MEDIA_TYPE])
            .await
            .expect("fetch the image manifest");
        let subject = OciDescriptor {
            media_type: manifest::OCI_IMAGE_MEDIA_TYPE.to_owned(),
            digest: image_digest.clone(),
            size: image_manifest.len() as i64,
            ..Default::default()
        };
        let bundle = include_bytes!("test_data/sigstore-rust/policy.sigstore.json").to_vec();
        let layer = ImageLayer::new(bundle, BUNDLE_MEDIA_TYPE.to_owned(), None);
        let layers = [layer];
        let config = Config {
            data: b"{}".to_vec().into(),
            media_type: "application/vnd.oci.empty.v1+json".to_owned(),
            annotations: None,
        };
        let mut signature_manifest = OciImageManifest::build(&layers, &config, None);
        signature_manifest.subject = Some(subject);
        signature_manifest.artifact_type = Some(BUNDLE_MEDIA_TYPE.to_owned());
        signature_manifest.annotations = Some(BTreeMap::from([
            (
                "dev.sigstore.bundle.content".to_owned(),
                "dsse-envelope".to_owned(),
            ),
            (
                "dev.sigstore.bundle.predicateType".to_owned(),
                "https://sigstore.dev/cosign/sign/v1".to_owned(),
            ),
        ]));
        let artifact: Reference = format!("localhost:{port}/test-policy:signature")
            .parse()
            .expect("parse signature reference");
        let pushed = client
            .push(&artifact, &layers, config, auth, Some(signature_manifest))
            .await
            .expect("push signature bundle");
        let (artifact_manifest, _) = client
            .pull_manifest_raw(&artifact, auth, &[manifest::OCI_IMAGE_MEDIA_TYPE])
            .await
            .expect("fetch the signature manifest");
        let index = OciImageIndex {
            schema_version: 2,
            media_type: Some(manifest::OCI_IMAGE_INDEX_MEDIA_TYPE.to_owned()),
            manifests: vec![ImageIndexEntry {
                media_type: manifest::OCI_IMAGE_MEDIA_TYPE.to_owned(),
                digest: pushed.manifest_digest,
                size: artifact_manifest.len() as i64,
                platform: None,
                annotations: None,
                artifact_type: Some(BUNDLE_MEDIA_TYPE.to_owned()),
            }],
            artifact_type: None,
            annotations: None,
        };
        let fallback_tag = image_digest.replace(':', "-");
        let referrers: Reference =
            format!("{}/{}:{fallback_tag}", image.registry(), image.repository())
                .parse()
                .expect("parse referrers tag");
        client
            .push_manifest(&referrers, &OciManifest::ImageIndex(index))
            .await
            .expect("push referrers index");
    }

    async fn push_container_image(port: u16) -> Reference {
        let client = Client::new(oci_client::client::ClientConfig {
            protocol: oci_client::client::ClientProtocol::HttpsExcept(vec![format!(
                "localhost:{}",
                port
            )]),
            ..Default::default()
        });
        let image = pull_image_from_internet(client.clone()).await;
        push_image_to_test_registry(client, port, image).await
    }

    /// Creates the docker config.json file with the credentials to be
    /// used to pull the image from the registry
    fn create_docker_config_file(auth_dir: &TempDir, port: u16) {
        let auth_string =
            BASE64_STANDARD_NO_PAD.encode(format!("{}:{}", REGISTRY_USER, REGISTRY_PASSWORD));
        let docker_auth_config = format!(
            r#"
    {{
        "auths": {{
            "localhost:{}": {{
                "auth": "{}"
            }}
        }}
    }}"#,
            port, auth_string,
        )
        .to_owned();
        let docker_config_path = path::Path::join(auth_dir.path(), "config.json");
        fs::write(docker_config_path, docker_auth_config).expect("cannot write docker config file");

        // test should not be run with custom docker config
        // because if this test fails, the docker config will be
        // used by other tests and they will fail too
        if std::env::var("DOCKER_CONFIG").is_ok() {
            panic!("DOCKER_CONFIG is already set");
        }

        // add the DOCKER_CONFIG environment variable to the client
        // so it knows where to find the credentials
        unsafe {
            std::env::set_var("DOCKER_CONFIG", auth_dir.path());
        }
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn test_discover_cosign_signatures_from_registry_with_authentication() {
        let registry_details = setup_registry_image(RegistryConfiguration {
            enable_auth: true,
            enable_tls: false,
        });
        let container = registry_details
            .container_request
            .start()
            .await
            .expect("failed to start registry container");
        let auth_dir = registry_details.config_dir.expect("auth dir not found");

        let port = container
            .get_host_port_ipv4(REGISTRY_PORT)
            .await
            .expect("failed to get port");
        let push_image = push_container_image(port).await;
        let client = Client::new(ClientConfig {
            protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{port}")]),
            ..Default::default()
        });
        let auth = RegistryAuth::Basic(REGISTRY_USER.to_owned(), REGISTRY_PASSWORD.to_owned());
        push_signature_bundle(&client, port, &push_image, &auth).await;
        create_docker_config_file(&auth_dir, port);
        let sources = Sources {
            insecure_sources: HashSet::from([format!("localhost:{port}")]),
            ..Sources::default()
        };
        let result = Registry::new()
            .discover_cosign_signatures(&push_image.whole(), Some(&sources))
            .await;

        unsafe {
            std::env::remove_var("DOCKER_CONFIG");
        }
        let signatures = result.expect("discover referrers using the registry credentials");
        assert!(signatures.manifest_digest.starts_with("sha256:"));
        assert_eq!(signatures.bundles.len(), 1);
    }

    #[tokio::test]
    async fn test_fetch_image_config() {
        let url = "ghcr.io/kubewarden/tests/policy-server:v1.13.0";
        let expected_config = serde_json::json!({
    "User": "65533:65533",
    "ExposedPorts": {
      "3000/tcp": {}
    },
    "Env": [
      "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    ],
    "Entrypoint": [
      "/policy-server"
    ],
    "WorkingDir": "/"});
        let registry = Registry::new();
        let (manifest, _digest, config) = registry.manifest_and_config(url, None).await.unwrap();
        assert_eq!(config.get("config").unwrap(), &expected_config);
        assert_eq!(
            manifest.media_type.unwrap(),
            "application/vnd.docker.distribution.manifest.v2+json"
        );
        assert_eq!(manifest.schema_version, 2);
        assert_eq!(
            manifest.config.digest,
            "sha256:bc3511804cb29da6333f0187a333eba13a43a3a0a1737e9b50227a5cf057af74"
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn test_operations_against_http_registry() {
        use std::collections::HashSet;

        let registry_details = setup_registry_image(RegistryConfiguration {
            enable_auth: false,
            enable_tls: false,
        });
        let container = registry_details
            .container_request
            .start()
            .await
            .expect("failed to start registry container");

        let registry_fqdn = format!(
            "localhost:{}",
            container.get_host_port_ipv4(REGISTRY_PORT).await.unwrap()
        );
        let destination = format!("registry://{}/test-policy:v1", registry_fqdn,);

        let policy = b"\xCA\xFE";
        let registry = Registry::new();

        // By default we enforce https
        let sources = Sources::default();

        let result = registry
            .push(policy, &destination, Some(&sources), None)
            .await;
        assert!(result.is_err());

        // configure the registry to be insecure
        let sources = Sources {
            insecure_sources: HashSet::from([registry_fqdn]),
            ..Default::default()
        };

        push_to_registry_and_perform_common_operations(policy, &registry, &destination, &sources)
            .await;
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn test_operations_against_https_registry() {
        let registry_details = setup_registry_image(RegistryConfiguration {
            enable_auth: false,
            enable_tls: true,
        });
        let container = registry_details
            .container_request
            .start()
            .await
            .expect("failed to start registry container");

        let registry_fqdn = format!(
            "localhost:{}",
            container.get_host_port_ipv4(REGISTRY_PORT).await.unwrap()
        );
        let destination = format!("registry://{}/test-policy:v1", registry_fqdn,);

        // registry is using self-signed certificate, pushing without having trusted the CA
        // should fail
        let policy = b"\xCA\xFE";

        let registry = Registry::new();
        let sources = Sources::default();

        let result = registry
            .push(policy, &destination, Some(&sources), None)
            .await;

        assert!(result.is_err());

        // add the self-signed certificate to the trusted certificates
        let source_authorities = SourceAuthorities(
            [(
                registry_fqdn.clone(),
                vec![Certificate::Pem(
                    registry_details.certificate.as_ref().unwrap().clone(),
                )],
            )]
            .iter()
            .cloned()
            .collect(),
        );
        let sources = Sources {
            source_authorities,
            ..Default::default()
        };

        push_to_registry_and_perform_common_operations(policy, &registry, &destination, &sources)
            .await;

        // Signature discovery must use the same registry CA configuration.
        assert!(
            registry
                .discover_cosign_signatures(&destination, None)
                .await
                .is_err()
        );
        let discovered = registry
            .discover_cosign_signatures(&destination, Some(&sources))
            .await
            .expect("discover signatures over HTTPS with the configured CA");
        assert!(discovered.manifest_digest.starts_with("sha256:"));
        assert!(discovered.bundles.is_empty());

        // configure the client to ignore certificate errors for the registry
        let sources = Sources {
            insecure_sources: HashSet::from([registry_fqdn]),
            ..Default::default()
        };

        let result = registry
            .push(policy, &destination, Some(&sources), None)
            .await;
        assert!(result.is_ok(), "did not expect this error: {:?}", result);

        push_to_registry_and_perform_common_operations(policy, &registry, &destination, &sources)
            .await;
    }

    async fn push_to_registry_and_perform_common_operations(
        policy: &[u8],
        registry: &Registry,
        destination: &str,
        sources: &Sources,
    ) {
        let pushed_reference = registry
            .push(policy, destination, Some(sources), None)
            .await
            .expect("failed to push policy")
            .parse::<Reference>()
            .expect("push returned an invalid reference");

        let result = registry.manifest(destination, Some(sources)).await;
        assert!(result.is_ok(), "did not expect this error: {:?}", result);

        let digest = registry
            .manifest_digest(destination, Some(sources))
            .await
            .expect("failed to fetch manifest digest");
        assert_eq!(pushed_reference.digest(), Some(digest.as_str()));

        let result = registry
            .manifest_and_config(destination, Some(sources))
            .await;
        assert!(result.is_ok(), "did not expect this error: {:?}", result);
    }
}
