use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
    sync::Arc,
};

use axum::{
    Router,
    extract::{Request, State},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use oci_client::{
    errors::OciDistributionError,
    manifest::{OCI_IMAGE_INDEX_MEDIA_TYPE as OCI_INDEX, OCI_IMAGE_MEDIA_TYPE as OCI_MANIFEST},
};
use policy_fetcher::{
    policy::Policy,
    registry::{Registry, errors::RegistryError},
    sources::Sources,
    verify::{
        Verifier,
        config::{LatestVerificationConfig, Signature},
        errors::VerifyError,
        trust::load_bundle_verifier,
    },
};
use rstest::rstest;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sigstore_verify::types::MediaType;
use tokio::net::TcpListener;

const SUBJECT: &str = "sha256:8b87332e6eacf1bf1ea3a812e42f5467db69f5c4820956fb0b27e9bca383d0e0";
const BUNDLE: &[u8] = include_bytes!("test_data/sigstore-rust/policy.sigstore.json");
const BUNDLE_MEDIA_TYPE: MediaType = MediaType::Bundle0_3;

#[derive(Clone, Copy)]
enum Discovery {
    Native,
    Fallback,
    Missing,
    Forbidden,
    RateLimited,
}

#[derive(Clone)]
struct MockRegistry {
    discovery: Discovery,
    responses: HashMap<String, Vec<u8>>,
    missing_manifests: HashSet<String>,
    index: Vec<u8>,
}

fn descriptor(media_type: &str, body: &[u8]) -> Value {
    json!({
        "mediaType": media_type,
        "digest": format!("sha256:{}", hex::encode(Sha256::digest(body))),
        "size": body.len(),
    })
}

fn sbom_shaped_bundle() -> Vec<u8> {
    let mut bundle: Value = serde_json::from_slice(BUNDLE).expect("valid bundle JSON");
    let payload = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"digest": {"sha256": SUBJECT.trim_start_matches("sha256:")}}],
        "predicateType": "https://spdx.dev/Document",
    });
    bundle["dsseEnvelope"]["payload"] = json!(STANDARD.encode(payload.to_string()));
    // Discovery checks the statement type, not the cryptographic signature.
    serde_json::to_vec(&bundle).expect("serialize the bundle")
}

fn make_registry(discovery: Discovery, bundle: &[u8]) -> MockRegistry {
    let sbom = sbom_shaped_bundle();
    let bundle_layer = descriptor(BUNDLE_MEDIA_TYPE.as_str(), bundle);
    let sbom_layer = descriptor(BUNDLE_MEDIA_TYPE.as_str(), &sbom);
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": descriptor("application/vnd.oci.empty.v1+json", b"{}"),
        "layers": [bundle_layer, sbom_layer, descriptor("application/json", b"unrelated")],
    })
    .to_string()
    .into_bytes();
    let mut referrer = descriptor(OCI_MANIFEST, &manifest);
    referrer["artifactType"] = json!("application/vnd.oci.empty.v1+json");
    let index = json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": [referrer, descriptor(OCI_INDEX, b"unrelated index")],
    })
    .to_string()
    .into_bytes();
    let route = |kind, desc: &Value| {
        format!(
            "/v2/policy/{kind}/{}",
            desc["digest"].as_str().expect("digest")
        )
    };
    MockRegistry {
        discovery,
        index,
        missing_manifests: HashSet::new(),
        responses: HashMap::from([
            (route("manifests", &referrer), manifest),
            (route("blobs", &bundle_layer), bundle.to_vec()),
            (
                format!("/v2/policy/manifests/{SUBJECT}"),
                include_bytes!("test_data/sigstore-rust/policy-manifest.json").to_vec(),
            ),
            (route("blobs", &sbom_layer), sbom),
        ]),
    }
}

fn add_referrer(state: &mut MockRegistry, referrer: Value) {
    let mut index: Value = serde_json::from_slice(&state.index).expect("parse referrer index");
    index["manifests"]
        .as_array_mut()
        .expect("referrer manifests")
        .push(referrer);
    state.index = serde_json::to_vec(&index).expect("serialize referrer index");
}

async fn registry_response(State(state): State<MockRegistry>, request: Request) -> Response {
    let path = request.uri().path();
    if path == "/v2/" {
        return StatusCode::OK.into_response();
    }
    if path == "/v2/policy/manifests/latest" && request.method() == Method::HEAD {
        return ([("Docker-Content-Digest", SUBJECT)], ()).into_response();
    }
    if path == format!("/v2/policy/referrers/{SUBJECT}") {
        if matches!(state.discovery, Discovery::Native) {
            if request.uri().query().is_none() {
                // The signature only appears on the second page.
                let next = format!("<{path}?last=page1>; rel=\"next\"");
                let empty = json!({"schemaVersion": 2, "manifests": []}).to_string();
                return ([(header::LINK, next)], empty).into_response();
            }
            return state.index.into_response();
        }
        return StatusCode::NOT_FOUND.into_response();
    }
    if path == format!("/v2/policy/manifests/{}", SUBJECT.replace(':', "-")) {
        let error = |status| {
            (
                status,
                r#"{"errors":[{"code":"UNKNOWN","message":"fallback failed"}]}"#,
            )
                .into_response()
        };
        return match state.discovery {
            Discovery::Fallback => state.index.into_response(),
            Discovery::Missing => StatusCode::NOT_FOUND.into_response(),
            Discovery::Forbidden => error(StatusCode::FORBIDDEN),
            Discovery::RateLimited => error(StatusCode::TOO_MANY_REQUESTS),
            Discovery::Native => panic!("the native API must not use a fallback tag"),
        };
    }
    match state.responses.get(path) {
        Some(body) => body.clone().into_response(),
        None if state.missing_manifests.contains(path) => StatusCode::NOT_FOUND.into_response(),
        None => panic!("unexpected registry request: {} {path}", request.method()),
    }
}

async fn spawn_registry(state: MockRegistry) -> (String, Sources) {
    let app = Router::new().fallback(registry_response).with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind registry");
    let address = listener.local_addr().expect("registry address").to_string();
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve registry") });
    let sources = Sources {
        insecure_sources: HashSet::from([address.clone()]),
        ..Sources::default()
    };
    (format!("registry://{address}/policy:latest"), sources)
}

#[rstest]
#[case::native(Discovery::Native, None, 1)]
#[case::fallback(Discovery::Fallback, None, 1)]
#[case::missing(Discovery::Missing, None, 0)]
#[case::forbidden(Discovery::Forbidden, Some(403), 0)]
#[case::rate_limited(Discovery::RateLimited, Some(429), 0)]
#[tokio::test]
async fn discover_cosign_bundles(
    #[case] mode: Discovery,
    #[case] error: Option<u16>,
    #[case] count: usize,
) {
    let (image, sources) = spawn_registry(make_registry(mode, BUNDLE)).await;
    let result = Registry::new()
        .discover_cosign_signatures(&image, Some(&sources))
        .await;
    if let Some(expected) = error {
        let Err(RegistryError::OCIRegistryError(OciDistributionError::RegistryError {
            code, ..
        })) = result
        else {
            panic!("expected a registry error, got {result:?}");
        };
        assert_eq!(code, expected);
        return;
    }
    let signatures = result.expect("discover signatures");
    assert_eq!(signatures.manifest_digest, SUBJECT);
    assert_eq!(signatures.bundles.len(), count);
    if let Some(candidate) = signatures.bundles.first() {
        assert_eq!(
            candidate.layer.digest,
            descriptor(BUNDLE_MEDIA_TYPE.as_str(), BUNDLE)["digest"]
        );
    }
}

#[tokio::test]
async fn skips_missing_referrers_and_unrelated_artifacts() {
    let mut registry = make_registry(Discovery::Fallback, BUNDLE);

    let mut missing = descriptor(OCI_MANIFEST, b"missing manifest");
    missing["artifactType"] = json!("application/vnd.oci.empty.v1+json");
    let missing_path = format!(
        "/v2/policy/manifests/{}",
        missing["digest"].as_str().expect("missing manifest digest")
    );
    registry.missing_manifests.insert(missing_path);
    add_referrer(&mut registry, missing);

    let mut unrelated = descriptor(OCI_MANIFEST, b"unrelated SBOM");
    unrelated["artifactType"] = json!("application/vnd.example.sbom");
    add_referrer(&mut registry, unrelated);

    let layer = descriptor(BUNDLE_MEDIA_TYPE.as_str(), b"must not be fetched");
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": descriptor("application/vnd.oci.empty.v1+json", b"{}"),
        "artifactType": BUNDLE_MEDIA_TYPE.as_str(),
        "annotations": {"dev.sigstore.bundle.predicateType": "https://spdx.dev/Document"},
        "layers": [layer],
    })
    .to_string()
    .into_bytes();
    let mut wrong_predicate = descriptor(OCI_MANIFEST, &manifest);
    wrong_predicate["artifactType"] = json!("application/vnd.oci.empty.v1+json");
    let manifest_path = format!(
        "/v2/policy/manifests/{}",
        wrong_predicate["digest"]
            .as_str()
            .expect("predicate manifest digest")
    );
    registry.responses.insert(manifest_path, manifest);
    add_referrer(&mut registry, wrong_predicate);

    let (image, sources) = spawn_registry(registry).await;
    let signatures = Registry::new()
        .discover_cosign_signatures(&image, Some(&sources))
        .await
        .expect("ignore missing and unrelated referrers");
    assert_eq!(signatures.bundles.len(), 1);
}

#[tokio::test]
async fn counts_a_repeated_referrer_once() {
    let mut registry = make_registry(Discovery::Fallback, BUNDLE);
    let index: Value = serde_json::from_slice(&registry.index).expect("parse referrer index");
    let referrer = index["manifests"][0].clone();
    for _ in 0..100 {
        add_referrer(&mut registry, referrer.clone());
    }
    let (image, sources) = spawn_registry(registry).await;
    let signatures = Registry::new()
        .discover_cosign_signatures(&image, Some(&sources))
        .await
        .expect("repeated referrers are fetched once");
    assert_eq!(signatures.bundles.len(), 1);
}

#[tokio::test]
async fn skips_an_oversized_bundle() {
    let mut registry = make_registry(Discovery::Fallback, BUNDLE);
    let mut index: Value = serde_json::from_slice(&registry.index).expect("parse referrer index");
    let original = index["manifests"][0]["digest"]
        .as_str()
        .expect("original manifest digest")
        .to_owned();
    let mut manifest: Value = serde_json::from_slice(
        &registry
            .responses
            .remove(&format!("/v2/policy/manifests/{original}"))
            .expect("original referrer manifest"),
    )
    .expect("parse referrer manifest");
    let mut layer = descriptor(BUNDLE_MEDIA_TYPE.as_str(), b"oversized, never fetched");
    layer["size"] = json!(2 * 1024 * 1024);
    let mut layers = manifest["layers"].as_array().cloned().expect("layers");
    layers.push(layer);
    manifest["layers"] = json!(layers);
    let manifest = serde_json::to_vec(&manifest).expect("serialize referrer manifest");
    let mut referrer = descriptor(OCI_MANIFEST, &manifest);
    referrer["artifactType"] = json!("application/vnd.oci.empty.v1+json");
    index["manifests"][0] = referrer.clone();
    registry.index = serde_json::to_vec(&index).expect("serialize referrer index");
    registry.responses.insert(
        format!(
            "/v2/policy/manifests/{}",
            referrer["digest"].as_str().expect("manifest digest")
        ),
        manifest,
    );

    let (image, sources) = spawn_registry(registry).await;
    let signatures = Registry::new()
        .discover_cosign_signatures(&image, Some(&sources))
        .await
        .expect("skip the oversized bundle");
    assert_eq!(signatures.bundles.len(), 1);
}

#[tokio::test]
async fn rejects_discovery_with_too_many_referrers() {
    let mut registry = make_registry(Discovery::Fallback, BUNDLE);
    for i in 0..65 {
        let mut missing = descriptor(OCI_MANIFEST, format!("missing manifest {i}").as_bytes());
        missing["artifactType"] = json!("application/vnd.oci.empty.v1+json");
        let missing_path = format!(
            "/v2/policy/manifests/{}",
            missing["digest"].as_str().expect("missing manifest digest")
        );
        registry.missing_manifests.insert(missing_path);
        add_referrer(&mut registry, missing);
    }

    let (image, sources) = spawn_registry(registry).await;
    let result = Registry::new()
        .discover_cosign_signatures(&image, Some(&sources))
        .await;
    assert!(matches!(
        result,
        Err(RegistryError::DiscoveryLimitExceeded {
            resource: "referrer manifest",
            limit: 64,
        })
    ));
}

#[tokio::test]
async fn rejects_discovery_over_the_total_bundle_byte_limit() {
    let mut registry = make_registry(Discovery::Fallback, BUNDLE);
    let mut index: Value = serde_json::from_slice(&registry.index).expect("parse referrer index");
    let original_referrer = index["manifests"][0].clone();
    let original_manifest_path = format!(
        "/v2/policy/manifests/{}",
        original_referrer["digest"]
            .as_str()
            .expect("original manifest digest")
    );
    let mut manifest: Value = serde_json::from_slice(
        &registry
            .responses
            .remove(&original_manifest_path)
            .expect("original referrer manifest"),
    )
    .expect("parse referrer manifest");
    let mut layers = Vec::new();
    for size in [800_000, 850_000, 900_000, 950_000, 1_000_000] {
        let mut bundle = BUNDLE.to_vec();
        bundle.resize(size, b' ');
        let layer = descriptor(BUNDLE_MEDIA_TYPE.as_str(), &bundle);
        let blob_path = format!(
            "/v2/policy/blobs/{}",
            layer["digest"].as_str().expect("bundle layer digest")
        );
        registry.responses.insert(blob_path, bundle);
        layers.push(layer);
    }
    manifest["layers"] = json!(layers);
    let manifest = serde_json::to_vec(&manifest).expect("serialize referrer manifest");
    let mut referrer = descriptor(OCI_MANIFEST, &manifest);
    referrer["artifactType"] = json!("application/vnd.oci.empty.v1+json");
    index["manifests"][0] = referrer.clone();
    registry.index = serde_json::to_vec(&index).expect("serialize referrer index");
    let manifest_path = format!(
        "/v2/policy/manifests/{}",
        referrer["digest"]
            .as_str()
            .expect("updated manifest digest")
    );
    registry.responses.insert(manifest_path, manifest);

    let (image, sources) = spawn_registry(registry).await;
    let result = Registry::new()
        .discover_cosign_signatures(&image, Some(&sources))
        .await;
    assert!(matches!(
        result,
        Err(RegistryError::DiscoveryLimitExceeded {
            resource: "bytes downloaded",
            limit: 4_194_304,
        })
    ));
}

#[rstest]
#[case::matching_annotation("managed-key", true)]
#[case::wrong_annotation("other-key", false)]
#[tokio::test]
async fn verifies_a_managed_key_bundle_and_checks_the_local_wasm(
    #[case] annotation: &str,
    #[case] accepted: bool,
) {
    let bundle = include_bytes!("test_data/sigstore-rust/managed-timestamp.sigstore.json");
    let (image, sources) = spawn_registry(make_registry(Discovery::Fallback, bundle)).await;
    let temp_dir = tempfile::tempdir().expect("create a temporary directory");
    let trust = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/test_data/sigstore-rust/tsa-trust-config.json");
    let trust = load_bundle_verifier(Some(&trust), temp_dir.path())
        .await
        .expect("load the private TSA trust root");
    let verifier = Verifier::new(Some(sources), Some(Arc::new(trust)));
    let config = LatestVerificationConfig {
        all_of: Some(vec![Signature::PubKey {
            key: include_str!("test_data/sigstore-rust/managed.pub").to_owned(),
            owner: None,
            annotations: Some(BTreeMap::from([(
                "fixture".to_owned(),
                annotation.to_owned(),
            )])),
        }]),
        any_of: None,
    };
    let result = verifier.verify(&image, &config).await;
    if !accepted {
        assert!(
            matches!(result, Err(VerifyError::ImageVerificationError(ref message))
            if message.starts_with("Image verification failed: missing signatures"))
        );
        return;
    }
    let digest = result.expect("verify the managed key bundle in the mirror");
    assert_eq!(digest, SUBJECT);

    let local_path = temp_dir.path().join("policy.wasm");
    std::fs::write(&local_path, b"tampered Wasm").expect("write the altered Wasm file");
    let policy = Policy {
        uri: image,
        local_path,
    };
    assert!(matches!(
        verifier.verify_local_file_checksum(&policy, &digest).await,
        Err(VerifyError::ChecksumVerificationError(_))
    ));
}
