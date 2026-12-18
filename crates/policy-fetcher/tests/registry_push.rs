use std::{collections::HashSet, sync::Arc};

use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::{StatusCode, header},
    response::IntoResponse,
    routing::{get, patch, post},
};
use oci_client::errors::{DigestError, OciDistributionError};
use policy_fetcher::{
    registry::{Registry, errors::RegistryError},
    sources::Sources,
};
use rstest::rstest;
use sha2::{Digest, Sha256, Sha512};
use tokio::{net::TcpListener, sync::Mutex};

const MANIFEST_PATH: &str = "/v2/policy/manifests";
const UPLOAD_PATH: &str = "/v2/policy/blobs/uploads/test";
const DIGEST_HEADER: &str = "Docker-Content-Digest";

#[derive(Clone, Copy)]
enum PutDigest {
    Sha256,
    Sha512,
    IncorrectSha512,
    ChangedManifest,
}

#[derive(Clone)]
struct RegistryState {
    put_digest: PutDigest,
    manifest: Arc<Mutex<Option<(String, Bytes)>>>,
}

async fn put_manifest(
    State(state): State<RegistryState>,
    Path(reference): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    let body = if matches!(state.put_digest, PutDigest::ChangedManifest) {
        // Preserve the JSON document but change the bytes sent by the client.
        let mut changed = body.to_vec();
        changed.push(b' ');
        Bytes::from(changed)
    } else {
        body
    };
    let digest = match state.put_digest {
        PutDigest::Sha256 => format!("sha256:{}", hex::encode(Sha256::digest(&body))),
        PutDigest::Sha512 | PutDigest::IncorrectSha512 | PutDigest::ChangedManifest => {
            format!("sha512:{}", hex::encode(Sha512::digest(&body)))
        }
    };
    if reference != "test" && reference != digest {
        return StatusCode::BAD_REQUEST.into_response();
    }
    *state.manifest.lock().await = Some((digest.clone(), body));
    let response_digest = match state.put_digest {
        PutDigest::IncorrectSha512 => format!("sha512:{}", "0".repeat(128)),
        _ => digest,
    };
    (
        StatusCode::CREATED,
        [
            // Return the request URL, as in #2038 when pushing by tag.
            (
                header::LOCATION.as_str(),
                format!("{MANIFEST_PATH}/{reference}"),
            ),
            (DIGEST_HEADER, response_digest),
        ],
    )
        .into_response()
}

async fn get_manifest(
    State(state): State<RegistryState>,
    Path(reference): Path<String>,
) -> impl IntoResponse {
    match state.manifest.lock().await.as_ref() {
        Some((digest, body)) if *digest == reference => {
            ([(DIGEST_HEADER, digest.as_str())], body.clone()).into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

#[rstest]
#[case::tag_in_location(PutDigest::Sha256)]
#[case::sha512_digest(PutDigest::Sha512)]
#[case::reject_incorrect_sha512_digest(PutDigest::IncorrectSha512)]
#[case::reject_sha512_of_changed_manifest(PutDigest::ChangedManifest)]
#[tokio::test]
async fn push_manifest_response(#[case] put_digest: PutDigest) {
    let app = Router::new()
        .route("/v2/", get(|| async { StatusCode::OK }))
        .route(
            "/v2/policy/blobs/uploads/",
            post(|| async { (StatusCode::ACCEPTED, [(header::LOCATION, UPLOAD_PATH)]) }),
        )
        .route(
            UPLOAD_PATH,
            patch(|| async { (StatusCode::ACCEPTED, [(header::LOCATION, UPLOAD_PATH)]) })
                .put(|| async { (StatusCode::CREATED, [(header::LOCATION, UPLOAD_PATH)]) }),
        )
        .route(
            &format!("{MANIFEST_PATH}/{{reference}}"),
            get(get_manifest).put(put_manifest),
        )
        .with_state(RegistryState {
            put_digest,
            manifest: Arc::default(),
        });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let sources = Sources {
        insecure_sources: HashSet::from([address.clone()]),
        ..Sources::default()
    };
    let registry = Registry::new();
    let policy = b"test policy";
    let pushed = registry
        .push(
            policy,
            &format!("registry://{address}/policy:test"),
            Some(&sources),
            None,
        )
        .await;

    if matches!(
        put_digest,
        PutDigest::IncorrectSha512 | PutDigest::ChangedManifest
    ) {
        assert!(
            matches!(
                pushed,
                Err(RegistryError::OCIRegistryError(
                    OciDistributionError::DigestError(DigestError::VerificationError { .. })
                ))
            ),
            "unexpected push result: {pushed:?}"
        );
        return;
    }

    let pushed = pushed.expect("push should return an immutable reference");
    // The test registry only serves manifest GETs by the digest of the bytes it stored.
    registry.manifest(&pushed, Some(&sources)).await.unwrap();

    if matches!(put_digest, PutDigest::Sha512) {
        let pushed_by_digest = registry
            .push(
                policy,
                &format!("registry://{pushed}"),
                Some(&sources),
                None,
            )
            .await
            .expect("push to a SHA-512 destination should succeed");
        assert_eq!(pushed_by_digest, pushed);
    }
}
