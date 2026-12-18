use std::fs;

use common::{setup_command, test_data};
use predicates::str::contains;
use rstest::rstest;
use serde_json::{Value, json};
use tempfile::tempdir;

mod common;

const MODERN_POLICY: &str = "registry://ghcr.io/kubewarden/policies/pod-privileged@sha256:8b87332e6eacf1bf1ea3a812e42f5467db69f5c4820956fb0b27e9bca383d0e0";
const LEGACY_POLICY: &str = "registry://ghcr.io/kubewarden/tests/pod-privileged:v0.2.5";
const RELEASE_WORKFLOW: &str = "https://github.com/kubewarden/github-actions/.github/workflows/reusable-release-policy-rust.yml@247608f0b5a1562a6fd2576e5b2e6cbe62551baf";

#[rstest]
#[case::verify("verify")]
#[case::pull("pull")]
#[case::run("run")]
fn checks_the_source_repository_of_a_reusable_workflow(#[case] subcommand: &str) {
    let home = tempdir().expect("create a temporary home");
    let mut cmd = setup_command(home.path());
    cmd.arg(subcommand).args([
        "--github-owner",
        "kubewarden",
        "--github-repo",
        "pod-privileged-policy",
    ]);
    if subcommand == "run" {
        cmd.arg("--request-path")
            .arg(test_data("privileged-pod.json"));
    }
    cmd.arg(MODERN_POLICY)
        .assert()
        .success()
        .stderr(contains("Policy successfully verified"));
}

#[rstest]
#[case::exact(RELEASE_WORKFLOW, true)]
#[case::wrong_subject("https://github.com/kubewarden/github-actions/other", false)]
fn checks_the_exact_keyless_identity(#[case] subject: &str, #[case] accepted: bool) {
    let home = tempdir().expect("create a temporary home");
    let config = home.path().join("verification.yml");
    let verification_config = format!(
        r#"apiVersion: v1
allOf:
  - kind: genericIssuer
    issuer: https://token.actions.githubusercontent.com
    subject:
      equal: {subject}
"#
    );
    fs::write(&config, verification_config).expect("write the verification configuration");
    let mut cmd = setup_command(home.path());
    cmd.arg("verify")
        .arg("--verification-config-path")
        .arg(config)
        .arg(MODERN_POLICY);
    if accepted {
        cmd.assert().success();
    } else {
        cmd.assert()
            .failure()
            .stderr(contains("Image verification failed: missing signatures"));
    }
}

#[test]
fn does_not_match_the_repository_from_the_workflow_subject() {
    let home = tempdir().expect("create a temporary home");
    setup_command(home.path())
        .args([
            "verify",
            "--github-owner",
            "kubewarden",
            "--github-repo",
            "github-actions",
            MODERN_POLICY,
        ])
        .assert()
        .failure()
        .stderr(contains("Image verification failed: missing signatures"));
}

#[test]
fn does_not_fall_back_to_legacy_signatures() {
    let home = tempdir().expect("create a temporary home");
    setup_command(home.path())
        .args(["verify", "--github-owner", "kubewarden", LEGACY_POLICY])
        .assert()
        .failure()
        .stderr(contains("expected modern Cosign bundles"));
}

#[test]
fn annotations_need_a_signer() {
    let home = tempdir().expect("create a temporary home");
    setup_command(home.path()).args(["verify", "-a", "env=prod", MODERN_POLICY])
        .assert().failure().stderr(contains("Intending to verify annotations, but no verification keys, OIDC issuer or GitHub owner were passed"));
}

#[rstest]
#[case::verify_image_signatures(true)]
#[case::cel(false)]
fn policy_host_call_verifies_a_real_bundle(#[case] use_verify_image_signatures: bool) {
    let home = tempdir().expect("create a temporary home");
    let request = home.path().join("request.json");
    let mut pod: Value = serde_json::from_slice(
        &fs::read(test_data("privileged-pod.json")).expect("read the fixture"),
    )
    .expect("parse the Pod admission request");
    let image = MODERN_POLICY
        .strip_prefix("registry://")
        .expect("registry reference");
    for container in pod["object"]["spec"]["containers"]
        .as_array_mut()
        .expect("fixture Pod containers")
    {
        container["image"] = json!(image);
    }
    fs::write(&request, pod.to_string()).expect("write the admission request");
    let mut run = setup_command(home.path());
    run.arg("run").arg("--request-path").arg(&request);
    if use_verify_image_signatures {
        run.arg("--settings-json").arg(json!({
            "modifyImagesWithDigest": false,
            "signatures": [{"image": "*", "githubActions": {"owner": "kubewarden", "repo": "pod-privileged-policy"}}],
        }).to_string());
        run.arg("registry://ghcr.io/kubewarden/policies/verify-image-signatures:v0.3.0");
    } else {
        let vap = home.path().join("policy.yml");
        let compiled = home.path().join("compiled.wasm");
        let annotated = home.path().join("annotated.wasm");
        fs::write(
            &vap,
            r#"apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: vap-test
spec:
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
  validations:
    - expression: >-
        kw.sigstore.image(object.spec.containers[0].image)
        .githubAction('kubewarden', 'pod-privileged-policy').verify().is_trusted
      message: "expected a verified image signature"
"#,
        )
        .expect("write the CEL policy");
        setup_command(home.path())
            .args(["scaffold", "vap", "--policy"])
            .arg(vap)
            .arg("--binding")
            .arg(test_data("vap/vap-binding.yml"))
            .arg("--compile-to-wasm")
            .arg(&compiled)
            .assert()
            .success();
        setup_command(home.path())
            .args(["annotate", "-m"])
            .arg(home.path().join("metadata.yml"))
            .arg(compiled)
            .arg("-o")
            .arg(&annotated)
            .assert()
            .success();
        run.arg(annotated);
    }
    run.assert().success().stdout(contains("\"allowed\":true"));
}
