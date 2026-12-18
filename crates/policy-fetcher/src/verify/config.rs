use std::{collections::BTreeMap, fs, path::Path};

use serde::{Deserialize, Deserializer, Serialize};
use url::Url;

use crate::{
    errors::FailedToParseYamlDataError,
    verify::errors::{VerifyError, VerifyResult},
};

/// Alias to the type that is currently used to store the
/// verification settings.
///
/// When a new version is created:
/// * Update this stype to point to the new version
/// * Implement `TryFrom` that goes from (v - 1) to (v)
pub type LatestVerificationConfig = VerificationConfigV1;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerificationConfigV1 {
    pub all_of: Option<Vec<Signature>>,
    pub any_of: Option<AnyOf>,
}

/// Enum that holds all the known versions of the configuration file
///
/// An unsupported version is a object that has `apiVersion` with an
/// unknown value (e.g: 1000)
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "apiVersion", rename_all = "camelCase", deny_unknown_fields)]
pub enum VersionedVerificationConfig {
    #[serde(rename = "v1")]
    V1(VerificationConfigV1),
    #[serde(other)]
    Unsupported,
}

/// Enum that distinguish between a well formed (but maybe unknown) version of
/// the verification config, and something which is "just wrong".
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum VerificationConfig {
    Versioned(VersionedVerificationConfig),
    Invalid(serde_yaml::Value),
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnyOf {
    #[serde(default = "default_minimum_matches")]
    pub minimum_matches: u8,
    pub signatures: Vec<Signature>,
}

fn default_minimum_matches() -> u8 {
    1
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum Signature {
    PubKey {
        owner: Option<String>,
        key: String,
        annotations: Option<BTreeMap<String, String>>,
    },
    GenericIssuer {
        issuer: String,
        subject: Subject,
        annotations: Option<BTreeMap<String, String>>,
    },
    GithubAction {
        owner: String,
        repo: Option<String>,
        annotations: Option<BTreeMap<String, String>>,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Subject {
    Equal(String),
    #[serde(deserialize_with = "deserialize_subject_url_prefix")]
    UrlPrefix(Url),
}

fn deserialize_subject_url_prefix<'de, D>(deserializer: D) -> Result<Url, D::Error>
where
    D: Deserializer<'de>,
{
    let mut url = Url::deserialize(deserializer)?;
    if !url.path().ends_with('/') {
        // sanitize url prefix path by postfixing `/`, to prevent
        // `https://github.com/kubewarden` matching
        // `https://github.com/kubewarden-malicious/`
        url.set_path(format!("{}{}", url.path(), '/').as_str());
    }
    Ok(url)
}

pub fn read_verification_file(path: &Path) -> VerifyResult<LatestVerificationConfig> {
    let config = fs::read_to_string(path)?;
    build_latest_verification_config(&config)
}

/// This function builds a `LatestVerificationConfig` starting from YAML representation
/// of the verification config.
///
/// **Note well:** because of how we version our configuration structs, this method is required
/// to provide helpful error messages to the end users when their configuration has some mistakes.
/// For example, when the configuration is missing a required attribute.
/// This methods should be used instead of invoking `serde_yaml` deserialization functions against
/// the YAML string.
pub fn build_latest_verification_config(
    config_str: &str,
) -> VerifyResult<LatestVerificationConfig> {
    let vc: VerificationConfig =
        serde_yaml::from_str(config_str).map_err(FailedToParseYamlDataError)?;
    let config = match vc {
        VerificationConfig::Versioned(versioned_config) => match versioned_config {
            VersionedVerificationConfig::V1(c) => c,
            VersionedVerificationConfig::Unsupported => {
                return Err(VerifyError::InvalidVerifyFileError(format!(
                    "Not a supported configuration version: {versioned_config:?}"
                )));
            }
        },
        VerificationConfig::Invalid(mut value) => {
            // let's try to get a more specific error message
            // for that we will perform a direct conversion into LatestVerificationConfig,
            // this is going to provide a more detailed error message to the user, like
            // "missing field `subject`"
            let sanitized_value = if value.is_mapping() {
                // The value includes the `apiVersion` key, which is unknown to the
                // LatestVerificationConfig type.
                // We have to remove it to avoid a non-relevant error.
                let mapping = value.as_mapping_mut().unwrap();
                let unwanted_key: serde_yaml::Value = "apiVersion".to_string().into();
                mapping.remove(&unwanted_key);

                // need to convert back to a non-mutable Mapping, there's no From<mut Mapping>
                let immutable_mapping = mapping.clone();
                let v: serde_yaml::Value = immutable_mapping.into();
                v
            } else {
                value
            };
            let err = serde_yaml::from_value::<LatestVerificationConfig>(sanitized_value).map_err(
                |err| {
                    VerifyError::InvalidVerifyFileError(format!(
                        "Not a valid configuration file: {err}"
                    ))
                },
            );
            return err;
        }
    };

    if config.all_of.is_none() && config.any_of.is_none() {
        return Err(VerifyError::InvalidVerifyFileError(
            "config is missing signatures in both allOf and anyOff list".to_owned(),
        ));
    }

    // If the user set the allOf or anyOf key, the list must have some value. Empty list is not
    // allowed. This rule should be apply to both fields.
    if let Some(ref all_of) = config.all_of
        && all_of.is_empty()
    {
        return Err(VerifyError::InvalidVerifyFileError(
            "config's allOf list is empty".to_owned(),
        ));
    }

    if let Some(ref any_of) = config.any_of {
        if any_of.signatures.is_empty() {
            return Err(VerifyError::InvalidVerifyFileError(
                "config's anyOf.signatures list is empty".to_owned(),
            ));
        }
        if any_of.minimum_matches == 0 {
            return Err(VerifyError::InvalidVerifyFileError(
                "config's anyOf.minimumMatches must be greater than 0".to_owned(),
            ));
        }
        if usize::from(any_of.minimum_matches) > any_of.signatures.len() {
            return Err(VerifyError::InvalidVerifyFileError(format!(
                "config's anyOf.minimumMatches ({}) cannot be greater than the number of signatures ({})",
                any_of.minimum_matches,
                any_of.signatures.len()
            )));
        }
    }

    Ok(config)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[test]
    fn test_deserialize_on_broken_yaml() {
        let config = r#"---
    foo: [
    "#;
        let vc = serde_yaml::from_str::<VerificationConfig>(config);
        assert!(vc.is_err());
    }

    #[rstest]
    #[case::missing_signature(
        r#"---
    apiVersion: v1

    allOf:
      - kind: genericIssuer
        issuer: https://token.actions.githubusercontent.com
        # missing subject
        #subject:
        #   urlPrefix: https://github.com/kubewarden/
    "#,
        "Not a valid configuration file: missing field `subject`"
    )]
    #[case::empty_all_of(
        r#"---
    apiVersion: v1

    allOf: []
    "#,
        "config's allOf list is empty"
    )]
    #[case::empty_any_of_signatures(
        r#"---
    apiVersion: v1

    anyOf:
      signatures: []
    "#,
        "config's anyOf.signatures list is empty"
    )]
    #[case::empty_all_of_and_any_of_signatures(
        r#"---
    apiVersion: v1

    allOf: []
    anyOf:
      signatures: []
    "#,
        "config's allOf list is empty"
    )]
    #[case::zero_minimum_matches(
        r#"---
    apiVersion: v1

    anyOf:
      minimumMatches: 0
      signatures:
        - kind: genericIssuer
          issuer: https://token.actions.githubusercontent.com
          subject:
             equal: https://github.com/kubewarden/policy-secure-pod-images/.github/workflows/release.yml@refs/heads/main
    "#,
        "config's anyOf.minimumMatches must be greater than 0"
    )]
    #[case::minimum_matches_exceeds_signatures(
        r#"---
    apiVersion: v1

    anyOf:
      minimumMatches: 3
      signatures:
        - kind: genericIssuer
          issuer: https://token.actions.githubusercontent.com
          subject:
             equal: https://github.com/kubewarden/policy-secure-pod-images/.github/workflows/release.yml@refs/heads/main
        - kind: genericIssuer
          issuer: https://token.actions.githubusercontent.com
          subject:
             urlPrefix: https://github.com/kubewarden
    "#,
        "config's anyOf.minimumMatches (3) cannot be greater than the number of signatures (2)"
    )]
    fn test_build_latest_verification_config_rejects_invalid_configs(
        #[case] config: &str,
        #[case] expected_msg: &str,
    ) {
        let err = build_latest_verification_config(config).expect_err("expected an error");
        assert!(
            matches!(err, VerifyError::InvalidVerifyFileError(_)),
            "unexpected error variant: {err:?}"
        );
        assert_eq!(err.to_string(), expected_msg);
    }

    #[rstest]
    #[case::equal_and_url_prefix_subjects(
        r#"---
    apiVersion: v1

    allOf:
      - kind: genericIssuer
        issuer: https://token.actions.githubusercontent.com
        subject:
           equal: https://github.com/kubewarden/policy-secure-pod-images/.github/workflows/release.yml@refs/heads/main
      - kind: genericIssuer
        issuer: https://token.actions.githubusercontent.com
        subject:
           urlPrefix: https://github.com/kubewarden
    "#,
        vec![
            Signature::GenericIssuer {
                issuer: "https://token.actions.githubusercontent.com".to_string(),
                subject: Subject::Equal("https://github.com/kubewarden/policy-secure-pod-images/.github/workflows/release.yml@refs/heads/main".to_string()),
                annotations: None,
            },
            Signature::GenericIssuer {
                issuer: "https://token.actions.githubusercontent.com".to_string(),
                subject: Subject::UrlPrefix(Url::parse("https://github.com/kubewarden/").unwrap()),
                annotations: None,
            },
        ]
    )]
    #[case::url_prefix_sanitized_with_and_without_trailing_slash(
        r#"---
    apiVersion: v1

    allOf:
      - kind: genericIssuer
        issuer: https://token.actions.githubusercontent.com
        subject:
           urlPrefix: https://github.com/kubewarden # should deserialize path to kubewarden/
      - kind: genericIssuer
        issuer: https://yourdomain.com/oauth2
        subject:
           urlPrefix: https://github.com/kubewarden/ # should deserialize path to kubewarden/
    "#,
        vec![
            Signature::GenericIssuer {
                issuer: "https://token.actions.githubusercontent.com".to_string(),
                subject: Subject::UrlPrefix(Url::parse("https://github.com/kubewarden/").unwrap()),
                annotations: None,
            },
            Signature::GenericIssuer {
                issuer: "https://yourdomain.com/oauth2".to_string(),
                subject: Subject::UrlPrefix(Url::parse("https://github.com/kubewarden/").unwrap()),
                annotations: None,
            },
        ]
    )]
    fn test_deserialize_all_of_signatures(
        #[case] config: &str,
        #[case] expected_signatures: Vec<Signature>,
    ) {
        let vc: VerificationConfig =
            serde_yaml::from_str(config).expect("failed to deserialize config");

        let v1 = match vc {
            VerificationConfig::Versioned(VersionedVerificationConfig::V1(v1)) => Some(v1),
            _ => None,
        }
        .expect("expected a V1 versioned config");

        let expected = VerificationConfigV1 {
            all_of: Some(expected_signatures),
            any_of: None,
        };
        assert_eq!(v1, expected);
    }
}
