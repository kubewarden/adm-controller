use thiserror::Error;

use crate::{errors::FailedToParseYamlDataError, registry::errors::RegistryError};

pub type VerifyResult<T> = std::result::Result<T, VerifyError>;

#[derive(Error, Debug)]
pub enum VerifyError {
    #[error("failed to read verification file: {0}")]
    VerificationFileReadError(#[from] std::io::Error),
    #[error("{0}")]
    ChecksumVerificationError(String),
    #[error("{0}")]
    ImageVerificationError(String),
    #[error("{0}")]
    InvalidVerifyFileError(String),
    #[error("Verification only works with OCI images: Not a valid oci image: {0}")]
    InvalidOCIImageReferenceError(#[from] oci_client::ParseError),
    #[error("Sigstore trust material is unavailable")]
    TrustUnavailable,
    #[error("Policy cannot be verified, local wasm file doesn't exist: {0}")]
    MissingWasmFileError(String),
    #[error(transparent)]
    DigestErrors(#[from] crate::policy::DigestError),
    #[error(transparent)]
    RegistryError(#[from] RegistryError),
    #[error(transparent)]
    FailedToParseYamlDataError(#[from] FailedToParseYamlDataError),
}
