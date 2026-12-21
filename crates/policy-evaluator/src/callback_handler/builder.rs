use std::sync::Arc;

use anyhow::Result;
use policy_fetcher::{sources::Sources, verify::trust::BundleVerifier};
use tokio::sync::{mpsc, oneshot};

use super::{CallbackHandler, oci, sigstore_verification};
use crate::callback_requests::CallbackRequest;

const DEFAULT_CHANNEL_BUFF_SIZE: usize = 100;

/// Helper struct that creates CallbackHandler objects
pub struct CallbackHandlerBuilder {
    oci_sources: Option<Sources>,
    channel_buffer_size: usize,
    shutdown_channel: oneshot::Receiver<()>,
    sigstore_verifier: Option<Arc<BundleVerifier>>,
    kube_client: Option<kube::Client>,
}

impl CallbackHandlerBuilder {
    pub fn new(shutdown_channel: oneshot::Receiver<()>) -> Self {
        CallbackHandlerBuilder {
            oci_sources: None,
            shutdown_channel,
            channel_buffer_size: DEFAULT_CHANNEL_BUFF_SIZE,
            sigstore_verifier: None,
            kube_client: None,
        }
    }

    /// Provide all the information needed to access OCI registries. Optional
    pub fn registry_config(mut self, sources: Option<Sources>) -> Self {
        self.oci_sources = sources;
        self
    }

    pub fn sigstore_verifier(mut self, verifier: Option<Arc<BundleVerifier>>) -> Self {
        self.sigstore_verifier = verifier;
        self
    }

    /// Set the size of the channel used by the sync world to communicate with
    /// the CallbackHandler. Optional
    pub fn channel_buffer_size(mut self, size: usize) -> Self {
        self.channel_buffer_size = size;
        self
    }

    /// Set the `kube::Client` to be used by context aware policies.
    /// Optional, but strongly recommended to have context aware policies
    /// work as expected
    pub fn kube_client(mut self, client: kube::Client) -> Self {
        self.kube_client = Some(client);
        self
    }

    /// Create a CallbackHandler object
    pub async fn build(self) -> Result<CallbackHandler> {
        let (tx, rx) = mpsc::channel::<CallbackRequest>(self.channel_buffer_size);
        let oci_client = Arc::new(oci::Client::new(self.oci_sources.clone()));
        let sigstore_client =
            sigstore_verification::Client::new(self.oci_sources, self.sigstore_verifier);

        let kubernetes_client = self.kube_client.map(super::kubernetes::Client::new);

        Ok(CallbackHandler {
            oci_client,
            sigstore_client,
            kubernetes_client,
            tx,
            rx,
            shutdown_channel: self.shutdown_channel,
        })
    }
}
