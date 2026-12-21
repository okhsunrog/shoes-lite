// VLESS protocol implementation with VISION support

pub mod vless_client_handler;
pub mod vless_server_handler;

// Compatibility path: TLS record ownership now lives in the crypto layer.
#[allow(unused_imports)]
// Public compatibility export, also compiled by the standalone binary.
pub use crate::crypto::tls_deframer;
mod tls_fuzzy_deframer;
mod tls_handshake_util;
mod vision_filter;
mod vision_pad;
mod vision_stream;
mod vision_unpad;
mod vless_message_stream;
mod vless_response_stream;
mod vless_util;

use crate::speed_limit::Limiter;

/// Trait for authenticating VLESS UUIDs.
///
/// Implement this to support multi-user VLESS servers. The default
/// single-user implementation ([`SingleUserAuthenticator`]) provides
/// backwards-compatible behavior with constant-time comparison.
#[async_trait::async_trait]
pub trait VlessAuthenticator: Send + Sync + std::fmt::Debug {
    /// Check if the given 16-byte UUID is authorized.
    /// Returns `true` if the UUID is valid.
    ///
    /// Implementations should use constant-time comparison to prevent timing attacks.
    fn authenticate(&self, uuid: &[u8; 16]) -> bool;

    /// Authorize one fixed destination after UUID verification, before dialing or
    /// acknowledging UDP. A policy resolving a name must pin the approved address
    /// in `target`. A returned future ends this transfer when access is revoked.
    async fn authorize_destination(
        &self,
        _uuid: &[u8; 16],
        _target: &mut crate::address::NetLocation,
        _selector: &mut std::sync::Arc<crate::client_proxy_selector::ClientProxySelector>,
        _resolver: &std::sync::Arc<dyn crate::resolver::Resolver>,
    ) -> std::io::Result<Option<crate::tcp::tcp_handler::Revocation>> {
        Ok(None)
    }

    /// Returns an optional shared bandwidth limiter for the given user.
    /// All connections for the same user should share the same `Limiter`
    /// to enforce a combined bandwidth cap across connections.
    fn get_limiter(&self, _uuid: &[u8; 16]) -> Option<Limiter> {
        None
    }
}

/// Single-user authenticator for backwards compatibility.
#[derive(Debug, Clone)]
pub struct SingleUserAuthenticator {
    user_id: Box<[u8]>,
}

impl SingleUserAuthenticator {
    pub fn new(user_id: Box<[u8]>) -> Self {
        Self { user_id }
    }
}

impl VlessAuthenticator for SingleUserAuthenticator {
    fn authenticate(&self, uuid: &[u8; 16]) -> bool {
        use subtle::ConstantTimeEq;
        self.user_id.ct_eq(uuid.as_slice()).unwrap_u8() == 1
    }
}
