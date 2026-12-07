//! Owner relay refresh. It rotates the sealed refresh token so the relay host
//! keeps its sign-in without a new browser authorization.
use super::relay::{
    RelayAuth, RelayStatus, load_relay_auth, open_refresh, owner_seal_key, pinned_relay_session,
    relay_session, relay_status, seal_refresh,
};
use super::*;
use crate::core::CloudRelaySealKey;

/// Refresh the owner relay grant with its sealed refresh token.
///
/// The seal key comes from the unlocked vault session; a locked vault has no
/// key and no fallback. The refresh token is consumed before the exchange, so
/// any failure after that point leaves no refresh data. The prior access token
/// stays usable until it expires.
pub(crate) async fn refresh_owner_relay_session() -> CloudResult<RelayStatus> {
    let seal_key = owner_seal_key().ok_or(CloudError::NotAuthenticated)?;
    CloudClient::for_relay()?.refresh_relay(&seal_key).await?;
    relay_status()
}

/// Reseal the relay refresh token after a master-password change. The
/// generation stays the same, so pinned relay clients stay valid. A token that
/// cannot be resealed is dropped and the error is returned; the access token
/// stays usable until it expires.
pub(crate) fn reseal_owner_relay_refresh(
    previous: &CloudRelaySealKey,
    next: &CloudRelaySealKey,
) -> CloudResult<()> {
    let _lock = ConfigLock::acquire()?;
    let mut auth = load_relay_auth()?;
    let resealed = match (
        auth.refresh_sealed.as_deref(),
        auth.auth_generation.as_deref(),
        auth.session.as_ref(),
    ) {
        (Some(sealed), Some(generation), Some(session)) => {
            open_refresh(previous, session, generation, sealed)
                .and_then(|token| seal_refresh(next, session, generation, &token))
        }
        _ => return Ok(()),
    };
    auth.refresh_sealed = resealed.as_ref().ok().cloned();
    write_private_json(&relay_auth_path(), &auth)?;
    resealed.map(drop)
}

impl CloudClient {
    pub(super) async fn refresh_relay(&self, seal_key: &CloudRelaySealKey) -> CloudResult<()> {
        let _lock = ConfigLock::acquire()?;
        let previous = load_relay_auth()?;
        let (Some(sealed), Some(generation)) = (
            &previous.refresh_sealed,
            previous.auth_generation.as_deref(),
        ) else {
            return Err(CloudError::NotAuthenticated);
        };
        // Every pin must still hold. The access token may have expired.
        let (_, session) = pinned_relay_session(&previous, &self.config.api_url)?;
        let refresh_token = open_refresh(seal_key, session, generation, sealed)?;
        let (api_origin, deployment, metadata) = self.discover(&RELAY, Some(session)).await?;
        if !metadata
            .grant_types_supported
            .iter()
            .any(|grant| grant == "refresh_token")
        {
            return Err(invalid("cloud_relay_refresh_not_supported"));
        }

        // Consume before the exchange: an uncertain exchange may have rotated the token.
        let consumed = RelayAuth {
            access_token: previous.access_token.clone(),
            session: previous.session.clone(),
            auth_generation: previous.auth_generation.clone(),
            refresh_sealed: None,
        };
        write_private_json(&relay_auth_path(), &consumed)?;

        let exchanged_at = chrono::Utc::now().timestamp();
        let mut response: TokenResponse = self
            .oauth_json(self.http_client.post(&metadata.token_endpoint).form(&[
                ("grant_type", "refresh_token"),
                ("client_id", deployment.client_id.as_str()),
                ("refresh_token", refresh_token.as_str()),
                ("resource", deployment.resource.as_str()),
            ]))
            .await?;
        response.discard_id_token();
        validate_token_response(&RELAY, &response)?;
        let verified: Envelope<serde_json::Value> = self
            .oauth_json(
                self.http_client
                    .get(format!("{api_origin}/api/v1/owner"))
                    .bearer_auth(&response.access_token),
            )
            .await?;
        if !verified.success {
            return Err(invalid("cloud_relay_verification_failed"));
        }
        let refreshed = relay_session(
            &response,
            &deployment,
            &api_origin,
            &verified.data,
            exchanged_at,
            chrono::Utc::now().timestamp(),
        )?;
        if refreshed.account_id != session.account_id {
            return Err(invalid(
                "cloud_account_changed; run `wispkey cloud relay logout` before signing in to a different account",
            ));
        }
        // RFC 6749 section 6: keep the old refresh token when none is issued.
        let next_refresh = match response.refresh_token.take() {
            Some(token) => Zeroizing::new(token),
            None => refresh_token,
        };
        // Same account and origin: keep the generation so pinned relay clients,
        // such as a staged owner transfer, stay valid across the refresh.
        let refresh_sealed = seal_refresh(seal_key, &refreshed, generation, &next_refresh)?;
        if load_relay_auth()? != consumed {
            return Err(invalid("cloud_relay_config_changed_during_refresh; retry"));
        }
        write_private_json(
            &relay_auth_path(),
            &RelayAuth {
                access_token: Some(std::mem::take(&mut response.access_token)),
                session: Some(refreshed),
                auth_generation: previous.auth_generation.clone(),
                refresh_sealed: Some(refresh_sealed),
            },
        )
    }
}
