//! Rotate vault-sealed sync and relay grants without sharing their credentials.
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
            open_refresh(&RELAY, previous, session, generation, sealed)
                .and_then(|token| seal_refresh(&RELAY, next, session, generation, &token))
        }
        _ => return Ok(()),
    };
    auth.refresh_sealed = resealed.as_ref().ok().cloned();
    write_private_json(&relay_auth_path(), &auth)?;
    resealed.map(drop)
}

pub(crate) async fn renew_sync_if_due() -> CloudResult<()> {
    let stored = stored_sync()?;
    let config = stored.config;
    if stored.refresh_sealed.is_none()
        || config
            .oauth_session
            .as_ref()
            .is_none_or(|s| s.expires_at > chrono::Utc::now().timestamp() + 300)
    {
        return Ok(());
    }
    CloudClient::new(config).refresh_sync().await
}

fn stored_sync() -> CloudResult<StoredSync> {
    read_private_json(&config_path(), "cloud_config")
}

pub(crate) fn reseal_sync_refresh(
    previous: &CloudRelaySealKey,
    next: &CloudRelaySealKey,
) -> CloudResult<()> {
    let _lock = ConfigLock::acquire()?;
    let mut stored = stored_sync()?;
    let Some(sealed) = stored.refresh_sealed.take() else {
        return Ok(());
    };
    let session = pinned_sync_session(&stored.config)?;
    let generation = stored
        .config
        .auth_generation
        .as_deref()
        .ok_or(CloudError::NotAuthenticated)?;
    let resealed = open_refresh(&SYNC, previous, session, generation, &sealed)
        .and_then(|token| seal_refresh(&SYNC, next, session, generation, &token));
    stored.refresh_sealed = resealed.as_ref().ok().cloned();
    write_private_json(&config_path(), &stored)?;
    resealed.map(drop)
}

impl CloudClient {
    async fn exchange_refresh(
        &self,
        grant: &Grant,
        deployment: &Deployment,
        metadata: &Metadata,
        refresh_token: &str,
    ) -> CloudResult<TokenResponse> {
        let mut response: TokenResponse = self
            .oauth_json(self.http_client.post(&metadata.token_endpoint).form(&[
                ("grant_type", "refresh_token"),
                ("client_id", deployment.client_id.as_str()),
                ("refresh_token", refresh_token),
                ("resource", deployment.resource.as_str()),
            ]))
            .await?;
        response.discard_id_token();
        validate_token_response(grant, &response)?;
        Ok(response)
    }

    pub(super) async fn refresh_sync(&self) -> CloudResult<()> {
        let _lock = ConfigLock::acquire()?;
        let mut stored = stored_sync()?;
        if stored.config != self.config {
            return Err(invalid("cloud_config_changed_during_refresh"));
        }
        let Some(sealed) = stored.refresh_sealed.take() else {
            return Ok(());
        };
        let session = pinned_sync_session(&stored.config)?;
        let generation = stored
            .config
            .auth_generation
            .as_deref()
            .ok_or(CloudError::NotAuthenticated)?;
        if Vault::session_metadata().is_err() {
            return Ok(());
        }
        let (api_origin, deployment, metadata) = self.discover(&SYNC, Some(session)).await?;
        if !metadata
            .grant_types_supported
            .iter()
            .any(|g| g == "refresh_token")
        {
            return Err(invalid("cloud_sync_refresh_not_supported"));
        }
        // Discovery can outlast the unlock. Only unseal immediately before use.
        let token = match owner_seal_key() {
            Some(key) => open_refresh(&SYNC, &key, session, generation, &sealed)?,
            None => return Ok(()),
        };
        // A lost response may mean the provider rotated the token. Never replay it.
        write_private_json(&config_path(), &stored)?;
        let exchanged_at = chrono::Utc::now().timestamp();
        let response = self
            .exchange_refresh(&SYNC, &deployment, &metadata, &token)
            .await?;
        let next = self
            .verified_sync(
                Exchange {
                    api_origin,
                    deployment,
                    response,
                    exchanged_at,
                },
                generation.to_owned(),
                Some(token),
            )
            .await?;
        if stored_sync()? != stored || next.refresh_sealed.is_none() {
            return Err(invalid("cloud_config_changed_during_refresh"));
        }
        write_private_json(&config_path(), &next)
    }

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
        let refresh_token = open_refresh(&RELAY, seal_key, session, generation, sealed)?;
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
        let mut response = self
            .exchange_refresh(&RELAY, &deployment, &metadata, &refresh_token)
            .await?;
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
        let refresh_sealed = seal_refresh(&RELAY, seal_key, &refreshed, generation, &next_refresh)?;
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
