//! Separate `wispkey:relay` grant. It lives in its own owner-only file and never
//! reads, sends or replaces the sync token.
use super::*;
use crate::core::CloudRelaySealKey;
use base64::engine::general_purpose::STANDARD;

/// Persisted relay grant. The bearer is redacted from Debug and zeroized on drop.
/// The refresh token is stored only sealed with a vault-derived key and bound
/// to this grant's pins and generation.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
pub(crate) struct RelayAuth {
    #[serde(default)]
    pub(super) access_token: Option<String>,
    #[serde(default)]
    pub(super) session: Option<OAuthSession>,
    #[serde(default)]
    pub(super) auth_generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) refresh_sealed: Option<String>,
}

impl std::fmt::Debug for RelayAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayAuth")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("session", &self.session)
            .field("auth_generation", &self.auth_generation)
            .field(
                "refresh_sealed",
                &self.refresh_sealed.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for RelayAuth {
    fn drop(&mut self) {
        if let Some(token) = &mut self.access_token {
            token.zeroize();
        }
    }
}

/// Relay sign-in metadata. It never contains the bearer.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RelayStatus {
    pub authenticated: bool,
    pub account_id: Option<String>,
    pub api_origin: Option<String>,
    pub expires_at: Option<i64>,
}

/// A checked relay bearer for the transport. Only the pinned origin receives it.
pub(crate) struct RelayCredential {
    pub(crate) token: Zeroizing<String>,
    pub(crate) api_origin: String,
    pub(crate) account_id: String,
    pub(crate) generation: String,
}

#[derive(Deserialize)]
struct CloudOrigin {
    api_url: String,
}

impl Default for CloudOrigin {
    fn default() -> Self {
        Self {
            api_url: default_api_url(),
        }
    }
}

pub(crate) fn relay_api_url() -> CloudResult<String> {
    let config: CloudOrigin = read_private_json(&config_path(), "cloud_config")?;
    Ok(config.api_url)
}

pub(crate) fn load_relay_auth() -> CloudResult<RelayAuth> {
    read_private_json(&relay_auth_path(), "cloud_relay_auth")
}

/// Checks every relay pin except access-token expiry.
pub(super) fn pinned_relay_session<'a>(
    auth: &'a RelayAuth,
    api_url: &str,
) -> CloudResult<(&'a str, &'a OAuthSession)> {
    let token = auth
        .access_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(CloudError::NotAuthenticated)?;
    let session = auth.session.as_ref().ok_or(CloudError::NotAuthenticated)?;
    if session.api_origin != api_url.trim_end_matches('/')
        || session.resource != format!("{}/api/v1", session.api_origin)
        || session.binding_sha256 != binding_digest_for(&RELAY, session, token)
        || session.client_id.is_empty()
        || session.token_format != "opaque"
        || !valid_opaque_token(token)
        || !valid_account_id(&session.account_id)
        || session.issued_at < 0
        || session.expires_at <= session.issued_at
        || session.expires_at.saturating_sub(session.issued_at) > MAX_TOKEN_LIFETIME
        || https_origin(&session.issuer)? != session.issuer
    {
        return Err(invalid(
            "cloud_relay_session_binding_changed; run `wispkey cloud relay login` again",
        ));
    }
    Ok((token, session))
}

fn session_expired(session: &OAuthSession) -> bool {
    session.expires_at <= chrono::Utc::now().timestamp()
}

pub(super) fn ensure_relay_session<'a>(
    auth: &'a RelayAuth,
    api_url: &str,
) -> CloudResult<(&'a str, &'a OAuthSession)> {
    let (token, session) = pinned_relay_session(auth, api_url)?;
    if session_expired(session) {
        return Err(invalid(
            "cloud_relay_session_expired; run `wispkey cloud relay login` again",
        ));
    }
    Ok((token, session))
}

/// Load the relay bearer only if every pin still matches the configured Cloud origin.
pub(crate) fn relay_credential() -> CloudResult<RelayCredential> {
    let api_url = relay_api_url()?;
    let auth = load_relay_auth()?;
    let (token, session) = ensure_relay_session(&auth, &api_url)?;
    Ok(RelayCredential {
        token: Zeroizing::new(token.to_owned()),
        api_origin: session.api_origin.clone(),
        account_id: session.account_id.clone(),
        generation: auth
            .auth_generation
            .clone()
            .ok_or(CloudError::NotAuthenticated)?,
    })
}

pub fn relay_status() -> CloudResult<RelayStatus> {
    relay_status_with_expiry().map(|(status, _)| status)
}

pub(crate) fn relay_status_with_expiry() -> CloudResult<(RelayStatus, bool)> {
    relay_diagnostics().map(|(status, expired, _)| (status, expired))
}

pub(crate) fn relay_diagnostics() -> CloudResult<(RelayStatus, bool, bool)> {
    #[cfg(test)]
    if let Some(make) = crate::cloud::relay::TEST_CLIENT.get() {
        let client = make();
        return Ok((
            RelayStatus {
                authenticated: true,
                account_id: Some(client.account().to_owned()),
                api_origin: Some(client.origin().to_owned()),
                expires_at: None,
            },
            false,
            false,
        ));
    }
    let api_url = relay_api_url()?;
    let auth = load_relay_auth()?;
    let has_generation = auth.auth_generation.is_some();
    let (authenticated, expired) = match pinned_relay_session(&auth, &api_url) {
        Ok((_, session)) => {
            let expired = session_expired(session);
            (has_generation && !expired, has_generation && expired)
        }
        Err(CloudError::ApiError(_) | CloudError::NotAuthenticated) => (false, false),
        Err(error) => return Err(error),
    };
    let session = auth.session.as_ref();
    Ok((
        RelayStatus {
            authenticated,
            account_id: session.map(|s| s.account_id.clone()),
            api_origin: session.map(|s| s.api_origin.clone()),
            expires_at: session.map(|s| s.expires_at),
        },
        expired,
        auth.refresh_sealed.is_some(),
    ))
}

/// Associated data that binds a sealed refresh token to one grant generation.
fn refresh_aad(grant: &Grant, session: &OAuthSession, generation: &str) -> Vec<u8> {
    let mut aad = grant.binding_context.to_vec();
    for field in [
        session.issuer.as_str(),
        session.client_id.as_str(),
        session.api_origin.as_str(),
        session.resource.as_str(),
        session.account_id.as_str(),
        generation,
    ] {
        aad.extend_from_slice(&(field.len() as u64).to_be_bytes());
        aad.extend_from_slice(field.as_bytes());
    }
    aad
}

fn valid_refresh_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_BYTES
        && token.bytes().all(|b| b.is_ascii_graphic())
}

pub(super) fn seal_refresh(
    grant: &Grant,
    key: &CloudRelaySealKey,
    session: &OAuthSession,
    generation: &str,
    token: &str,
) -> CloudResult<String> {
    if !valid_refresh_token(token) {
        return Err(invalid(
            "invalid_oauth_token_response; invalid refresh token",
        ));
    }
    Ok(STANDARD.encode(key.seal(&refresh_aad(grant, session, generation), token.as_bytes())?))
}

pub(super) fn open_refresh(
    grant: &Grant,
    key: &CloudRelaySealKey,
    session: &OAuthSession,
    generation: &str,
    sealed: &str,
) -> CloudResult<Zeroizing<String>> {
    let unusable = || {
        invalid(if grant.scope == RELAY.scope {
            "cloud_relay_refresh_unusable; run `wispkey cloud relay login` again"
        } else {
            "cloud_sync_refresh_unusable; run `wispkey cloud login` again"
        })
    };
    let bytes = STANDARD.decode(sealed).map_err(|_| unusable())?;
    let plain = key
        .open(&refresh_aad(grant, session, generation), &bytes)
        .map_err(|_| unusable())?;
    let token = Zeroizing::new(String::from_utf8(plain.to_vec()).map_err(|_| unusable())?);
    if !valid_refresh_token(&token) {
        return Err(unusable());
    }
    Ok(token)
}

/// The owner seal key, if this process can read an unlocked vault session.
/// The vault handle is dropped before any network await.
pub(super) fn owner_seal_key() -> Option<CloudRelaySealKey> {
    Vault::open_with_session()
        .ok()
        .and_then(|vault| vault.cloud_relay_seal_key().ok())
}

pub(super) fn relay_session(
    response: &TokenResponse,
    deployment: &Deployment,
    api_origin: &str,
    owner: &serde_json::Value,
    exchanged_at: i64,
    now: i64,
) -> CloudResult<OAuthSession> {
    let binding: VerifiedBinding = serde_json::from_value(owner["oauth"].clone())
        .map_err(|_| invalid("invalid_verified_oauth_binding"))?;
    let account_id = owner["account"]
        .as_str()
        .filter(|id| valid_account_id(id))
        .ok_or_else(|| invalid("invalid_verified_oauth_account"))?;
    if !binding_matches(&binding, deployment, response, exchanged_at, now)
        || binding.scope.as_deref() != Some(RELAY.scope)
    {
        return Err(invalid("oauth_account_binding_or_lifetime_mismatch"));
    }
    let mut session = OAuthSession {
        issuer: binding.issuer,
        client_id: binding.client_id,
        api_origin: api_origin.to_owned(),
        resource: binding.resource,
        account_id: account_id.to_owned(),
        issued_at: binding.issued_at,
        expires_at: binding.expires_at,
        token_format: binding.token_format,
        binding_sha256: String::new(),
    };
    session.binding_sha256 = binding_digest_for(&RELAY, &session, &response.access_token);
    Ok(session)
}

impl CloudClient {
    /// A client that knows only the Cloud origin. It holds no sync credential.
    pub fn for_relay() -> CloudResult<Self> {
        Ok(Self::new(CloudConfig {
            api_url: relay_api_url()?,
            ..CloudConfig::default()
        }))
    }

    pub(super) async fn relay_login_inner(
        &self,
        previous: &RelayAuth,
        seal_key: Option<&CloudRelaySealKey>,
        open_browser: impl FnOnce(&reqwest::Url) -> CloudResult<()>,
    ) -> CloudResult<RelayAuth> {
        let Exchange {
            api_origin,
            deployment,
            mut response,
            exchanged_at,
        } = self
            .exchange_code(&RELAY, previous.session.as_ref(), open_browser)
            .await?;
        // The relay guard accepts only the relay scope, so this call proves the grant.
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
        let session = relay_session(
            &response,
            &deployment,
            &api_origin,
            &verified.data,
            exchanged_at,
            chrono::Utc::now().timestamp(),
        )?;
        if previous
            .session
            .as_ref()
            .is_some_and(|s| s.account_id != session.account_id)
        {
            return Err(invalid(
                "cloud_account_changed; run `wispkey cloud relay logout` before signing in to a different account",
            ));
        }
        let generation = uuid::Uuid::new_v4().to_string();
        // Without an unlocked vault the refresh token is discarded, never stored in plaintext.
        let refresh_sealed = match (response.refresh_token.take().map(Zeroizing::new), seal_key) {
            (Some(token), Some(key)) => {
                Some(seal_refresh(&RELAY, key, &session, &generation, &token)?)
            }
            _ => None,
        };
        Ok(RelayAuth {
            access_token: Some(std::mem::take(&mut response.access_token)),
            session: Some(session),
            auth_generation: Some(generation),
            refresh_sealed,
        })
    }

    /// Browser public OAuth code+S256 login for the relay scope only.
    pub async fn relay_login(&self) -> CloudResult<RelayStatus> {
        let previous = load_relay_auth()?;
        let seal_key = owner_seal_key();
        let candidate = cancellable(
            self.relay_login_inner(&previous, seal_key.as_ref(), |url| {
                eprintln!(
                    "Opening your system browser for WispKey relay sign-in. Press Ctrl-C to cancel."
                );
                open::that_detached(url.as_str()).map_err(|_| {
                    invalid("system_browser_unavailable; run login on a computer with a browser")
                })
            }),
            async {
                let _ = tokio::signal::ctrl_c().await;
            },
        )
        .await?;
        persist_relay_login(&previous, &candidate)?;
        relay_status()
    }

    /// Clear the relay grant before remote revocation; network failure never restores it.
    pub async fn relay_logout(&self) -> CloudResult<LogoutReport> {
        let seal_key = owner_seal_key();
        let previous = {
            let _lock = ConfigLock::acquire()?;
            let previous = load_relay_auth()?;
            write_private_json(
                &relay_auth_path(),
                &RelayAuth {
                    access_token: None,
                    session: None,
                    auth_generation: Some(uuid::Uuid::new_v4().to_string()),
                    refresh_sealed: None,
                },
            )?;
            previous
        };
        let mut outcome = "not_attempted";
        let mut until = None;
        let mut refresh_revoked = true;
        if let (Some(session), Some(token)) = (&previous.session, &previous.access_token) {
            until = Some(session.expires_at);
            let pinned = https_origin(&session.api_origin)
                .is_ok_and(|origin| origin == session.api_origin)
                && session.api_origin == self.config.api_url.trim_end_matches('/')
                && session.resource == format!("{}/api/v1", session.api_origin)
                && session.token_format == "opaque"
                && session.binding_sha256 == binding_digest_for(&RELAY, session, token);
            if let Some(sealed) = &previous.refresh_sealed {
                refresh_revoked = pinned
                    && self
                        .revoke_refresh(session, &previous, sealed, seal_key.as_ref())
                        .await;
            }
            if pinned {
                let response: CloudResult<Envelope<serde_json::Value>> = self
                    .oauth_json(
                        self.http_client
                            .post(format!("{}/api/v1/auth/cli-logout", session.api_origin))
                            .bearer_auth(token),
                    )
                    .await;
                outcome = if response.is_ok_and(|r| r.success && r.data["revoked"] == true) {
                    "revoked"
                } else {
                    "unconfirmed"
                };
            }
        }
        if outcome == "revoked" && !refresh_revoked {
            return Ok(LogoutReport {
                ok: true,
                authenticated: false,
                remote_revocation: "unconfirmed",
                may_remain_valid_until: None,
                warning: "Local relay credentials cleared. Refresh-token revocation was not confirmed; the relay grant may remain valid until the provider expires it. Sync sign-in and your browser session are separate.",
            });
        }
        Ok(LogoutReport {
            ok: true,
            authenticated: false,
            remote_revocation: outcome,
            may_remain_valid_until: if outcome == "revoked" { None } else { until },
            warning: if outcome == "revoked" {
                "Local relay credentials cleared and the relay grant revoked. Sync sign-in and your browser session are separate."
            } else {
                "Local relay credentials cleared. Remote revocation was not confirmed; a copied token may remain valid until expiry. Sync sign-in and your browser session are separate."
            },
        })
    }

    /// RFC 7009 revocation at the pinned issuer's advertised endpoint.
    async fn revoke_refresh(
        &self,
        session: &OAuthSession,
        previous: &RelayAuth,
        sealed: &str,
        seal_key: Option<&CloudRelaySealKey>,
    ) -> bool {
        let (Some(key), Some(generation)) = (seal_key, previous.auth_generation.as_deref()) else {
            return false;
        };
        let Ok(token) = open_refresh(&RELAY, key, session, generation, sealed) else {
            return false;
        };
        let Ok(metadata) = self
            .oauth_json::<Metadata>(self.http_client.get(format!(
                "{}/.well-known/oauth-authorization-server",
                session.issuer
            )))
            .await
        else {
            return false;
        };
        let Some(Ok(revocation)) = metadata
            .revocation_endpoint
            .as_deref()
            .filter(|_| metadata.issuer == session.issuer)
            .map(|value| endpoint(&session.issuer, value, "/oauth/token/revoke"))
        else {
            return false;
        };
        self.http_client
            .post(revocation)
            .form(&[
                ("token", token.as_str()),
                ("token_type_hint", "refresh_token"),
                ("client_id", session.client_id.as_str()),
            ])
            .send()
            .await
            .is_ok_and(|response| response.status() == 200)
    }
}

pub(super) fn persist_relay_login(previous: &RelayAuth, candidate: &RelayAuth) -> CloudResult<()> {
    let _lock = ConfigLock::acquire()?;
    if &load_relay_auth()? != previous {
        return Err(invalid(
            "cloud_relay_config_changed_during_login; retry login",
        ));
    }
    write_private_json(&relay_auth_path(), candidate)
}
