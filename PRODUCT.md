<!-- impeccable:product-schema 1 -->
# WispKey

Platform: web (marketing site) and desktop (460px tray window, Svelte in a native shell).

## Product intent

I want to store credentials once and use them from any paired machine. An agent can request an action without seeing the secret. When my approval is required, I want to unlock and approve it in the owner tray. Updates should preserve pairings.

My CI and deployed services must keep working when my computer is off. Infrastructure manages its own runtime credentials. I can use WispKey to investigate a failed job or provision a credential without making the job depend on my vault.

## What it is

A local encrypted vault for reusable credentials. For local HTTP requests, the proxy checks policy and replaces opaque `wk_*` tokens at the network boundary. Paired devices send requests through Cloud Relay to the registered owner. They can use current credentials without syncing a copy of the vault. Critical credentials require an approved Cloud relay.

## Who uses it

Developers who run coding agents on their own machines and want to keep API keys out of agent context, prompts and `.env` files. Technical, security-aware, terminal-first.

## Surfaces

- Website: explains the mechanism and points to the open-source repository and the optional Cloud companion.
- Tray: unlock the vault, import `.env`/JSON/key files or the clipboard, add a credential, list credentials, copy or rotate tokens, start at login.

## Truth constraints

- Owner tools `exec`, `run`, `inject` and certificate issuance release plaintext by design. Never claim that agents can never see secrets.
- Blind CONNECT (`HTTPS_PROXY`) cannot swap tokens inside TLS. HTTPS substitution uses reverse-proxy mode with `X-Target-Url`.
- No certifications, customer logos, audits or usage numbers.
- Cloud sharing acceptance flows are not shipped.

## Brand

- Existing marks: key glyph in a rounded tile, violet accent `#6848D8`, Inter and JetBrains Mono.
- Selected aesthetic (2026-11-08): preserve the exact bold silkscreen concept—heavy cream serif, midnight indigo, ice-blue/coral ink, rough halftone vault and flat print shapes. Reduce the amount of information, not the style. Main headline: “Agents without Friction”. Earlier wolf/globe images remain aesthetic references only. No wolf logo.
- Usability and trust references only: Infisical, 1Password, Bitwarden, Doppler.
