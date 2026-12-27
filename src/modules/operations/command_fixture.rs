//! Loopback SSH peer shared by the owner IPC and real CLI/proxy tests.
//! It recognizes fixed test lines and never starts a shell or another process.
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey, key::safe_rng, ssh_key::LineEnding};
use russh::{Channel, ChannelId, server};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use zeroize::Zeroizing;

pub struct Host {
    pub key: Zeroizing<String>,
    port: u16,
    pin: String,
    peer: Peer,
    task: tokio::task::JoinHandle<()>,
}

impl Host {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let host = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
        let pin = host.public_key().fingerprint(HashAlg::Sha256).to_string();
        let client = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
        let key = client.to_openssh(LineEnding::LF).unwrap();
        let peer = Peer {
            client: client.public_key().clone(),
            commands: Arc::default(),
            input_bytes: Arc::default(),
        };
        let handler = peer.clone();
        let mut config = server::Config::default();
        config.keys.push(host);
        let config = Arc::new(config);
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                if let Ok(session) =
                    server::run_stream(config.clone(), socket, handler.clone()).await
                {
                    let _ = session.await;
                }
            }
        });
        Self {
            key,
            port,
            pin,
            peer,
            task,
        }
    }

    pub fn catalog(&self, key_id: &str, requester: &str) -> Value {
        json!({"version": 2, "operation": [{
            "id": "fixture-start", "kind": "ssh-command", "project_id": "default",
            "credential_id": key_id, "requester_principal": requester,
            "environment_id": "test", "target_id": "fixture-host",
            "expires_at": "2099-01-01T00:00:00Z", "max_grant_seconds": 60,
            "max_runtime_seconds": 30, "connect_timeout_seconds": 5, "max_concurrency": 1,
            "command": {"program": "/usr/bin/uname", "args": ["-s"]},
            "ssh": {"address": "127.0.0.1", "port": self.port, "account": "runner",
                "host_key_algorithm": "ssh-ed25519", "host_key_sha256": self.pin,
                "identity_credential_id": key_id}
        }]})
    }

    pub fn check(&self, commands: usize) {
        assert_eq!(self.peer.commands.load(Ordering::SeqCst), commands);
        assert_eq!(self.peer.input_bytes.load(Ordering::SeqCst), 0);
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone)]
struct Peer {
    client: PublicKey,
    commands: Arc<AtomicUsize>,
    input_bytes: Arc<AtomicUsize>,
}

impl server::Handler for Peer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        Ok(
            if user == "runner" && key.public_key.key_data() == self.client.key_data() {
                server::Auth::Accept
            } else {
                server::Auth::reject()
            },
        )
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        command: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.commands.fetch_add(1, Ordering::SeqCst);
        let exit = match command {
            b"/usr/bin/uname -s" => Some(0),
            b"/usr/bin/uname -r" => Some(17),
            b"/usr/bin/uname -m" => None,
            _ => return session.channel_failure(channel),
        };
        session.channel_success(channel)?;
        session.data(channel, b"synthetic-stdout-canary".to_vec())?;
        session.extended_data(channel, 1, b"synthetic-stderr-canary".to_vec())?;
        if let Some(code) = exit {
            session.exit_status_request(channel, code)?;
        }
        session.close(channel)
    }

    async fn data(
        &mut self,
        _: ChannelId,
        bytes: &[u8],
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.input_bytes.fetch_add(bytes.len(), Ordering::SeqCst);
        Ok(())
    }
}
