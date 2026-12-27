use super::*;
use russh::keys::ssh_key::LineEnding;
use russh::{
    keys::{PublicKey, ssh_encoding::Encode},
    server,
};
use std::{process::Command, sync::Arc};

const APPROVAL: &str = "fixture-owner-approval";

#[test]
fn isolated_agent() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "modules::cli::agent::tests::agent_child"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("WISPKEY_VAULT_PATH", dir.path().join("vault"))
        .env("WISPKEY_PROTECTOR", "file")
        .env("WK_AGENT_CHILD", "yes")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed;"),
        "isolated SSH agent test did not pass"
    );
}

struct Peer(PublicKey);
impl server::Handler for Peer {
    type Error = russh::Error;
    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> std::result::Result<server::Auth, Self::Error> {
        assert_eq!(user, "fixture");
        assert_eq!(key.public_key, &self.0);
        Ok(server::Auth::Accept)
    }
    async fn channel_open_session(
        &mut self,
        _: russh::Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }
    async fn exec_request(
        &mut self,
        id: russh::ChannelId,
        cmd: &[u8],
        session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        assert_eq!(cmd, b"true");
        session.channel_success(id)?;
        session.exit_status_request(id, 0)?;
        session.close(id)?;
        Ok(())
    }
}

async fn run(program: &str, args: &[&str], socket: &str) {
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::process::Command::new(program)
            .args(args)
            .kill_on_drop(true)
            .env("SSH_AUTH_SOCK", socket)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        output.status.success(),
        "{program} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn authenticate(public: PublicKey, socket: &str) {
    let host = generate().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    std::fs::write(
        "known_hosts",
        format!(
            "[127.0.0.1]:{port} {}\n",
            host.public_key().to_openssh().unwrap()
        ),
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let config = Arc::new(server::Config {
            keys: vec![host],
            ..Default::default()
        });
        let handle = server::run_stream(config, stream, Peer(public))
            .await
            .unwrap();
        let _ = handle.await;
    });
    run(
        "ssh",
        &[
            "-F",
            "/dev/null",
            "-oBatchMode=yes",
            "-oForwardAgent=no",
            "-oIdentitiesOnly=yes",
            "-oStrictHostKeyChecking=yes",
            "-oUserKnownHostsFile=known_hosts",
            "-oGlobalKnownHostsFile=/dev/null",
            "-i",
            "identity.pub",
            "-p",
            &port.to_string(),
            "fixture@127.0.0.1",
            "true",
        ],
        socket,
    )
    .await;
    server.await.unwrap();
}

fn sshsig_request(public: &[u8], namespace: &[u8]) -> Vec<u8> {
    let mut data = b"SSHSIG".to_vec();
    for value in [namespace, b"", b"sha512", &[1; 64]] {
        value.encode(&mut data).unwrap();
    }
    let mut request = vec![13];
    public.encode(&mut request).unwrap();
    data.as_slice().encode(&mut request).unwrap();
    request.extend([0; 4]);
    request
}

#[tokio::test]
async fn agent_child() {
    if std::env::var_os("WK_AGENT_CHILD").is_none() {
        return;
    }
    let v = Vault::init("fixture-master-password").unwrap();
    v.relay_set_critical_passphrase(None, APPROVAL).unwrap();
    let key = generate().unwrap();
    let imported = parse(key.to_openssh(LineEnding::LF).unwrap().as_bytes()).unwrap();
    assert_eq!(key.public_key(), imported.public_key());
    v.store_signing_key("default", "fixture", &imported)
        .unwrap();
    assert!(v.decrypt_credential_value("fixture").is_err());
    assert!(v.store_signing_key("default", "fixture", &key).is_err());
    v.create_project("separate", "").unwrap();
    assert!(v.signing_key("separate", "fixture").is_err());
    let public = key.public_key().clone();
    let line = public.to_openssh().unwrap();
    std::fs::write("identity.pub", format!("{line}\n")).unwrap();
    std::fs::write("allowed", format!("test@example.invalid {line}\n")).unwrap();
    let approve = |purpose| {
        Grant::approve(&v, "default".into(), "fixture".into(), purpose, 120, |_| {
            Some(Zeroizing::new(APPROVAL.into()))
        })
        .unwrap()
    };
    assert!(
        Grant::approve(
            &v,
            "default".into(),
            "fixture".into(),
            Purpose::Git,
            120,
            |_| None
        )
        .is_err()
    );
    assert!(
        Grant::approve(
            &v,
            "default".into(),
            "fixture".into(),
            Purpose::Git,
            301,
            |_| panic!("invalid lifetime reached approval")
        )
        .is_err()
    );
    v.add_classified_credential(
        core::AddCredentialRequest {
            name: "vault-ssh",
            credential_type: core::CredentialType::ApiKey,
            value: "fixture-vault-value",
            hosts: None,
            tags: None,
            description: None,
            partition: None,
            project: Some("default"),
            origin: None,
            lifecycle_state: None,
            review_at: None,
        },
        Some(core::access_ring::AccessRing::Critical),
    )
    .unwrap();
    let refuse = |name: &str| {
        Grant::approve(
            &v,
            "default".into(),
            name.into(),
            Purpose::Auth,
            120,
            |_| panic!("unavailable key reached approval"),
        )
        .err()
        .unwrap()
    };
    let refused = refuse("vault-ssh");
    assert_eq!(refused, refuse("absent"));
    assert!(refused.contains("device-local signing keys"));
    assert!(refused.contains("named SSH operation"));
    let public_bytes = public.to_bytes().unwrap();
    let request = sshsig_request(&public_bytes, b"git");
    let auth = approve(Purpose::Auth);
    assert_eq!(auth.respond(&request).unwrap(), [wire::FAILURE]);
    let start = |socket: &str, grant| {
        tokio::spawn(listen(
            UnixListener::bind(socket).unwrap(),
            unsafe { libc::geteuid() },
            grant,
        ))
    };
    let cwd = std::env::current_dir().unwrap();
    let auth_sock = cwd.join("auth.sock");
    let socket = auth_sock.to_str().unwrap();
    let server = start(socket, auth);
    run("ssh-add", &["-L"], socket).await;
    let mut forwarded = vec![27];
    "session-bind@openssh.com".encode(&mut forwarded).unwrap();
    for value in ["host", "session", "signature"] {
        value.encode(&mut forwarded).unwrap();
    }
    forwarded.push(1);
    let mut peer = UnixStream::connect(socket).await.unwrap();
    peer.write_u32(forwarded.len() as u32).await.unwrap();
    peer.write_all(&forwarded).await.unwrap();
    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    authenticate(public, socket).await;
    server.abort();
    let git = approve(Purpose::Git);
    assert_eq!(
        git.respond(&sshsig_request(b"unknown", b"git")).unwrap(),
        [wire::FAILURE]
    );
    assert_eq!(
        git.respond(&sshsig_request(&public_bytes, b"file"))
            .unwrap(),
        [wire::FAILURE]
    );
    assert_eq!(
        git.respond(&request[..request.len() - 1]).unwrap(),
        [wire::FAILURE]
    );
    let git_sock = cwd.join("git.sock");
    let socket = git_sock.to_str().unwrap();
    let server = start(socket, git);
    run("git", &["init", "-q"], socket).await;
    run(
        "git",
        &[
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "user.name=Fixture",
            "-c",
            "gpg.format=ssh",
            "-c",
            "user.signingKey=identity.pub",
            "commit",
            "--allow-empty",
            "-S",
            "-m",
            "fixture",
        ],
        socket,
    )
    .await;
    server.abort();
    run(
        "git",
        &[
            "-c",
            "gpg.ssh.allowedSignersFile=allowed",
            "verify-commit",
            "HEAD",
        ],
        "absent",
    )
    .await;
    let successful: i64 = v
        .db()
        .query_row(
            "SELECT COUNT(DISTINCT event_type) FROM audit_log
         WHERE event_type IN ('SshAgentGit','SshAgentAuth','SshAgentList') AND denied=0",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(successful, 3);
    let mut grant = approve(Purpose::Git);
    grant.deadline = Instant::now();
    assert!(grant.respond(&request).is_err());
    let grant = approve(Purpose::Git);
    Vault::lock_session().unwrap();
    assert!(grant.respond(&request).is_err());
    let mut reopened = Vault::open().unwrap();
    reopened.unlock("fixture-master-password").unwrap();
    assert!(grant.respond(&request).is_err());
    let grant = approve(Purpose::Git);
    let approval = v.relay_verify_critical_passphrase(APPROVAL).unwrap();
    reopened
        .revoke_signing_key(
            "default",
            "fixture",
            &grant.revision,
            &grant.session,
            &approval,
        )
        .unwrap();
    assert!(grant.respond(&request).is_err());
    reopened
        .store_signing_key("default", "fixture", &imported)
        .unwrap();
    assert!(grant.respond(&request).is_err());
    assert!(
        reopened
            .revoke_signing_key(
                "default",
                "fixture",
                &grant.revision,
                &grant.session,
                &approval
            )
            .is_err()
    );
}
