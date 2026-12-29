use super::*;
use crate::core::{
    AddCredentialRequest, CredentialType, GenerateWebsiteLoginRequest, access_ring,
    auth::{AuthRegistration, ProviderExpiry},
};
use serde_json::Value;
use std::process::Command;

const SECRET: &str = "synthetic-trusted-canary";
const ORIGIN: &str = "https://api.example.test";
const TARGET: &str = "https://api.example.test/v1/status";
const ENDPOINT: &str = "https://cloud.example.test";
const ALL: &str = "discover,replicate,request,use";

fn isolated(name: &str) -> bool {
    isolated_test(module_path!(), name)
}

pub(crate) fn isolated_test(module: &str, name: &str) -> bool {
    const FLAG: &str = "WISPKEY_TRUSTED_UNIT";
    if std::env::var(FLAG).as_deref() == Ok(name) {
        return true;
    }
    let dir = tempfile::tempdir().unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("{}::{name}", module.split_once("::").unwrap().1),
            "--nocapture",
        ])
        .env(FLAG, name)
        .env("WISPKEY_VAULT_PATH", dir.path())
        .env("WISPKEY_PROJECT", "default")
        .env("WISPKEY_PROTECTOR", "file")
        .env("WISPKEY_SESSION_TIMEOUT", "30")
        .output()
        .unwrap();
    assert!(
        result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
        "synthetic child failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    false
}

pub(crate) fn vault() -> Vault {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    Vault::create_schema(&db).unwrap();
    let vault = Vault {
        db,
        master_key: Some(*random_32().unwrap()),
        session_timeout_override: None,
        loaded_session: None.into(),
        _lifecycle_lease: None,
    };
    vault.create_project("default", "").unwrap();
    access_ring::insert_access_ring_policy(vault.db()).unwrap();
    vault
}

fn write<T>(v: &Vault, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let tx = v.db().unchecked_transaction()?;
    let result = f()?;
    tx.commit()?;
    Ok(result)
}

fn add(v: &Vault, name: &str, ring: Option<AccessRing>) {
    v.add_classified_credential(
        AddCredentialRequest::new(name, CredentialType::BearerToken, SECRET)
            .project(Some("default"))
            .hosts(Some("api.example.test")),
        ring,
    )
    .unwrap();
}

fn spec(name: &str, permissions: &str) -> GrantSpec {
    GrantSpec {
        name: name.into(),
        target: TARGET.into(),
        permissions: Rights::parse(permissions).unwrap(),
    }
}

fn approval(v: &Vault) -> VerifiedOwner {
    let proof = v
        .relay_touch_id_for("device", "review".into())
        .unwrap()
        .scan(|| Ok(()))
        .unwrap();
    v.relay_verify_confirmation_for(
        "device",
        "review",
        crate::core::relay::CriticalConfirmation::TouchId(&proof),
    )
    .unwrap()
}

fn stale_approval(v: &Vault) -> VerifiedOwner {
    let old = approval(v);
    v.db()
        .execute(
            "UPDATE relay_settings SET value='rotated' WHERE name='critical_passphrase_hash'",
            [],
        )
        .unwrap();
    old
}

fn authority(v: &Vault) -> Owner {
    let keys = v.relay_device_ensure().unwrap();
    // The in-memory vault has no password. The device fixture uses synthetic
    // enrollment markers and a local scan, the Worker proof uses a passphrase.
    v.db()
        .execute(
            "INSERT OR IGNORE INTO vault_meta(key,value) VALUES('password_hash','synthetic')",
            [],
        )
        .unwrap();
    v.db()
        .execute(
            "INSERT INTO relay_settings(name,value) VALUES('critical_passphrase_hash','verified')",
            [],
        )
        .unwrap();
    Owner {
        v: 1,
        account: "user_synthetic".into(),
        generation: 1,
        signing: keys.signing_public_key,
        encryption: keys.encryption_public_key,
    }
}

struct Device {
    local: Vault,
    peer: Peer,
    row: Remote,
}

impl Device {
    fn new(owner: &Owner, label: &str, permissions: &str) -> Self {
        let local = vault();
        let peer = write(&local, || {
            Peer::prepare(
                &local,
                owner,
                ENDPOINT,
                Scope {
                    label: label.into(),
                    project: "default".into(),
                    partition: "personal".into(),
                    permissions: Rights::parse(permissions).unwrap(),
                },
            )
        })
        .unwrap();
        let b = &peer.binding;
        let row = Remote {
            id: b.id.clone(),
            device: b.device.clone(),
            recipient: b.recipient.clone(),
            deadline: b.deadline,
            intent: peer.intent.clone(),
            revision: 0,
            state: State::Pending,
            package: None,
            sequence: 0,
            challenge: None,
            challenge_until: None,
            answer_until: None,
            valid_until: None,
        };
        Self { local, peer, row }
    }

    fn review(&self, v: &Vault, specs: &[GrantSpec]) -> Result<Review> {
        let code = self.peer.code()?;
        Review::new(
            v,
            self.peer.binding.clone(),
            &self.row,
            (self.row.revision == 0).then_some(code.as_str()),
            specs,
            300,
        )
    }

    fn approve(&mut self, v: &Vault, specs: &[GrantSpec]) -> Value {
        let review = self.review(v, specs).unwrap();
        let payload = write(v, || review.issue(v, &approval(v))).unwrap();
        self.apply(payload)
    }

    fn apply(&mut self, upload: Value) -> Value {
        assert!(!upload.to_string().contains(SECRET));
        self.row.package = Some(upload["package"].as_str().unwrap().into());
        self.row.valid_until = upload["valid_until"].as_i64();
        self.row.revision += 1;
        self.row.state = State::Approved;
        self.row.challenge = None;
        self.row.challenge_until = None;
        self.row.answer_until = None;
        write(&self.local, || {
            self.peer.synchronize(&self.local, &self.row)
        })
        .unwrap()
    }

    fn start(&mut self, grant: &str, ask: bool) -> Use {
        let (pending, fields) =
            Use::start(&self.peer, &self.row, grant, TARGET, "https-get", ask).unwrap();
        self.row.sequence += 1;
        self.row.challenge = Some(fields["challenge"].as_str().unwrap().into());
        self.row.challenge_until = fields["expires"].as_i64();
        self.row.answer_until = None;
        pending
    }

    fn open(&self, v: &Vault) -> Result<Decision> {
        Decision::open(v, self.peer.binding.clone(), &self.row)
    }

    fn answer(&mut self, v: &Vault, proof: Option<&VerifiedOwner>) -> Result<String> {
        let decision = self.open(v)?;
        let response = write(v, || decision.release(v, &self.row, proof))?;
        assert!(!response.to_string().contains(SECRET));
        self.row.answer_until = response["expires"].as_i64();
        Ok(response["answer"].as_str().unwrap().into())
    }

    fn collect(&self, use_once: Use, answer: &str) -> Result<Released> {
        write(&self.local, || {
            use_once.finish(
                &self.local,
                &self.row,
                answer,
                self.row.answer_until.ok_or(STALE)?,
            )
        })
    }
}

fn check_output(released: Released) {
    let Released::Http(request) = released else {
        panic!("unexpected delivery")
    };
    assert!(request.header_value.as_str() == format!("Bearer {SECRET}"));
    assert_eq!(request.url.as_str(), TARGET);
}

#[test]
fn cancelled_enrollment_discards_only_its_interrupted_grant() {
    if !isolated("cancelled_enrollment_discards_only_its_interrupted_grant") {
        return;
    }
    let v = vault();
    let owner = authority(&v);
    add(&v, "selected", Some(AccessRing::Routine));
    let device = Device::new(&owner, "Pending", ALL);
    let id = &device.row.id;
    let review = device.review(&v, &[spec("selected", ALL)]).unwrap();
    assert_eq!(review.audit_context(), (id.as_str(), "approve"));
    let upload = write(&v, || review.issue(&v, &approval(&v))).unwrap();
    let discard = |endpoint| write(&v, || owner.discard_cancelled_grant(&v, endpoint, id));
    assert!(discard("https://other.example.test").is_err());
    assert!(device.row.resume(&v, &device.peer.binding).unwrap() == upload);
    discard(ENDPOINT).unwrap();
    assert!(device.row.resume(&v, &device.peer.binding).is_err());
    discard(ENDPOINT).unwrap();
}

#[test]
fn enrollment_binds_account_scope_both_keys_and_approval() {
    if !isolated("enrollment_binds_account_scope_both_keys_and_approval") {
        return;
    }
    let v = vault();
    let owner = authority(&v);
    add(&v, "selected", Some(AccessRing::Routine));
    let mut a = Device::new(&owner, "Machine A", "discover");
    let b = Device::new(&owner, "Machine B", ALL);
    let selection = &[spec("selected", "discover")];
    assert!(a.review(&v, &[spec("selected", ALL)]).is_err());
    let same = write(&a.local, || {
        Peer::prepare(&a.local, &owner, ENDPOINT, a.peer.scope.clone())
    })
    .unwrap();
    assert!(same.binding == a.peer.binding && same.intent == a.peer.intent);
    assert!(a.row.scope(&a.local, &a.peer.binding).is_err());
    assert!(
        Review::new(
            &v,
            a.peer.binding.clone(),
            &a.row,
            Some(&b.peer.code().unwrap()),
            selection,
            30
        )
        .is_err()
    );
    assert!(
        write(&v, || Peer::prepare(
            &v,
            &owner,
            ENDPOINT,
            a.peer.scope.clone()
        ))
        .is_err()
    );
    assert!(Peer::load(&a.local, &owner, "https://other.example.test").is_err());
    let mut other = owner.clone();
    other.account = "user_other".into();
    assert!(Peer::load(&a.local, &other, ENDPOINT).is_err());
    let mut wrong = a.peer.binding.clone();
    wrong.owner = other;
    assert!(a.row.scope(&v, &wrong).is_err());
    wrong = a.peer.binding.clone();
    wrong.recipient = b.peer.binding.recipient.clone();
    assert!(a.row.scope(&v, &wrong).is_err());
    wrong = a.peer.binding.clone();
    wrong.device = b.peer.binding.device.clone();
    assert!(a.row.scope(&v, &wrong).is_err());
    let original = a.row.intent.clone();
    let mut intent = super::super::decode_b64url(&original, MAX_INTENT).unwrap();
    assert_eq!(&intent[..2], &[1, 11]);
    for kind in [7, 8, KIND_GRANTS] {
        intent[1] = kind;
        a.row.intent = encode_b64url(&intent);
        assert!(a.review(&v, selection).is_err());
    }
    a.row.intent = b.row.intent.clone();
    assert!(a.review(&v, selection).is_err());
    a.row.intent = original;
    let mut changed = a.peer.scope.clone();
    changed.partition = "foreign".into();
    assert!(
        Review::new(
            &v,
            a.peer.binding.clone(),
            &a.row,
            Some(&a.peer.binding.code(&changed).unwrap()),
            selection,
            30
        )
        .is_err()
    );
    let mut expired = Device::new(&owner, "expired", ALL);
    expired.peer.binding.deadline = now();
    expired.row.deadline = expired.peer.binding.deadline;
    expired.row.intent = seal_signed(
        &owner.encryption,
        KIND_ENROLL,
        &encode(&expired.peer.binding).unwrap(),
        &expired.peer.scope,
        |m| sign(&expired.peer.keys()?, m),
    )
    .unwrap();
    assert!(expired.review(&v, selection).is_err());
    let duplicate = a.review(&v, selection).unwrap();
    let review = a.review(&v, selection).unwrap();
    assert!(write(&v, || review.issue(&v, &stale_approval(&v))).is_err());
    a.approve(&v, selection);
    assert!(write(&v, || duplicate.issue(&v, &approval(&v))).is_err());
    assert!(b.peer.package(&a.row).is_err());
    assert!(a.local.credential_count().unwrap() == 0);
    assert!(a.local.get_credential("selected").is_err());
    assert!(a.local.decrypt_credential_value("selected").is_err());
}

#[test]
fn independent_permissions_unknown_policy_and_local_collisions() {
    if !isolated("independent_permissions_unknown_policy_and_local_collisions") {
        return;
    }
    let v = vault();
    let owner = authority(&v);
    for name in ["list", "copy", "ask", "send", "both"] {
        add(&v, name, Some(AccessRing::Routine));
    }
    add(&v, "critical", Some(AccessRing::Critical));
    add(&v, "unclassified", None);
    let mut a = Device::new(&owner, "A", ALL);
    assert!(Rights::parse("use,use").is_err() && Rights::parse("owner").is_err());
    assert!(a.review(&v, &[spec("critical", ALL)]).is_err());
    assert!(a.review(&v, &[spec("unclassified", "use")]).is_err());
    let mut bad = spec("send", "use");
    bad.target = "https://other.example.test/v1".into();
    assert!(a.review(&v, &[bad]).is_err());
    let view = a.approve(
        &v,
        &[
            spec("list", "discover"),
            spec("copy", "replicate"),
            spec("ask", "request"),
            spec("send", "use"),
            spec("both", ALL),
            spec("unclassified", ALL),
        ],
    );
    let grants = &view["grants"];
    assert!(!view.to_string().contains(SECRET));
    assert_eq!(grants[0]["name"], "list");
    assert_eq!(grants[0]["replicated"], false);
    assert!(grants[1]["name"].is_null() && grants[1]["target"].is_null());
    assert_eq!(grants[1]["replicated"], true);
    assert_eq!(grants[5]["status"], "owner_confirmation_required");
    let grant = |i: usize| grants[i]["grant"].as_str().unwrap();
    for i in 0..3 {
        assert!(Use::start(&a.peer, &a.row, grant(i), TARGET, "https-get", false).is_err());
    }
    assert!(Use::start(&a.peer, &a.row, grant(3), TARGET, "https-get", true).is_err());
    assert!(Use::start(&a.peer, &a.row, grant(4), ORIGIN, "https-get", false).is_err());
    assert!(Use::start(&a.peer, &a.row, grant(4), TARGET, "browser-fill", false).is_err());
    let _ask = a.start(grant(2), true);
    assert!(a.answer(&v, Some(&approval(&v))).is_err());
    let send = a.start(grant(3), false);
    let reply = a.answer(&v, None).unwrap();
    assert!(a.answer(&v, None).is_err());
    check_output(a.collect(send, &reply).unwrap());
    let pending = a.start(grant(4), false);
    let reply = a.answer(&v, None).unwrap();
    add(&a.local, "both", Some(AccessRing::Critical));
    assert!(a.collect(pending, &reply).is_err());
    let pending = a.start(grant(3), false);
    let reply = a.answer(&v, None).unwrap();
    a.local
        .db()
        .execute(
            "UPDATE vault_meta SET value='future' WHERE key='access_ring_policy'",
            [],
        )
        .unwrap();
    assert!(a.collect(pending, &reply).is_err());
    assert!(write(&a.local, || a.peer.synchronize(&a.local, &a.row)).is_err());
}

#[test]
fn critical_use_spends_one_approval_and_returns_only_owner_status() {
    if !isolated("critical_use_spends_one_approval_and_returns_only_owner_status") {
        return;
    }
    let v = vault();
    let owner = authority(&v);
    add(&v, "owner-only", Some(AccessRing::Critical));
    let mut a = Device::new(&owner, "A", ALL);
    for permissions in ["replicate", ALL, "use", "discover,use"] {
        assert!(a.review(&v, &[spec("owner-only", permissions)]).is_err());
    }
    let view = a.approve(&v, &[spec("owner-only", "request,use")]);
    let grant = &view["grants"][0];
    assert!(grant["name"].is_null() && grant["target"].is_null());
    assert_eq!(grant["replicated"], false);
    assert_eq!(grant["status"], "owner_confirmation_required");
    let id = grant["grant"].as_str().unwrap();
    assert!(Use::start(&a.peer, &a.row, id, TARGET, "browser-fill", false).is_err());
    let pending = a.start(id, false);
    let d = a.open(&v).unwrap();
    assert!(d.requires_presence() && d.owner_executes());
    assert!(a.answer(&v, None).is_err() && a.answer(&v, Some(&approval(&v))).is_err());
    let stale = stale_approval(&v);
    assert!(d.claim(&v, &a.row, &stale).is_err());
    assert!(d.prepare_owner_get(&v, &a.row, &stale).is_err());
    let claim = d.claim(&v, &a.row, &approval(&v)).unwrap();
    assert_eq!(claim["sequence"], a.row.sequence);
    assert!(!claim.to_string().contains(SECRET));
    a.row.sequence += 1;
    assert!(d.prepare_owner_get(&v, &a.row, &approval(&v)).is_err());
    a.row.sequence -= 1;
    let (request, _) = write(&v, || d.prepare_owner_get(&v, &a.row, &approval(&v))).unwrap();
    assert!(request.header_value.as_str() == format!("Bearer {SECRET}"));
    assert!(request.url.as_str() == TARGET && request.api.is_none() && request.body.is_none());
    assert!(d.prepare_owner_get(&v, &a.row, &approval(&v)).is_err());
    assert!(a.open(&v).is_err());
    let result = d.status(&v, &a.row, 204).unwrap();
    assert!(!result.to_string().contains(SECRET));
    a.row.answer_until = result["expires"].as_i64();
    let reply = result["answer"].as_str().unwrap();
    assert!(matches!(
        a.collect(pending, reply).unwrap(),
        Released::Status(204)
    ));
    let next = a.start(id, false);
    assert!(a.collect(next, reply).is_err());
    let next = a.open(&v).unwrap();
    assert!(next.claim(&v, &a.row, &approval(&v)).is_ok());
    v.remove_credential("owner-only").unwrap();
    assert!(next.prepare_owner_get(&v, &a.row, &approval(&v)).is_err());
    assert!(a.local.get_credential("owner-only").is_err());
}

#[test]
fn data_recovery_pins_selection_and_never_restores_authority() {
    if !isolated("data_recovery_pins_selection_and_never_restores_authority") {
        return;
    }
    use crate::sharing::{export_credential, recovery::recover};
    const MASTER: &str = "synthetic-replacement-password";
    const PHRASE: &str = "synthetic-separate-export-passphrase";
    let source = vault();
    authority(&source);
    add(&source, "chosen", Some(AccessRing::Restricted));
    add(&source, "other", Some(AccessRing::Routine));
    let dir = tempfile::tempdir().unwrap();
    let [chosen, other] = ["chosen", "other"].map(|name| {
        let file = dir.path().join(format!("{name}.wkcred"));
        export_credential(&source, name, PHRASE, file.to_str().unwrap()).unwrap();
        file.into_os_string().into_string().unwrap()
    });
    drop(Vault::init(MASTER).unwrap());
    let dest = Vault::open_with_session().unwrap();
    let single = std::slice::from_ref(&chosen);
    assert!(
        recover(&dest, single, "incorrect", &mut |_| panic!(
            "unauthenticated material reached review"
        ))
        .is_err()
    );
    assert!(
        recover(&dest, single, PHRASE, &mut |_| Ok(Zeroizing::new(
            "wrong password".into()
        )))
        .is_err()
    );
    // A collision late in the batch must roll back the first insert.
    assert!(
        recover(
            &dest,
            &[chosen.clone(), chosen.clone()],
            PHRASE,
            &mut |_| Ok(Zeroizing::new(MASTER.into()))
        )
        .is_err()
    );
    assert_eq!(dest.credential_count().unwrap(), 0);
    let result = recover(&dest, single, PHRASE, &mut |review| {
        assert!(review["restore_data_only"][0]["name"] == "chosen");
        assert!(!review.to_string().contains(SECRET));
        std::fs::copy(&other, &chosen).unwrap();
        Ok(Zeroizing::new(MASTER.into()))
    })
    .unwrap();
    assert!(
        result["recovered"] == 1
            && result["device_grants"] == false
            && result["relay_ownership"] == false
    );
    let c = dest.get_credential("chosen").unwrap();
    assert!(dest.transport_access_ring(&c.id).unwrap() == AccessRing::Restricted);
    assert!(dest.decrypt_credential_value("chosen").unwrap() == SECRET);
    assert!(dest.get_credential("other").is_err() && !dest.relay_device_configured().unwrap());
    assert!(dest.device_record::<Peer>(PEER).unwrap().is_none());
    assert!(
        recover(&dest, single, PHRASE, &mut |_| panic!(
            "vault already in use"
        ))
        .is_err()
    );
}

#[test]
fn custody_rewrap_requires_the_new_key_and_rejects_lost_writes() {
    if !isolated("custody_rewrap_requires_the_new_key_and_rejects_lost_writes") {
        return;
    }
    let mut v = vault();
    let owner = authority(&vault());
    let scope = Scope {
        label: "Private peer label".into(),
        project: "default".into(),
        partition: "personal".into(),
        permissions: Rights::parse(ALL).unwrap(),
    };
    let peer = write(&v, || Peer::prepare(&v, &owner, ENDPOINT, scope)).unwrap();
    let bytes = |v: &Vault| {
        v.db()
            .query_row(
                "SELECT sealed FROM device_custody WHERE id=?1",
                [PEER],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .unwrap()
    };
    let before = bytes(&v);
    for marker in [peer.scope.label.as_bytes(), peer.secret.as_slice()] {
        assert!(!before.windows(marker.len()).any(|part| part == marker));
    }
    let next = random_32().unwrap();
    write(&v, || {
        crate::core::device_store::rewrap(v.db(), v.ensure_unlocked()?, &next)
    })
    .unwrap();
    assert!(Peer::load(&v, &owner, ENDPOINT).is_err());
    v.master_key = Some(*next);
    assert!(bytes(&v) != before);
    let reopened = Peer::load(&v, &owner, ENDPOINT).unwrap();
    assert!(reopened.binding == peer.binding && reopened.code().unwrap() == peer.code().unwrap());
    v.db()
        .execute_batch(
            "CREATE TEMP TRIGGER ignore_custody BEFORE UPDATE ON device_custody
        BEGIN SELECT RAISE(IGNORE); END;
        CREATE TEMP TRIGGER ignore_remove BEFORE DELETE ON device_custody
        BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    assert!(write(&v, || v.store_device_record(PEER, &peer)).is_err());
    assert!(write(&v, || Peer::forget(&v)).is_err());
    assert!(Peer::load(&v, &owner, ENDPOINT).is_ok());
}

#[test]
fn both_sides_recheck_policy_at_release() {
    if !isolated("both_sides_recheck_policy_at_release") {
        return;
    }
    let v = vault();
    let owner = authority(&v);
    add(&v, "selected", Some(AccessRing::Routine));
    let mut a = Device::new(&owner, "A", ALL);
    let grants = [spec("selected", ALL)];
    let view = a.approve(&v, &grants);
    let grant = view["grants"][0]["grant"].as_str().unwrap();
    let pending = a.start(grant, false);
    let reply = a.answer(&v, None).unwrap();
    let mut b = Device::new(&owner, "B", ALL);
    let other = b.approve(&v, &grants);
    let _next = b.start(other["grants"][0]["grant"].as_str().unwrap(), false);
    let reviewed = b.open(&v).unwrap();
    let policy = crate::policy::policies_path();
    let rule = "[[policy]]\nname='narrow access'\ncredential='selected'\n";
    std::fs::write(
        &policy,
        format!("{rule}denied_hosts=['api.example.test']\n"),
    )
    .unwrap();
    assert!(write(&v, || reviewed.release(&v, &b.row, None)).is_err());
    assert!(a.review(&v, &grants).is_err());
    // The pending response is authentic for its original sequence, but the
    // recipient must still re-evaluate the newly narrowed local policy.
    assert!(a.collect(pending, &reply).is_err());
    for suffix in [
        "rate_limit='1/minute'\n",
        "agent='spoofed-label'\ndeny=true\n",
        "invalid = [",
    ] {
        std::fs::write(&policy, format!("{rule}{suffix}")).unwrap();
        assert!(a.review(&v, &grants).is_err());
    }
}

#[test]
fn stale_ring_auth_revocation_rotations_and_one_use_keys() {
    if !isolated("stale_ring_auth_revocation_rotations_and_one_use_keys") {
        return;
    }
    let v = vault();
    let owner = authority(&v);
    add(&v, "selected", Some(AccessRing::Routine));
    v.register_auth(
        "default",
        "selected",
        AuthRegistration {
            provider: "synthetic".into(),
            account: "test-account".into(),
            origins: vec![ORIGIN.into()],
            provider_expiry: ProviderExpiry::NonExpiring,
            use_until: Some(Utc::now() + chrono::Duration::hours(1)),
        },
    )
    .unwrap();
    let spec = &[spec("selected", ALL)];
    let mut a = Device::new(&owner, "A", ALL);
    let mut b = Device::new(&owner, "B", ALL);
    let view = a.approve(&v, spec);
    let id = view["grants"][0]["grant"].as_str().unwrap();
    let other = b.approve(&v, spec);
    let other_id = other["grants"][0]["grant"].as_str().unwrap();
    let a_use = a.start(id, false);
    let b_use = b.start(other_id, false);
    let a_reply = a.answer(&v, None).unwrap();
    let b_reply = b.answer(&v, None).unwrap();
    assert!(a.collect(a_use, &b_reply).is_err());
    assert!(b.collect(b_use, &a_reply).is_err());
    let old = a.start(id, false);
    let old_reply = a.answer(&v, None).unwrap();
    let in_flight = a.start(id, false);
    let decision = a.open(&v).unwrap();
    let rotation = a.review(&v, spec).unwrap();
    assert_eq!(rotation.audit_context(), (a.row.id.as_str(), "rotate"));
    let upload = write(&v, || rotation.issue(&v, &approval(&v))).unwrap();
    assert!(
        write(&v, || owner
            .discard_cancelled_grant(&v, ENDPOINT, &a.row.id))
        .is_err()
    );
    assert!(write(&v, || decision.release(&v, &a.row, None)).is_err());
    assert!(a.open(&v).is_err());
    assert!(upload == a.row.resume(&v, &a.peer.binding).unwrap());
    let next = a.apply(upload);
    assert!(a.collect(old, &old_reply).is_err() && a.collect(in_flight, &old_reply).is_err());
    assert!(Use::start(&a.peer, &a.row, id, TARGET, "https-get", false).is_err());
    let next_id = next["grants"][0]["grant"].as_str().unwrap();
    let _pending = a.start(next_id, false);
    let _b = b.start(other_id, false);
    write(&v, || v.remove_device_record(&b.row.id)).unwrap();
    assert!(b.open(&v).is_err());
    let survivor = a.answer(&v, None).unwrap();
    check_output(a.collect(_pending, &survivor).unwrap());
    let _before = a.start(next_id, false);
    let decision = a.open(&v).unwrap();
    // Simulate a second writer committing immediately after review.
    v.db()
        .execute(
            "UPDATE credentials SET updated_at='2030-01-01T00:00:00Z' WHERE name='selected'",
            [],
        )
        .unwrap();
    assert!(write(&v, || decision.release(&v, &a.row, None)).is_err());
    let after = a.approve(&v, spec);
    let pending = a.start(after["grants"][0]["grant"].as_str().unwrap(), false);
    let reply = a.answer(&v, None).unwrap();
    a.row.answer_until = Some(now());
    assert!(a.collect(pending, &reply).is_err());
    let _pending = a.start(after["grants"][0]["grant"].as_str().unwrap(), false);
    let decision = a.open(&v).unwrap();
    v.revoke_auth("default", "selected").unwrap();
    assert!(write(&v, || decision.release(&v, &a.row, None)).is_err());
    assert!(a.review(&v, spec).is_err());
}

#[test]
fn restricted_browser_delivery_binds_exact_origin_and_fresh_confirmation() {
    if !isolated("restricted_browser_delivery_binds_exact_origin_and_fresh_confirmation") {
        return;
    }
    let v = vault();
    let owner = authority(&v);
    v.generate_website_login(GenerateWebsiteLoginRequest {
        name: "site",
        username: "synthetic@example.test",
        url: ORIGIN,
        project: Some("default"),
        partition: None,
        review_at: None,
        length: None,
        symbols: true,
    })
    .unwrap();
    let mut a = Device::new(&owner, "A", ALL);
    let mut selection = spec("site", ALL);
    assert!(a.review(&v, std::slice::from_ref(&selection)).is_err());
    selection.target = ORIGIN.into();
    assert!(a.review(&v, std::slice::from_ref(&selection)).is_err());
    v.set_credential_lifecycle("site", crate::core::LIFECYCLE_ACTIVE, Some("default"))
        .unwrap();
    selection.target = TARGET.into();
    assert!(a.review(&v, std::slice::from_ref(&selection)).is_err());
    selection.target = ORIGIN.into();
    let view = a.approve(&v, &[selection]);
    let id = view["grants"][0]["grant"].as_str().unwrap();
    assert!(Use::start(&a.peer, &a.row, id, TARGET, "browser-fill", false).is_err());
    let (pending, fields) = Use::start(&a.peer, &a.row, id, ORIGIN, "browser-fill", false).unwrap();
    a.row.sequence += 1;
    a.row.challenge = Some(fields["challenge"].as_str().unwrap().into());
    a.row.challenge_until = fields["expires"].as_i64();
    assert!(a.open(&v).unwrap().requires_presence());
    assert!(a.answer(&v, None).is_err());
    assert!(a.answer(&v, Some(&stale_approval(&v))).is_err());
    let replay = a.open(&v).unwrap();
    let reply = a.answer(&v, Some(&approval(&v))).unwrap();
    let Released::Login(login) = a.collect(pending, &reply).unwrap() else {
        panic!("wrong delivery")
    };
    assert!(login.username == "synthetic@example.test" && !login.password.is_empty());
    assert!(write(&v, || replay.release(&v, &a.row, Some(&approval(&v)))).is_err());
    assert!(a.local.credential_count().unwrap() == 0);
}
