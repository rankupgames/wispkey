use std::path::{Path, PathBuf};

use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHasher};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use crate::core::secure_files;

use super::access_ring::insert_access_ring_policy;
use super::rows::table_has_column;
use super::{CURRENT_SCHEMA_VERSION, Result, Vault, VaultError};

// A savepoint composes with backup restore's existing transaction. Releasing
// it never commits the caller's transaction; errors/unwinds roll back this step.
// rusqlite's public Savepoint constructor requires &mut Connection, while the
// migration API intentionally accepts the shared connection owned by restore.
struct MigrationSavepoint<'a> {
    db: &'a Connection,
    released: bool,
}

impl<'a> MigrationSavepoint<'a> {
    fn begin(db: &'a Connection) -> rusqlite::Result<Self> {
        db.execute_batch("SAVEPOINT wispkey_schema_migration")?;
        Ok(Self {
            db,
            released: false,
        })
    }

    fn commit(mut self) -> rusqlite::Result<()> {
        self.db.execute_batch("RELEASE wispkey_schema_migration")?;
        self.released = true;
        Ok(())
    }
}

impl Drop for MigrationSavepoint<'_> {
    fn drop(&mut self) {
        if !self.released {
            let _ = self.db.execute_batch(
                "ROLLBACK TO wispkey_schema_migration; RELEASE wispkey_schema_migration",
            );
        }
    }
}

impl Vault {
    pub fn vault_dir() -> PathBuf {
        let dir = std::env::var_os("WISPKEY_VAULT_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if crate::IS_DEV {
                    Self::default_vault_dir().with_file_name(".wispkey-dev")
                } else {
                    Self::default_vault_dir()
                }
            });
        if let Err(error) = Self::check_dev_directory(&dir) {
            eprintln!("WispKey Dev: {error}\nRecovery: wispkey --help");
            std::process::exit(2);
        }
        dir
    }

    /// Keep the installed owner path distinct even for login and unlock checks.
    pub(crate) fn default_vault_dir() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".wispkey")
    }

    pub(crate) fn check_dev_directory(dir: &Path) -> Result<()> {
        if !crate::IS_DEV {
            return Ok(());
        }
        let denied = VaultError::AuthRejected(
            "use ~/.wispkey-dev or a disposable test directory under the system temporary directory",
        );
        let Some(home) = dirs::home_dir() else {
            return Err(denied);
        };
        if !dir.is_absolute()
            || dir.components().any(|part| {
                part == std::path::Component::ParentDir
                    || part.as_os_str().eq_ignore_ascii_case(".wispkey")
            })
        {
            return Err(denied);
        }
        // Resolve existing ancestors before creating any directories or opening SQLite.
        let Some(parent) = dir.ancestors().find(|path| path.exists()) else {
            return Err(denied);
        };
        let resolved = parent
            .canonicalize()?
            .join(dir.strip_prefix(parent).expect("ancestor"));
        let home = home.canonicalize()?;
        let dev = home.join(".wispkey-dev");
        let temporary = std::env::temp_dir().canonicalize()?;
        if resolved
            .components()
            .any(|part| part.as_os_str().eq_ignore_ascii_case(".wispkey"))
            || resolved == home
            || dir.is_symlink()
            || !(resolved.starts_with(&dev)
                || (resolved != temporary && resolved.starts_with(&temporary)))
            || dir.join("vault.db").is_symlink()
        {
            return Err(denied);
        }
        Ok(())
    }

    pub(super) fn db_path() -> PathBuf {
        Self::vault_dir().join("vault.db")
    }

    pub(super) fn session_path() -> PathBuf {
        Self::vault_dir().join("session")
    }

    /// Whether the vault database file already exists on disk.
    #[must_use]
    pub fn exists() -> bool {
        Self::db_path().exists()
    }

    /// Creates a new vault on disk with schema, default project/partition, and an unlocked session.
    pub fn init(password: &str) -> Result<Self> {
        let vault_dir = Self::vault_dir();
        let db_path = Self::db_path();
        let lifecycle_lease = shared_lifecycle_lease(&vault_dir)?;

        if db_path.exists() {
            return Err(VaultError::AlreadyExists(db_path));
        }

        secure_files::ensure_private_directory(&vault_dir)?;

        let db = Connection::open(&db_path)?;
        harden_db_file(&db_path)?;
        Self::create_schema(&db)?;

        let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
        let argon2 = Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(65536, 3, 4, Some(32)).expect("valid argon2 params"),
        );
        let password_hash = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| VaultError::Encryption(e.to_string()))?
            .to_string();

        db.execute(
            "INSERT INTO vault_meta (key, value) VALUES ('password_hash', ?1)",
            params![password_hash],
        )?;
        db.execute(
            "INSERT INTO vault_meta (key, value) VALUES ('version', ?1)",
            params![CURRENT_SCHEMA_VERSION],
        )?;
        db.execute(
            "INSERT INTO vault_meta (key, value) VALUES ('created_at', ?1)",
            params![Utc::now().to_rfc3339()],
        )?;
        insert_access_ring_policy(&db)?;
        // A newly created audit table contains no legacy tokens. Initialize its
        // marker now so concurrent first opens do not both need to write it.
        crate::core::audit::redact_legacy_audit_tokens(&db)?;

        let now = Utc::now().to_rfc3339();
        db.execute(
			"INSERT INTO projects (id, name, description, created_at, updated_at) VALUES ('default', 'default', 'Default project', ?1, ?2)",
			params![now, now],
		)?;
        db.execute(
            "INSERT INTO partitions (id, name, description, project_id, created_at, updated_at) VALUES ('personal', 'personal', '', 'default', ?1, ?2)",
            params![now, now],
        )?;

        let master_key = Self::derive_key(password, salt.as_ref());

        let vault = Self {
            db,
            master_key: Some(master_key),
            session_timeout_override: None,
            loaded_session: None.into(),
            _lifecycle_lease: Some(lifecycle_lease),
        };
        vault.write_session()?;

        tracing::info!("Vault created at {}", db_path.display());
        Ok(vault)
    }

    /// Opens an existing vault database without loading or verifying a session (locked until [`Self::unlock`]).
    pub fn open() -> Result<Self> {
        let db_path = Self::db_path();
        let vault_dir = Self::vault_dir();
        if !vault_dir.exists() {
            return Err(VaultError::NotFound);
        }
        let lifecycle_lease = shared_lifecycle_lease(&vault_dir)?;
        if !db_path.exists() {
            return Err(VaultError::NotFound);
        }
        let db = Connection::open(&db_path)?;
        harden_db_file(&db_path)?;
        Self::migrate_schema(&db)?;
        Ok(Self {
            db,
            master_key: None,
            session_timeout_override: None,
            loaded_session: None.into(),
            _lifecycle_lease: Some(lifecycle_lease),
        })
    }

    /// Opens the vault and restores the master key from a valid, non-expired session file if present.
    pub fn open_with_session() -> Result<Self> {
        let mut vault = Self::open()?;
        vault.load_session()?;
        Ok(vault)
    }

    /// Like [`Self::open_with_session`], but returns `None` instead of waiting
    /// while another process holds the session lock, such as a Touch ID scan.
    pub(crate) fn try_open_with_session() -> Result<Option<Self>> {
        let mut vault = Self::open()?;
        Ok(vault.try_load_session()?.then_some(vault))
    }

    pub(crate) fn migrate_schema(db: &Connection) -> Result<()> {
        let version: String = db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'version'",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "1".to_string());

        // Most opens need no schema writes or repeated version probes. Read
        // errors (including SQLITE_BUSY) must never select an older migration.
        if version == CURRENT_SCHEMA_VERSION {
            crate::core::audit::redact_legacy_audit_tokens(db)?;
            return Ok(());
        }

        if version.as_str() == "1" {
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS partitions (
					id TEXT PRIMARY KEY,
					name TEXT UNIQUE NOT NULL,
					description TEXT NOT NULL DEFAULT '',
					created_at TEXT NOT NULL,
					updated_at TEXT NOT NULL
				);",
            )?;

            let now = Utc::now().to_rfc3339();
            db.execute(
				"INSERT OR IGNORE INTO partitions (id, name, description, created_at, updated_at) VALUES ('personal', 'personal', '', ?1, ?2)",
				params![now, now],
			)?;

            db.execute(
                "ALTER TABLE credentials ADD COLUMN partition_id TEXT REFERENCES partitions(id)",
                [],
            )?;

            db.execute(
                "UPDATE credentials SET partition_id = 'personal' WHERE partition_id IS NULL",
                [],
            )?;
            db.execute(
                "UPDATE vault_meta SET value = '2' WHERE key = 'version'",
                [],
            )?;
        }

        let version: String = db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'version'",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "2".to_string());

        if version.as_str() == "2" {
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS projects (
					id TEXT PRIMARY KEY,
					name TEXT UNIQUE NOT NULL,
					description TEXT NOT NULL DEFAULT '',
					created_at TEXT NOT NULL,
					updated_at TEXT NOT NULL
				);",
            )?;

            let now = Utc::now().to_rfc3339();
            db.execute(
				"INSERT OR IGNORE INTO projects (id, name, description, created_at, updated_at) VALUES ('default', 'default', 'Default project', ?1, ?2)",
				params![now, now],
			)?;

            let has_project_id = table_has_column(db, "partitions", "project_id")?;

            if !has_project_id {
                db.execute(
                    "ALTER TABLE partitions ADD COLUMN project_id TEXT REFERENCES projects(id)",
                    [],
                )?;
            }

            db.execute(
                "UPDATE partitions SET project_id = 'default' WHERE project_id IS NULL",
                [],
            )?;

            let has_project_name = table_has_column(db, "audit_log", "project_name")?;

            if !has_project_name {
                db.execute("ALTER TABLE audit_log ADD COLUMN project_name TEXT", [])?;
            }

            db.execute(
                "UPDATE vault_meta SET value = '3' WHERE key = 'version'",
                [],
            )?;
        }

        let version: String = db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'version'",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "3".to_string());

        if version.as_str() == "3" {
            let has_description = table_has_column(db, "credentials", "description")?;

            if !has_description {
                db.execute(
                    "ALTER TABLE credentials ADD COLUMN description TEXT NOT NULL DEFAULT ''",
                    [],
                )?;
            }

            db.execute(
                "UPDATE vault_meta SET value = '4' WHERE key = 'version'",
                [],
            )?;
        }

        let version: String = db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'version'",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "4".to_string());

        if version.as_str() == "4" {
            db.execute(
                "UPDATE partitions SET project_id = 'default' WHERE project_id IS NULL",
                [],
            )?;

            db.execute_batch(
                "PRAGMA foreign_keys = OFF;
                CREATE TABLE IF NOT EXISTS partitions_v5 (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    project_id TEXT NOT NULL REFERENCES projects(id),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(project_id, name)
                );
                INSERT OR IGNORE INTO partitions_v5 (id, name, description, project_id, created_at, updated_at)
                    SELECT id, name, description, COALESCE(project_id, 'default'), created_at, updated_at
                    FROM partitions;
                DROP TABLE partitions;
                ALTER TABLE partitions_v5 RENAME TO partitions;
                PRAGMA foreign_keys = ON;",
            )?;

            let now = Utc::now().to_rfc3339();
            let mut stmt = db.prepare(
                "SELECT id FROM projects WHERE id NOT IN (
                    SELECT project_id FROM partitions WHERE name = 'personal'
                )",
            )?;
            let project_ids = stmt
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            drop(stmt);

            for project_id in project_ids {
                db.execute(
                    "INSERT INTO partitions (id, name, description, project_id, created_at, updated_at) VALUES (?1, 'personal', '', ?2, ?3, ?4)",
                    params![Uuid::new_v4().to_string(), project_id, now, now],
                )?;
            }

            db.execute(
                "UPDATE vault_meta SET value = ?1 WHERE key = 'version'",
                params!["5"],
            )?;
        }

        let version: String = db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'version'",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "5".to_string());

        if version.as_str() == "5" {
            db.execute_batch(
                "PRAGMA foreign_keys = OFF;
                CREATE TABLE IF NOT EXISTS credentials_v6 (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    credential_type TEXT NOT NULL,
                    encrypted_value TEXT NOT NULL,
                    wisp_token TEXT UNIQUE NOT NULL,
                    hosts TEXT NOT NULL DEFAULT '',
                    tags TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_used_at TEXT,
                    partition_id TEXT REFERENCES partitions(id)
                );
                INSERT INTO credentials_v6 (id, name, description, credential_type, encrypted_value, wisp_token, hosts, tags, created_at, updated_at, last_used_at, partition_id)
                    SELECT id, name, description, credential_type, encrypted_value, wisp_token, hosts, tags, created_at, updated_at, last_used_at, partition_id
                    FROM credentials;
                DROP TABLE credentials;
                ALTER TABLE credentials_v6 RENAME TO credentials;
                PRAGMA foreign_keys = ON;",
            )?;

            db.execute(
                "UPDATE vault_meta SET value = ?1 WHERE key = 'version'",
                params!["6"],
            )?;
        }

        let version: String = db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'version'",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "6".to_string());

        if version.as_str() == "6" {
            create_instance_tables(db)?;
            db.execute(
                "UPDATE vault_meta SET value = ?1 WHERE key = 'version'",
                params!["7"],
            )?;
        }

        let version: String = db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'version'",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "7".to_string());

        if version.as_str() == "7" {
            create_bootstrap_token_table(db)?;
            db.execute(
                "UPDATE vault_meta SET value = ?1 WHERE key = 'version'",
                params!["8"],
            )?;
        }

        let version: String = db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'version'",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "8".to_string());

        if version.as_str() == "8" {
            if !table_has_column(db, "instances", "secret_rotated_at")? {
                db.execute(
                    "ALTER TABLE instances ADD COLUMN secret_rotated_at TEXT",
                    [],
                )?;
            }
            if !table_has_column(db, "instances", "previous_secret_hash")? {
                db.execute(
                    "ALTER TABLE instances ADD COLUMN previous_secret_hash TEXT",
                    [],
                )?;
            }
            if !table_has_column(db, "instances", "previous_secret_expires_at")? {
                db.execute(
                    "ALTER TABLE instances ADD COLUMN previous_secret_expires_at TEXT",
                    [],
                )?;
            }
            db.execute(
                "UPDATE instances SET secret_rotated_at = created_at WHERE secret_rotated_at IS NULL",
                [],
            )?;
            db.execute(
                "UPDATE vault_meta SET value = ?1 WHERE key = 'version'",
                params!["9"],
            )?;
        }

        let version: String = db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'version'",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "9".to_string());

        if version.as_str() == "9" {
            if !table_has_column(db, "instance_scopes", "credential_id")? {
                db.execute(
                    "ALTER TABLE instance_scopes ADD COLUMN credential_id TEXT REFERENCES credentials(id) ON DELETE CASCADE",
                    [],
                )?;
            }
            if !table_has_column(db, "access_requests", "credential_id")? {
                db.execute(
                    "ALTER TABLE access_requests ADD COLUMN credential_id TEXT REFERENCES credentials(id) ON DELETE CASCADE",
                    [],
                )?;
            }
            db.execute(
                "UPDATE instance_scopes
                 SET credential_id = (
                     SELECT c.id FROM credentials c
                     WHERE c.name = instance_scopes.scope_value
                     LIMIT 1
                 )
                 WHERE scope_type = 'credential'
                   AND credential_id IS NULL
                   AND 1 = (
                       SELECT COUNT(*) FROM credentials c
                       WHERE c.name = instance_scopes.scope_value
                   )",
                [],
            )?;
            db.execute(
                "UPDATE access_requests
                 SET credential_id = (
                     SELECT c.id FROM credentials c
                     WHERE c.name = access_requests.credential_name
                     LIMIT 1
                 )
                 WHERE credential_id IS NULL
                   AND 1 = (
                       SELECT COUNT(*) FROM credentials c
                       WHERE c.name = access_requests.credential_name
                   )",
                [],
            )?;
            db.execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_instance_scopes_credential_id
                    ON instance_scopes(instance_id, credential_id);
                 CREATE INDEX IF NOT EXISTS idx_access_requests_credential_id
                    ON access_requests(instance_id, credential_id, status);",
            )?;
            db.execute(
                "UPDATE vault_meta SET value = ?1 WHERE key = 'version'",
                params!["10"],
            )?;
        }

        let version: String = db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = 'version'",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "10".to_string());

        if version.as_str() == "10" {
            if !table_has_column(db, "credentials", "origin")? {
                db.execute(
                    "ALTER TABLE credentials ADD COLUMN origin TEXT NOT NULL DEFAULT ''",
                    [],
                )?;
            }
            if !table_has_column(db, "credentials", "lifecycle_state")? {
                db.execute(
                    "ALTER TABLE credentials ADD COLUMN lifecycle_state TEXT NOT NULL DEFAULT 'active'",
                    [],
                )?;
            }
            if !table_has_column(db, "credentials", "review_at")? {
                db.execute("ALTER TABLE credentials ADD COLUMN review_at TEXT", [])?;
            }
            db.execute(
                "UPDATE vault_meta SET value = ?1 WHERE key = 'version'",
                params!["11"],
            )?;
        }

        let version: String = db.query_row(
            "SELECT value FROM vault_meta WHERE key = 'version'",
            [],
            |row| row.get(0),
        )?;
        if version == "11" {
            super::browser::create_schema(db)?;
            db.execute(
                "UPDATE vault_meta SET value = ?1 WHERE key = 'version'",
                params!["12"],
            )?;
        }

        let version: String = db.query_row(
            "SELECT value FROM vault_meta WHERE key = 'version'",
            [],
            |row| row.get(0),
        )?;
        if version == "12" {
            let migration = MigrationSavepoint::begin(db)?;
            super::operation_grants::create_schema(db)?;
            db.execute(
                "UPDATE vault_meta SET value = ?1 WHERE key = 'version'",
                ["13"],
            )?;
            migration.commit()?;
        }

        let version: String = db.query_row(
            "SELECT value FROM vault_meta WHERE key='version'",
            [],
            |row| row.get(0),
        )?;
        if version == "13" {
            let migration = MigrationSavepoint::begin(db)?;
            super::auth::create_schema(db)?;
            super::signup::create_schema(db)?;
            db.execute("UPDATE vault_meta SET value=?1 WHERE key='version'", ["15"])?;
            migration.commit()?;
        } else if version == "14" {
            let migration = MigrationSavepoint::begin(db)?;
            super::signup::create_schema(db)?;
            db.execute("UPDATE vault_meta SET value=?1 WHERE key='version'", ["15"])?;
            migration.commit()?;
        } else if !matches!(
            version.as_str(),
            "15" | "16" | "17" | "18" | "19" | "20" | "21"
        ) && version != CURRENT_SCHEMA_VERSION
        {
            return Err(VaultError::AuthRejected("unsupported vault schema"));
        }

        let version: String = db.query_row(
            "SELECT value FROM vault_meta WHERE key='version'",
            [],
            |r| r.get(0),
        )?;
        if version == "15" {
            let migration = MigrationSavepoint::begin(db)?;
            if !table_has_column(db, "browser_fill_requests", "receiver_binding")? {
                db.execute(
                    "ALTER TABLE browser_fill_requests ADD COLUMN receiver_binding TEXT",
                    [],
                )?;
            }
            super::browser_receiver::create_schema(db)?;
            db.execute("UPDATE vault_meta SET value=?1 WHERE key='version'", ["16"])?;
            migration.commit()?;
        }

        let version: String = db.query_row(
            "SELECT value FROM vault_meta WHERE key='version'",
            [],
            |r| r.get(0),
        )?;
        if version == "16" {
            // Existing rows stay NULL, which is restricted: migration never
            // broadens release. The owner classifies routine credentials.
            let migration = MigrationSavepoint::begin(db)?;
            if !table_has_column(db, "credentials", "access_ring")? {
                db.execute("ALTER TABLE credentials ADD COLUMN access_ring TEXT", [])?;
            }
            insert_access_ring_policy(db)?;
            db.execute("UPDATE vault_meta SET value='17' WHERE key='version'", [])?;
            migration.commit()?;
        }

        if matches!(version.as_str(), "16" | "17" | "18") {
            let migration = MigrationSavepoint::begin(db)?;
            super::signing_keys::create_schema(db)?;
            create_instance_tables(db)?;
            super::agent_session::create_schema(db)?;
            db.execute("UPDATE vault_meta SET value='19' WHERE key='version'", [])?;
            migration.commit()?;
        }

        if matches!(version.as_str(), "16" | "17" | "18" | "19") {
            let migration = MigrationSavepoint::begin(db)?;
            super::history::create_schema(db)?;
            db.execute("UPDATE vault_meta SET value='20' WHERE key='version'", [])?;
            migration.commit()?;
        }

        if matches!(version.as_str(), "16" | "17" | "18" | "19" | "20") {
            let migration = MigrationSavepoint::begin(db)?;
            super::certificates::create_schema(db)?;
            db.execute("UPDATE vault_meta SET value='21' WHERE key='version'", [])?;
            migration.commit()?;
        }

        if matches!(version.as_str(), "16" | "17" | "18" | "19" | "20" | "21") {
            let migration = MigrationSavepoint::begin(db)?;
            super::certificates::revocation::create_schema(db)?;
            db.execute(
                "UPDATE vault_meta SET value=?1 WHERE key='version'",
                [CURRENT_SCHEMA_VERSION],
            )?;
            migration.commit()?;
        }

        // Older releases stored reusable capability tokens in audit rows. Remove
        // them on every open so databases do not retain credentials in history.
        if table_has_column(db, "audit_log", "wisp_token")? {
            crate::core::audit::redact_legacy_audit_tokens(db)?;
        }

        Ok(())
    }

    /// Creates an empty vault database file with the current schema and owner-only permissions.
    pub(crate) fn initialize_database_file(path: &Path) -> Result<Connection> {
        if let Some(parent) = path.parent() {
            secure_files::ensure_private_directory(parent)?;
        }
        let db = Connection::open(path)?;
        harden_db_file(path)?;
        Self::create_schema(&db)?;
        Ok(db)
    }

    pub(crate) fn create_schema(db: &Connection) -> Result<()> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS vault_meta (
				key TEXT PRIMARY KEY,
				value TEXT NOT NULL
			);
			CREATE TABLE IF NOT EXISTS projects (
				id TEXT PRIMARY KEY,
				name TEXT UNIQUE NOT NULL,
				description TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL
			);
			CREATE TABLE IF NOT EXISTS partitions (
				id TEXT PRIMARY KEY,
				name TEXT NOT NULL,
				description TEXT NOT NULL DEFAULT '',
				project_id TEXT NOT NULL REFERENCES projects(id),
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				UNIQUE(project_id, name)
				);
				CREATE TABLE IF NOT EXISTS credentials (
					id TEXT PRIMARY KEY,
					name TEXT NOT NULL,
					description TEXT NOT NULL DEFAULT '',
					credential_type TEXT NOT NULL,
					encrypted_value TEXT NOT NULL,
				wisp_token TEXT UNIQUE NOT NULL,
				hosts TEXT NOT NULL DEFAULT '',
				tags TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				last_used_at TEXT,
				partition_id TEXT REFERENCES partitions(id),
				origin TEXT NOT NULL DEFAULT '',
				lifecycle_state TEXT NOT NULL DEFAULT 'active',
				review_at TEXT,
				access_ring TEXT
			);
			CREATE TABLE IF NOT EXISTS audit_log (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				timestamp TEXT NOT NULL,
				event_type TEXT NOT NULL,
				credential_name TEXT,
				wisp_token TEXT,
				target_host TEXT,
				target_path TEXT,
				http_method TEXT,
				response_status INTEGER,
				denied INTEGER NOT NULL DEFAULT 0,
				deny_reason TEXT,
				project_name TEXT
			);",
        )?;
        create_instance_tables(db)?;
        super::agent_session::create_schema(db)?;
        super::signing_keys::create_schema(db)?;
        create_bootstrap_token_table(db)?;
        super::browser::create_schema(db)?;
        super::operation_grants::create_schema(db)?;
        super::auth::create_schema(db)?;
        super::signup::create_schema(db)?;
        super::browser_receiver::create_schema(db)?;
        super::history::create_schema(db)?;
        super::certificates::create_schema(db)?;
        super::certificates::revocation::create_schema(db)?;
        Ok(())
    }
}

/// The stable lock file stays outside the set of restored files. Never unlink
/// it: every cooperating process must lock the same file for the vault lifetime.
fn open_lifecycle_lock(directory: &Path, create: bool) -> Result<Option<std::fs::File>> {
    let path = directory.join("lifecycle.lock");
    if create {
        secure_files::ensure_private_directory(directory)?;
        secure_files::create_private_in_existing_directory(&path, b"")?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        options
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    }
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if !create && error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !file.metadata()?.is_file() || !std::fs::symlink_metadata(&path)?.is_file() {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "vault lifecycle lock must be a regular file",
        )));
    }
    Ok(Some(file))
}

pub(crate) fn shared_lifecycle_lease(directory: &Path) -> Result<std::fs::File> {
    let file = open_lifecycle_lock(directory, true)?.expect("created lifecycle lock");
    fs2::FileExt::try_lock_shared(&file).map_err(lifecycle_lock_error)?;
    ensure_no_incomplete_restore(directory)?;
    Ok(file)
}

/// Actual restores exclude open Vault handles. Dry-run planning shares an
/// existing lease with readers and never creates or hardens target state.
pub(crate) fn restore_lifecycle_lease(
    directory: &Path,
    dry_run: bool,
) -> Result<Option<std::fs::File>> {
    let file = open_lifecycle_lock(directory, !dry_run)?;
    if let Some(file) = file.as_ref() {
        if dry_run {
            fs2::FileExt::try_lock_shared(file).map_err(lifecycle_lock_error)?;
        } else {
            fs2::FileExt::try_lock_exclusive(file).map_err(lifecycle_lock_error)?;
        }
    }
    ensure_no_incomplete_restore(directory)?;
    Ok(file)
}

fn lifecycle_lock_error(error: std::io::Error) -> VaultError {
    if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() {
        VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "vault lifecycle is busy; close open vault processes before restore",
        ))
    } else {
        error.into()
    }
}

pub(crate) fn ensure_no_incomplete_restore(directory: &Path) -> Result<()> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = entry?;
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(".wk-restore-")
            || !entry.file_type()?.is_dir()
        {
            continue;
        }
        match std::fs::symlink_metadata(entry.path().join("restore-in-progress")) {
            Ok(_) => {
                return Err(VaultError::Backup(format!(
                    "unfinished vault restore requires owner recovery; files retained at {}",
                    entry.path().display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn create_instance_tables(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS instances (
            id TEXT PRIMARY KEY,
            name TEXT UNIQUE NOT NULL,
            secret_hash TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            description TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            last_seen_at TEXT,
            secret_rotated_at TEXT NOT NULL,
            previous_secret_hash TEXT,
            previous_secret_expires_at TEXT
        );
        CREATE TABLE IF NOT EXISTS instance_scopes (
            id TEXT PRIMARY KEY,
            instance_id TEXT NOT NULL REFERENCES instances(id) ON DELETE CASCADE,
            scope_type TEXT NOT NULL,
            scope_value TEXT NOT NULL,
            credential_id TEXT REFERENCES credentials(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL,
            UNIQUE(instance_id, scope_type, scope_value)
        );
        CREATE TABLE IF NOT EXISTS access_requests (
            id TEXT PRIMARY KEY,
            instance_id TEXT NOT NULL REFERENCES instances(id) ON DELETE CASCADE,
            credential_name TEXT NOT NULL,
            credential_id TEXT REFERENCES credentials(id) ON DELETE CASCADE,
            status TEXT NOT NULL DEFAULT 'pending',
            reason TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            decided_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_instance_scopes_credential_id
            ON instance_scopes(instance_id, credential_id);
        CREATE INDEX IF NOT EXISTS idx_access_requests_credential_id
            ON access_requests(instance_id, credential_id, status);",
    )?;
    Ok(())
}

fn create_bootstrap_token_table(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS bootstrap_tokens (
            id TEXT PRIMARY KEY,
            token_hash TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            scope_json TEXT NOT NULL DEFAULT '[]',
            max_uses INTEGER,
            used_count INTEGER NOT NULL DEFAULT 0,
            expires_at TEXT,
            status TEXT NOT NULL DEFAULT 'active',
            created_at TEXT NOT NULL
        );",
    )?;
    Ok(())
}

#[cfg(unix)]
pub(super) fn harden_db_file(path: &Path) -> Result<()> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn harden_db_file(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_18_upgrades_once_and_preserves_owner_metadata() {
        let db = Connection::open_in_memory().unwrap();
        Vault::create_schema(&db).unwrap();
        db.execute_batch(
            "DROP TABLE agent_sessions;
            ALTER TABLE instances DROP COLUMN session_only;
            INSERT INTO vault_meta VALUES ('version','18'), ('password_hash','synthetic');",
        )
        .unwrap();
        Vault::migrate_schema(&db).unwrap();
        Vault::migrate_schema(&db).unwrap();
        assert!(table_has_column(&db, "instances", "session_only").unwrap());
        db.prepare("SELECT runner FROM agent_sessions").unwrap();
        for (key, expected) in [
            ("version", CURRENT_SCHEMA_VERSION),
            ("password_hash", "synthetic"),
        ] {
            assert_eq!(
                db.query_row("SELECT value FROM vault_meta WHERE key=?1", [key], |r| {
                    r.get::<_, String>(0)
                })
                .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn schema_read_errors_never_select_legacy_migrations() {
        let db = Connection::open_in_memory().unwrap();
        Vault::create_schema(&db).unwrap();
        db.execute("INSERT INTO vault_meta VALUES ('version', X'FFFF')", [])
            .unwrap();
        assert!(matches!(
            Vault::migrate_schema(&db),
            Err(VaultError::Database(rusqlite::Error::InvalidColumnType(..)))
        ));
        let kind: String = db
            .query_row(
                "SELECT typeof(value) FROM vault_meta WHERE key='version'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            kind, "blob",
            "a read failure must not downgrade or rewrite the schema"
        );
    }
}
