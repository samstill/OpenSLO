use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Store {
    db: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone)]
pub struct SessionRow {
    pub id: String,
    pub sub: String,
    pub sid: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub username: Option<String>,
    pub groups: Vec<String>,
    pub client_id: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub id_token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthRequest {
    #[allow(dead_code)]
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub rd: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct AuditEntry {
    pub sub: String,
    pub sid: Option<String>,
    pub client_id: String,
    pub logged_out_at: i64,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PendingLogout {
    pub id_token_hint: Option<String>,
    pub return_url: String,
}

#[derive(Debug, Clone)]
pub struct PendingWebhook {
    pub id: i64,
    pub app: String,
    pub payload: String,
    pub attempts: i64,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating database directory {}", parent.display()))?;
            }
        }
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                sub TEXT NOT NULL,
                sid TEXT,
                email TEXT,
                name TEXT,
                username TEXT,
                groups TEXT NOT NULL DEFAULT '[]',
                client_id TEXT NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                id_token TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_sub_client ON sessions(sub, client_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_sid ON sessions(sid);

            CREATE TABLE IF NOT EXISTS revocations (
                sub TEXT NOT NULL,
                client_id TEXT NOT NULL,
                logged_out_at INTEGER NOT NULL,
                PRIMARY KEY (sub, client_id)
            );
            CREATE TABLE IF NOT EXISTS revoked_sids (
                sid TEXT PRIMARY KEY,
                logged_out_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth_requests (
                state TEXT PRIMARY KEY,
                nonce TEXT NOT NULL,
                verifier TEXT NOT NULL,
                rd TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS seen_jti (
                jti TEXT PRIMARY KEY,
                exp INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS webhook_outbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                app TEXT NOT NULL,
                payload TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                last_error TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_outbox_due ON webhook_outbox(next_attempt_at);

            CREATE TABLE IF NOT EXISTS pending_logouts (
                token TEXT PRIMARY KEY,
                id_token_hint TEXT,
                return_url TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
            "#,
        )?;
        Ok(Self { db: Arc::new(Mutex::new(conn)) })
    }

    async fn run<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let mut conn = db.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut conn)
        })
        .await
        .context("database task panicked")?
    }

    pub async fn ping(&self) -> bool {
        self.run(|c| Ok(c.query_row("SELECT 1", [], |_| Ok(())).is_ok())).await.unwrap_or(false)
    }

    pub async fn create_auth_request(
        &self,
        state: String,
        nonce: String,
        verifier: String,
        rd: String,
        expires_at: i64,
    ) -> Result<()> {
        self.run(move |c| {
            c.execute(
                "INSERT INTO auth_requests (state, nonce, verifier, rd, expires_at) VALUES (?1,?2,?3,?4,?5)",
                params![state, nonce, verifier, rd, expires_at],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn take_auth_request(&self, state: String) -> Result<Option<AuthRequest>> {
        self.run(move |c| {
            let tx = c.transaction()?;
            let row = tx
                .query_row(
                    "SELECT state, nonce, verifier, rd, expires_at FROM auth_requests WHERE state = ?1",
                    params![state],
                    |r| {
                        Ok(AuthRequest {
                            state: r.get(0)?,
                            nonce: r.get(1)?,
                            verifier: r.get(2)?,
                            rd: r.get(3)?,
                            expires_at: r.get(4)?,
                        })
                    },
                )
                .optional()?;
            tx.execute("DELETE FROM auth_requests WHERE state = ?1", params![state])?;
            tx.commit()?;
            Ok(row)
        })
        .await
    }

    pub async fn create_session(&self, s: SessionRow) -> Result<()> {
        self.run(move |c| {
            let groups = serde_json::to_string(&s.groups).unwrap_or_else(|_| "[]".into());
            c.execute(
                "INSERT INTO sessions (id, sub, sid, email, name, username, groups, client_id, issued_at, expires_at, id_token)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![
                    s.id,
                    s.sub,
                    s.sid,
                    s.email,
                    s.name,
                    s.username,
                    groups,
                    s.client_id,
                    s.issued_at,
                    s.expires_at,
                    s.id_token
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn get_session(&self, id: String) -> Result<Option<SessionRow>> {
        self.run(move |c| {
            let row = c
                .query_row(
                    "SELECT id, sub, sid, email, name, username, groups, client_id, issued_at, expires_at, id_token
                     FROM sessions WHERE id = ?1",
                    params![id],
                    |r| {
                        let groups: String = r.get(6)?;
                        Ok(SessionRow {
                            id: r.get(0)?,
                            sub: r.get(1)?,
                            sid: r.get(2)?,
                            email: r.get(3)?,
                            name: r.get(4)?,
                            username: r.get(5)?,
                            groups: serde_json::from_str(&groups).unwrap_or_default(),
                            client_id: r.get(7)?,
                            issued_at: r.get(8)?,
                            expires_at: r.get(9)?,
                            id_token: r.get(10)?,
                        })
                    },
                )
                .optional()?;
            Ok(row)
        })
        .await
    }

    pub async fn delete_session(&self, id: String) -> Result<()> {
        self.run(move |c| {
            c.execute("DELETE FROM sessions WHERE id = ?1", params![id])?;
            Ok(())
        })
        .await
    }

    #[allow(dead_code)]
    pub async fn create_pending_logout(
        &self,
        token: String,
        id_token_hint: Option<String>,
        return_url: String,
        expires_at: i64,
    ) -> Result<()> {
        self.run(move |c| {
            c.execute(
                "INSERT INTO pending_logouts (token, id_token_hint, return_url, expires_at) VALUES (?1,?2,?3,?4)",
                params![token, id_token_hint, return_url, expires_at],
            )?;
            Ok(())
        })
        .await
    }

    #[allow(dead_code)]
    pub async fn take_pending_logout(&self, token: String) -> Result<Option<PendingLogout>> {
        self.run(move |c| {
            let tx = c.transaction()?;
            let row = tx
                .query_row(
                    "SELECT id_token_hint, return_url FROM pending_logouts WHERE token = ?1",
                    params![token],
                    |r| {
                        Ok(PendingLogout {
                            id_token_hint: r.get(0)?,
                            return_url: r.get(1)?,
                        })
                    },
                )
                .optional()?;
            tx.execute("DELETE FROM pending_logouts WHERE token = ?1", params![token])?;
            tx.commit()?;
            Ok(row)
        })
        .await
    }

    /// Record a single logout and immediately drop matching gateway sessions.
    pub async fn record_revocation(
        &self,
        sub: String,
        client_id: String,
        sid: Option<String>,
        logged_out_at: i64,
    ) -> Result<()> {
        self.apply_logout(
            None,
            None,
            sub,
            sid,
            vec![client_id],
            logged_out_at,
            Vec::new(),
        )
        .await?;
        Ok(())
    }

    /// True when a token issued at `iat` for `sub` (or carrying `sid`) has been revoked.
    /// Logout is global across apps: any recorded logout for the subject invalidates tokens
    /// issued at or before that instant, regardless of which client's logout token triggered it.
    pub async fn is_revoked(
        &self,
        sub: String,
        _client_id: String,
        sid: Option<String>,
        iat: i64,
    ) -> Result<bool> {
        self.run(move |c| {
            if let Some(sid) = sid.as_ref() {
                let hit: Option<i64> = c
                    .query_row("SELECT logged_out_at FROM revoked_sids WHERE sid = ?1", params![sid], |r| r.get(0))
                    .optional()?;
                if hit.is_some() {
                    return Ok(true);
                }
            }
            let logged_out: Option<i64> = c
                .query_row(
                    "SELECT MAX(logged_out_at) FROM revocations WHERE sub = ?1",
                    params![sub],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            Ok(matches!(logged_out, Some(t) if iat <= t))
        })
        .await
    }

    /// Returns true if this is the first time the jti is seen (and stores it).
    pub async fn record_jti(&self, jti: String, exp: i64) -> Result<bool> {
        self.run(move |c| {
            let changed = c.execute(
                "INSERT OR IGNORE INTO seen_jti (jti, exp) VALUES (?1, ?2)",
                params![jti, exp],
            )?;
            Ok(changed == 1)
        })
        .await
    }

    #[allow(dead_code)]
    pub async fn list_revocations(&self) -> Result<Vec<AuditEntry>> {
        self.run(|c| {
            let mut stmt = c.prepare("SELECT sub, client_id, logged_out_at FROM revocations ORDER BY logged_out_at DESC")?;
            let rows = stmt.query_map([], |r| {
                Ok(AuditEntry {
                    sub: r.get(0)?,
                    client_id: r.get(1)?,
                    logged_out_at: r.get(2)?,
                    sid: None,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    /// Atomically records a logout: optionally rejects a replayed JTI, records revocations for
    /// each audience, deletes matching gateway sessions, and enqueues webhook jobs. Returns false
    /// when the JTI was already seen.
    pub async fn apply_backchannel(
        &self,
        jti: String,
        exp: i64,
        sub: String,
        sid: Option<String>,
        audiences: Vec<String>,
        logged_out_at: i64,
        webhooks: Vec<(String, String)>,
    ) -> Result<bool> {
        self.apply_logout(Some(jti), Some(exp), sub, sid, audiences, logged_out_at, webhooks)
            .await
    }

    pub async fn apply_logout(
        &self,
        jti: Option<String>,
        exp: Option<i64>,
        sub: String,
        sid: Option<String>,
        audiences: Vec<String>,
        logged_out_at: i64,
        webhooks: Vec<(String, String)>,
    ) -> Result<bool> {
        self.run(move |c| {
            let tx = c.transaction()?;
            if let Some(jti) = jti {
                let changed = tx.execute(
                    "INSERT OR IGNORE INTO seen_jti (jti, exp) VALUES (?1, ?2)",
                    params![jti, exp.unwrap_or(logged_out_at + 7200)],
                )?;
                if changed == 0 {
                    return Ok(false);
                }
            }
            let audiences = if audiences.is_empty() {
                vec!["*".to_string()]
            } else {
                audiences
            };
            for client_id in &audiences {
                tx.execute(
                    "INSERT INTO revocations (sub, client_id, logged_out_at) VALUES (?1,?2,?3)
                     ON CONFLICT(sub, client_id) DO UPDATE SET
                       logged_out_at = MAX(revocations.logged_out_at, excluded.logged_out_at)",
                    params![sub, client_id, logged_out_at],
                )?;
            }
            tx.execute(
                "DELETE FROM sessions WHERE sub = ?1 AND issued_at <= ?2",
                params![sub, logged_out_at],
            )?;
            if let Some(sid) = sid.as_ref() {
                tx.execute(
                    "INSERT INTO revoked_sids (sid, logged_out_at) VALUES (?1,?2)
                     ON CONFLICT(sid) DO UPDATE SET
                       logged_out_at = MAX(revoked_sids.logged_out_at, excluded.logged_out_at)",
                    params![sid, logged_out_at],
                )?;
                tx.execute("DELETE FROM sessions WHERE sid = ?1", params![sid])?;
            }
            for (app, payload) in &webhooks {
                tx.execute(
                    "INSERT INTO webhook_outbox (app, payload, attempts, next_attempt_at, created_at)
                     VALUES (?1, ?2, 0, ?3, ?3)",
                    params![app, payload, logged_out_at],
                )?;
            }
            tx.commit()?;
            Ok(true)
        })
        .await
    }

    #[allow(dead_code)]
    pub async fn enqueue_webhook(&self, app: String, payload: String, now: i64) -> Result<i64> {
        self.run(move |c| {
            c.execute(
                "INSERT INTO webhook_outbox (app, payload, attempts, next_attempt_at, created_at)
                 VALUES (?1, ?2, 0, ?3, ?3)",
                params![app, payload, now],
            )?;
            Ok(c.last_insert_rowid())
        })
        .await
    }

    pub async fn due_webhooks(&self, now: i64, limit: i64) -> Result<Vec<PendingWebhook>> {
        self.run(move |c| {
            let mut stmt = c.prepare(
                "SELECT id, app, payload, attempts FROM webhook_outbox
                 WHERE next_attempt_at <= ?1 ORDER BY id ASC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![now, limit], |r| {
                Ok(PendingWebhook {
                    id: r.get(0)?,
                    app: r.get(1)?,
                    payload: r.get(2)?,
                    attempts: r.get(3)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn complete_webhook(&self, id: i64) -> Result<()> {
        self.run(move |c| {
            c.execute("DELETE FROM webhook_outbox WHERE id = ?1", params![id])?;
            Ok(())
        })
        .await
    }

    pub async fn retry_webhook(
        &self,
        id: i64,
        attempts: i64,
        next_attempt_at: i64,
        last_error: String,
    ) -> Result<()> {
        self.run(move |c| {
            c.execute(
                "UPDATE webhook_outbox SET attempts = ?2, next_attempt_at = ?3, last_error = ?4 WHERE id = ?1",
                params![id, attempts, next_attempt_at, last_error],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn prune(&self, now: i64) -> Result<()> {
        self.run(move |c| {
            let cutoff = now - 30 * 24 * 60 * 60;
            c.execute("DELETE FROM sessions WHERE expires_at < ?1", params![now])?;
            c.execute("DELETE FROM auth_requests WHERE expires_at < ?1", params![now])?;
            c.execute("DELETE FROM revocations WHERE logged_out_at < ?1", params![cutoff])?;
            c.execute("DELETE FROM revoked_sids WHERE logged_out_at < ?1", params![cutoff])?;
            c.execute("DELETE FROM seen_jti WHERE exp < ?1", params![now])?;
            c.execute("DELETE FROM pending_logouts WHERE expires_at < ?1", params![now])?;
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn revocation_blocks_old_tokens_but_not_new_logins() {
        let store = Store::open_in_memory().unwrap();
        store
            .record_revocation("alice".into(), "client".into(), Some("sid1".into()), 1000)
            .await
            .unwrap();
        assert!(store.is_revoked("alice".into(), "client".into(), None, 1000).await.unwrap());
        assert!(store.is_revoked("alice".into(), "client".into(), None, 999).await.unwrap());
        assert!(!store.is_revoked("alice".into(), "client".into(), None, 1001).await.unwrap());
        // Logout is global across clients for the subject.
        assert!(store.is_revoked("alice".into(), "other".into(), None, 900).await.unwrap());
        assert!(store.is_revoked("alice".into(), "other".into(), Some("sid1".into()), 2000).await.unwrap());
    }

    #[tokio::test]
    async fn revocation_deletes_gateway_sessions() {
        let store = Store::open_in_memory().unwrap();
        for (id, issued) in [("old", 100), ("new", 2000)] {
            store
                .create_session(SessionRow {
                    id: id.into(),
                    sub: "alice".into(),
                    sid: None,
                    email: None,
                    name: None,
                    username: None,
                    groups: vec![],
                    client_id: "gw".into(),
                    issued_at: issued,
                    expires_at: 9999,
                    id_token: None,
                })
                .await
                .unwrap();
        }
        store.record_revocation("alice".into(), "gw".into(), None, 1000).await.unwrap();
        assert!(store.get_session("old".into()).await.unwrap().is_none());
        assert!(store.get_session("new".into()).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn auth_request_is_single_use() {
        let store = Store::open_in_memory().unwrap();
        store
            .create_auth_request("s".into(), "n".into(), "v".into(), "https://app/".into(), 9999999999)
            .await
            .unwrap();
        assert!(store.take_auth_request("s".into()).await.unwrap().is_some());
        assert!(store.take_auth_request("s".into()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn jti_replay_is_rejected() {
        let store = Store::open_in_memory().unwrap();
        assert!(store.record_jti("j1".into(), 9999999999).await.unwrap());
        assert!(!store.record_jti("j1".into(), 9999999999).await.unwrap());
    }
}
