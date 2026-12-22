//! Single-use Google attempts and confirmations. Token exchange takes place
//! outside these transactions. Neither an email alone nor the initial list of
//! memberships grants a session: re-check the selected policy at confirmation.
use super::*;
use pyo3::types::PyDict;
const ISSUER: &str = "https://accounts.google.com";
const REJECTED: Error = Failure(
    "google_denied",
    "Check the account and invitation, then start again.",
    403,
);
const CHANNEL: Error = Failure("wrong_channel", "Use the dedicated private listener.", 403);
struct Pending {
    subject: String,
    email: String,
    invite: Option<String>,
}
struct Options {
    user: Option<String>,
    teams: Vec<Value>,
}

// Preserve the policy receipts already held by browsers during an upgrade.
// String escaping must match the former Python repr, including Unicode.
fn policy(team: &Value, p: &Pending) -> Result<String> {
    Python::attach(|py| -> PyResult<String> {
        let fields = PyDict::new(py);
        for k in [
            "id",
            "name",
            "capacity",
            "queue",
            "retention",
            "providers",
            "role",
        ] {
            match &team[k] {
                Value::String(s) => fields.set_item(k, s)?,
                Value::Number(n) => fields.set_item(k, n.as_i64())?,
                _ => {
                    return Err(pyo3::exceptions::PyValueError::new_err(
                        "Invalid team policy",
                    ));
                }
            }
        }
        let receipt = (fields, &p.subject, &p.invite).into_pyobject(py)?.repr()?;
        Ok(hash(&receipt.extract::<String>()?))
    })
    .map_err(|_| INTERNAL)
}

impl Context<'_> {
    fn owner(&self, who: &Principal) -> Result<()> {
        for scope in ["members", "keys", "read", "run", "artifacts"] {
            who.require(scope)?;
        }
        if who.role != "owner" || who.kind != "user" {
            return Err(Failure(
                "forbidden",
                "The organization owner must approve this delegation.",
                403,
            ));
        }
        Ok(())
    }
    fn pending(&self, ticket: &str) -> Result<Pending> {
        self.db
            .query_row(
                "SELECT subject,email,invitation FROM google_pending WHERE browser=? AND expires>?",
                params![ticket, self.now],
                |r| {
                    Ok(Pending {
                        subject: r.get(0)?,
                        email: r.get(1)?,
                        invite: r.get(2)?,
                    })
                },
            )
            .optional()?
            .ok_or(REJECTED)
    }
    fn options(&self, p: &Pending) -> Result<Options> {
        let account: Option<(String, String)> = self
            .db
            .query_row(
                "SELECT user,email FROM google_accounts WHERE issuer=? AND subject=?",
                params![ISSUER, p.subject],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let same_email = account.as_ref().is_some_and(|(_, email)| email == &p.email);
        let user = account.map(|(user, _)| user);
        let memberships: Vec<(String, String)> = if let Some(invite) = &p.invite {
            let (org,role,creator):(String,String,String)=self.db.query_row(
               "SELECT org,role,creator FROM codes WHERE purpose='google' AND hash=? AND name=? AND expires>?",
               params![invite,p.email,self.now],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?.ok_or(REJECTED)?;
            let who = self.principal(Some(&creator))?;
            self.owner(&who)?;
            if who.org != org
                || !matches!(role.as_str(), "developer" | "viewer")
                || self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM members WHERE org=?1 AND user=?2)
                OR EXISTS(SELECT 1 FROM google_accounts WHERE email=?3 AND user IS NOT ?2)
                OR EXISTS(SELECT 1 FROM members m JOIN users u ON u.id=m.user
                           WHERE m.org=?1 AND lower(u.name)=?3 AND u.id IS NOT ?2)",
                    params![org, user, p.email],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Err(REJECTED);
            }
            vec![(org, role)]
        } else {
            self.db.prepare_cached("SELECT org,role FROM members WHERE user=? AND (role IN ('developer','viewer') OR (role='owner' AND ?))")?
              .query_map(params![user,same_email],|r|Ok((r.get(0)?,r.get(1)?)))?.collect::<rusqlite::Result<_>>()?
        };
        if memberships.is_empty() {
            return Err(REJECTED);
        }
        let mut teams = Vec::new();
        for (org, role) in memberships {
            let mut item = super::super::http::records(
                self.db,
                "SELECT id,name,capacity,queue,retention,providers FROM organizations WHERE id=?",
                [org],
                &[],
            )
            .map_err(|_| INTERNAL)?
            .pop()
            .ok_or(REJECTED)?;
            item["role"] = Value::from(role);
            item["policy"] = Value::from(policy(&item, p)?);
            teams.push(item);
        }
        Ok(Options { user, teams })
    }
    fn current(&self) -> Result<Option<Principal>> {
        match self.principal(None) {
            Ok(who) if who.kind == "web" => Ok(Some(who)),
            Ok(_) | Err(Failure("unauthorized", _, _)) => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn end(&self) -> Result<()> {
        if let Some(who) = self.current()? {
            self.db.execute(
                "UPDATE credentials SET revoked=? WHERE id=?",
                params![self.now, who.id],
            )?;
            self.db
                .execute("DELETE FROM codes WHERE creator=?", [&who.id])?;
            self.log(&who.org, &who.user, "web.logout", &who.id, json!({}))?;
        }
        Ok(())
    }
    fn confirm(&self, ticket: &str, b: &Value) -> Result<Value> {
        let p = self.pending(ticket)?;
        let choices = self.options(&p)?;
        let team = choices
            .teams
            .iter()
            .find(|t| t["id"] == b["organization"] && t["policy"] == b["policy"])
            .ok_or(REJECTED)?;
        let org = text(team, "id")?;
        let role = text(team, "role")?;
        let user = if let Some(user) = choices.user {
            user
        } else {
            if p.invite.is_none() {
                return Err(REJECTED);
            }
            let user = id()?;
            self.db.execute(
                "INSERT INTO users VALUES(?,?,?)",
                params![user, p.email, self.now],
            )?;
            self.db.execute(
                "INSERT INTO google_accounts VALUES(?,?,?,?)",
                params![ISSUER, p.subject, p.email, user],
            )?;
            user
        };
        if let Some(invite) = &p.invite {
            self.db.execute(
                "INSERT INTO members VALUES(?,?,?)",
                params![org, user, role],
            )?;
            self.db
                .execute("DELETE FROM codes WHERE hash=?", [invite])?;
            self.log(org, &user, "member.joined", &user, json!({"role":role}))?;
        }
        self.db
            .execute("DELETE FROM google_pending WHERE browser=?", [ticket])?;
        self.end()?;
        let granted = self
            .permissions(role)?
            .intersection(self.permissions("developer")?)
            .cloned()
            .collect();
        let (_, token) =
            self.issue(org, &user, &p.email, "web", &granted, self.now + 8. * 3600.)?;
        Ok(json!({"token":token}))
    }
    fn session(&self, b: &Value) -> Result<Value> {
        if let Some(cookie) = b["pending"].as_str() {
            let pending = self
                .pending(&hash(cookie))
                .and_then(|p| self.options(&p).map(|opts| (p, opts)));
            match pending {
                Ok((p, opts)) => {
                    return Ok(
                        json!({"email":p.email,"teams":opts.teams,"joining":p.invite.is_some()}),
                    );
                }
                Err(Error::Sql(e)) => return Err(Error::Sql(e)),
                Err(_) => {}
            }
        }
        let Some(who) = self.current()? else {
            return Ok(json!({"active":false}));
        };
        let name: String = self.db.query_row(
            "SELECT name FROM organizations WHERE id=?",
            [who.org],
            |r| r.get(0),
        )?;
        let teams=super::super::http::records(self.db,"SELECT o.name,o.id FROM organizations o JOIN members m ON m.org=o.id WHERE m.user=? AND m.role IN ('developer','viewer','owner')",[who.user],&[]).map_err(|_|INTERNAL)?;
        Ok(json!({"active":true,"team":name,"teams":teams}))
    }
    pub(super) fn browser(&self, op: &str, b: &Value) -> Result<Value> {
        if op == "google_invite" {
            if self.channel != "owner" {
                return Err(CHANNEL);
            }
            let who = self.principal(None)?;
            self.owner(&who)?;
            let role = text(b, "role")?;
            if !matches!(role, "viewer" | "developer") {
                return Err(DENIED);
            }
            let code = key()?;
            let expires = self.now + lifetime(b, 604800)?;
            self.db.execute(
                "INSERT INTO codes VALUES(?,?,'google',?,?,?,?)",
                params![
                    hash(&code),
                    who.org,
                    expires,
                    role,
                    text(b, "email")?,
                    who.id
                ],
            )?;
            self.log(
                &who.org,
                &who.id,
                "google.invited",
                &hash(&code)[..32],
                json!({"role":role}),
            )?;
            return Ok(json!({"code":code,"expires_at":expires}));
        }
        if self.channel != "client" {
            return Err(CHANNEL);
        }
        match op {
            "google_begin" => {
                let (state, nonce, verifier) = (key()?, key()?, key()?);
                self.db.execute(
                    "DELETE FROM google_attempts WHERE expires<=? OR browser=?",
                    params![self.now, hash(text(b, "flow")?)],
                )?;
                self.db.execute(
                    "DELETE FROM google_pending WHERE expires<=? OR browser=?",
                    params![self.now, hash(text(b, "pending")?)],
                )?;
                self.db.execute(
                    "INSERT INTO google_attempts VALUES(?,?,?,?,?)",
                    params![
                        hash(&state),
                        hash(&verifier),
                        hash(&nonce),
                        b["code"].as_str().map(hash),
                        self.now + 300.
                    ],
                )?;
                Ok(json!({"state":state,"nonce":nonce,"verifier":verifier}))
            }
            "google_callback" => {
                let attempt=self.db.query_row("DELETE FROM google_attempts WHERE state=? AND browser=? RETURNING nonce,invitation,expires",params![hash(text(b,"state")?),hash(text(b,"flow")?)],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,f64>(2)?))).optional()?;
                Ok(match attempt {
                    Some((nonce, invite, expires)) if expires > self.now => {
                        json!({"nonce":nonce,"invitation":invite,"expires":expires})
                    }
                    _ => Value::Null,
                })
            }
            "google_pending" => {
                let p = Pending {
                    subject: text(b, "subject")?.to_owned(),
                    email: text(b, "email")?.to_owned(),
                    invite: b["invitation"].as_str().map(str::to_owned),
                };
                self.options(&p)?;
                let ticket = key()?;
                self.db.execute(
                    "INSERT INTO google_pending VALUES(?,?,?,?,?)",
                    params![hash(&ticket), p.subject, p.email, p.invite, self.now + 300.],
                )?;
                Ok(json!({"ticket":ticket}))
            }
            "google_confirm" => self.confirm(&hash(text(b, "pending")?), b),
            "google_logout" => {
                self.end()?;
                self.db.execute(
                    "DELETE FROM google_pending WHERE browser=?",
                    [hash(text(b, "pending")?)],
                )?;
                self.db.execute(
                    "DELETE FROM google_attempts WHERE browser=?",
                    [hash(text(b, "flow")?)],
                )?;
                Ok(json!({"active":false}))
            }
            "google_session" => self.session(b),
            _ => Err(INVALID),
        }
    }
}
