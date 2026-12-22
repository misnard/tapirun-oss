use super::super::http::records;
use super::*;

impl Context<'_> {
    pub(super) fn policy(&self, who: &Principal, body: &Value) -> Result<Value> {
        who.require("settings")?;
        let mut fields = Vec::new();
        // Keep the order of the validated model in the audit entry. The
        // identifiers used for updates always come from this allowlist.
        for field in [
            "capacity",
            "queue",
            "storage",
            "retention",
            "rpm",
            "included",
            "pricing",
            "providers",
            "rates",
        ] {
            let Some(v) = body.get(field) else { continue };
            if field == "rates"
                && !(v.as_object().is_some_and(|o| o.len() == 3)
                    && ["ios", "android", "vm"]
                        .iter()
                        .all(|k| v[*k].as_i64().is_some_and(|n| (0..=100_000).contains(&n))))
            {
                return Err(Failure(
                    "invalid_price",
                    "Set a non-negative rate for each provider.",
                    422,
                ));
            }
            let value = match field {
                "rates" | "providers" => rusqlite::types::Value::Text(v.to_string()),
                "pricing" => text(body, field)?.to_owned().into(),
                _ => v.as_i64().ok_or(INVALID)?.into(),
            };
            self.db.execute(
                &format!("UPDATE organizations SET {field}=? WHERE id=?"),
                params![value, who.org],
            )?;
            fields.push(field);
        }
        self.log(
            &who.org,
            &who.id,
            "policy.updated",
            &who.org,
            json!({"fields":fields}),
        )?;
        records(self.db,"SELECT id,name,capacity,queue,storage,retention,rpm,providers,rates,included,pricing,created FROM organizations WHERE id=?",[&who.org],&["rates","providers"]).map_err(|_|INTERNAL)?.pop().ok_or(INTERNAL)
    }
    pub(super) fn audit(&self, who: &Principal, b: &Value) -> Result<Value> {
        who.require("audit")?;
        let limit = b["limit"].as_i64().ok_or(INVALID)?.clamp(1, 500);
        let events=records(self.db,"SELECT seq,org,at,actor,event,target,correlation,detail FROM events WHERE org=? ORDER BY seq DESC LIMIT ?",params![who.org,limit],&["detail"]).map_err(|_|INTERNAL)?;
        Ok(json!({"events":events}))
    }
    pub(super) fn invite(&self, who: &Principal, op: &str, b: &Value) -> Result<Value> {
        who.require("members")?;
        if op == "withdraw" {
            let code = text(b, "ref")?;
            let (digest,role):(String,Option<String>)=self.db.query_row(
               "SELECT hash,role FROM codes WHERE purpose IN ('invite','agent','google') AND org=? AND substr(hash,1,32)=?",
               params![who.org,code],|r|Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or(MISSING)?;
            who.manages(role.as_deref().unwrap_or_default())?;
            self.db
                .execute("DELETE FROM codes WHERE hash=?", [digest])?;
            self.log(&who.org, &who.id, "invitation.withdrawn", code, json!({}))?;
            return Ok(json!({"withdrawn":true}));
        }
        let role = text(b, "role")?;
        who.manages(role)?;
        let expires = self.now + lifetime(b, 604800)?;
        let code = key()?;
        self.db.execute(
            "INSERT INTO codes VALUES(?,?,'invite',?,?,?,?)",
            params![
                hash(&code),
                who.org,
                expires,
                role,
                text(b, "name")?,
                who.id
            ],
        )?;
        self.log(
            &who.org,
            &who.id,
            "member.invited",
            &who.org,
            json!({"role":role}),
        )?;
        Ok(json!({"code":code,"expires_at":expires}))
    }
    pub(super) fn accept(&self, b: &Value) -> Result<Value> {
        let digest = hash(text(b, "code")?);
        let (org,role,creator,name):(String,String,String,String)=self.db.query_row(
            "SELECT org,role,creator,name FROM codes WHERE hash=? AND purpose='invite' AND expires>?",
            params![digest,self.now],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))
            .optional()?.ok_or(Failure("invalid_code","Invitation invalid or already used.",401))?;
        if self.channel == "client" && !matches!(role.as_str(), "developer" | "viewer") {
            return Err(Failure(
                "wrong_channel",
                "Accept this invitation on the owner listener.",
                403,
            ));
        }
        let inviter = self.principal(Some(&creator))?;
        inviter.require("members")?;
        inviter.manages(&role)?;
        if inviter.org != org {
            return Err(DENIED);
        }
        self.db
            .execute("DELETE FROM codes WHERE hash=?", [digest])?;
        let user = id()?;
        self.db.execute(
            "INSERT INTO users VALUES(?,?,?)",
            params![user, name, self.now],
        )?;
        self.db.execute(
            "INSERT INTO members VALUES(?,?,?)",
            params![org, user, role],
        )?;
        let (_, token) = self.issue(
            &org,
            &user,
            &name,
            "user",
            self.permissions(&role)?,
            self.now + 90. * 86400.,
        )?;
        self.log(&org, &user, "member.joined", &user, json!({"role":role}))?;
        Ok(json!({"organization":org,"user":user,"role":role,"token":token}))
    }
    fn member(&self, who: &Principal, user: &str) -> Result<String> {
        let role: String = self
            .db
            .query_row(
                "SELECT role FROM members WHERE org=? AND user=?",
                params![who.org, user],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(MISSING)?;
        if user == who.user {
            return Err(Failure(
                "self_update",
                "Use a different owner for this operation.",
                409,
            ));
        }
        who.manages(&role)?;
        Ok(role)
    }
    pub(super) fn membership(&self, who: &Principal, op: &str, b: &Value) -> Result<Value> {
        let user = if op == "delete_account" {
            if who.kind != "user" {
                return Err(Failure("forbidden", "Use a user credential.", 403));
            }
            if who.role == "owner"
                && !self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM members WHERE org=? AND role='owner' AND user<>?)",
                    params![who.org, who.user],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Err(Failure(
                    "last_owner",
                    "Assign another owner before removing your account.",
                    409,
                ));
            }
            &who.user
        } else {
            who.require("members")?;
            let user = text(b, "user")?;
            let old = self.member(who, user)?;
            if op == "role" {
                let role = text(b, "role")?;
                who.manages(role)?;
                self.db.execute(
                    "UPDATE members SET role=? WHERE org=? AND user=?",
                    params![role, who.org, user],
                )?;
                self.db.execute(
                    "UPDATE credentials SET permissions=? WHERE org=? AND user=? AND kind='user'",
                    params![json!(self.permissions(role)?).to_string(), who.org, user],
                )?;
                if old != role {
                    self.db.execute("UPDATE credentials SET revoked=? WHERE org=? AND user=? AND kind='web' AND revoked IS NULL",params![self.now,who.org,user])?;
                }
                self.log(&who.org, &who.id, "member.role", user, json!({"role":role}))?;
                return Ok(json!({"user":user,"role":role}));
            }
            user
        };
        // Keep anonymous tombstones so usage and receipt references survive.
        self.db.execute("DELETE FROM codes WHERE creator IN (SELECT id FROM credentials WHERE org=? AND user=?)",params![who.org,user])?;
        self.db.execute("UPDATE credentials SET name='Removed',user='',revoked=?,hash=lower(hex(randomblob(32))) WHERE org=? AND user=?",params![self.now,who.org,user])?;
        self.db.execute(
            "DELETE FROM members WHERE org=? AND user=?",
            params![who.org, user],
        )?;
        self.db.execute(
            "DELETE FROM users WHERE id=?1 AND NOT EXISTS(SELECT 1 FROM members WHERE user=?1)",
            [user],
        )?;
        self.log(&who.org, &who.id, "member.removed", user, json!({}))?;
        Ok(json!({"removed":true}))
    }
    pub(super) fn credential(&self, who: &Principal, op: &str, b: &Value) -> Result<Value> {
        if op == "rotate_user" {
            if who.kind != "user" {
                return Err(Failure("forbidden", "Use a user credential.", 403));
            }
            self.db.execute(
                "UPDATE credentials SET revoked=? WHERE id=?",
                params![self.now, who.id],
            )?;
            let (kid, token) = self.issue(
                &who.org,
                &who.user,
                &who.name,
                "user",
                &who.scopes,
                self.now + 90. * 86400.,
            )?;
            self.log(&who.org, &who.user, "key.rotated", &kid, json!({}))?;
            return Ok(json!({"id":kid,"token":token}));
        }
        who.require("keys")?;
        if op == "revoke" {
            let kid = text(b, "kid")?;
            if self.db.execute("UPDATE credentials SET revoked=? WHERE org=? AND id=? AND kind!='user' AND revoked IS NULL",params![self.now,who.org,kid])?!=1{return Err(MISSING);}
            self.db
                .execute("DELETE FROM codes WHERE creator=?", [kid])?;
            self.log(&who.org, &who.id, "key.revoked", kid, json!({}))?;
            return Ok(json!({"revoked":true}));
        }
        let scopes: Scopes =
            serde_json::from_value(b["permissions"].clone()).map_err(|_| INVALID)?;
        if scopes.is_empty() || !scopes.is_subset(&who.scopes) {
            return Err(DENIED);
        }
        if ["members", "settings", "keys"]
            .iter()
            .any(|s| scopes.contains(*s))
        {
            return Err(Failure(
                "forbidden",
                "Use a user account for identity administration.",
                403,
            ));
        }
        let ttl = lifetime(b, 31536000)?;
        let expires = self.now + ttl;
        let kind = text(b, "kind")?;
        if !matches!(kind, "service" | "api") {
            return Err(INVALID);
        }
        let mut user = who.user.as_str();
        if let Some(target) = b["member"].as_str() {
            who.require("members")?;
            let role = self.member(who, target)?;
            if self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM google_accounts WHERE user=?)",
                [target],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(Failure(
                    "agent_policy",
                    "Approve projects in the member console.",
                    403,
                ));
            }
            if !matches!(role.as_str(), "developer" | "viewer")
                || kind != "service"
                || ttl > 86400.
                || !scopes.is_subset(self.permissions(&role)?)
            {
                return Err(Failure(
                    "agent_policy",
                    "Use a temporary service key within the member's role.",
                    403,
                ));
            }
            user = target;
        }
        let (kid, token) = self.issue(&who.org, user, text(b, "name")?, kind, &scopes, expires)?;
        if user != who.user {
            self.log(&who.org, &who.id, "agent.delegated", &kid, json!({}))?;
        }
        Ok(json!({"id":kid,"token":token,"expires_at":expires}))
    }
}
