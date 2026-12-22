use super::*;

impl Context<'_> {
    pub(super) fn worker(&self, op: &str, b: &Value) -> Result<Value> {
        let worker = self
            .db
            .query_row(
                "SELECT id,org,revoked,info FROM workers WHERE hash=?",
                [self.fingerprint],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<f64>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                    ))
                },
            )
            .optional()?;
        let unknown = Failure("unauthorized", "Invalid worker identity.", 401);
        let (wid, org, revoked, info) = worker.ok_or(if op == "worker_retire" {
            Failure("unauthorized", "Unknown retirement identity.", 401)
        } else {
            unknown
        })?;
        if revoked.is_some() {
            return if op == "worker_retire" {
                Ok(json!({"id":wid,"retired":true}))
            } else {
                Err(UNAUTHORIZED)
            };
        }
        if op == "worker_identity" {
            let managed: bool = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM hardware WHERE worker=?)",
                [&wid],
                |r| r.get(0),
            )?;
            return Ok(json!({"id":wid,"organization":org,"managed":managed}));
        }
        if op == "worker_rotate" {
            let new = text(b, "fingerprint")?;
            if self.db.query_row("SELECT EXISTS(SELECT 1 FROM workers WHERE hash=?1) OR EXISTS(SELECT 1 FROM credentials WHERE hash=?1)",[new],|r|r.get::<_,bool>(0))?{
                return Err(Failure("key_reused","Generate a distinct worker key.",409));
            }
            self.db
                .execute("UPDATE workers SET hash=? WHERE id=?", params![new, wid])?;
            self.log(&org, &wid, "worker.rotated", &wid, json!({}))?;
            return Ok(json!({"rotated":true}));
        }
        let info: Value =
            serde_json::from_str(info.as_deref().unwrap_or("{}")).map_err(|_| INTERNAL)?;
        if self.db.query_row("SELECT EXISTS(SELECT 1 FROM leases WHERE worker=?1 AND ended IS NULL) OR EXISTS(SELECT 1 FROM jobs WHERE worker=?1 AND ended IS NULL)",[&wid],|r|r.get::<_,bool>(0))?
            || !matches!(&info["pending_uploads"],Value::Null) && info["pending_uploads"]!=0
            || info["inventory"]["warm_profiles"].as_array().is_some_and(|v|!v.is_empty()){
            return Err(Failure("worker_busy","Drain all leases and transfers before removal.",409));
        }
        self.db.execute(
            "UPDATE workers SET revoked=?,draining=1,connected=0 WHERE id=?",
            params![self.now, wid],
        )?;
        self.log(&org, &wid, "worker.retired", &wid, json!({}))?;
        Ok(json!({"id":wid,"retired":true,"changed":true}))
    }
    pub(super) fn manage(&self, who: &Principal, b: &Value) -> Result<Value> {
        let wid = text(b, "wid")?;
        let action = text(b, "action")?;
        if !matches!(action, "drain" | "resume" | "revoke") {
            return Err(INVALID);
        }
        if !(who.kind == "web" && who.role == "owner" && action != "revoke") {
            who.require("fleet")?;
        }
        let count = if action == "revoke" {
            self.db.execute(
                "UPDATE workers SET revoked=?,draining=1 WHERE id=? AND org=? AND revoked IS NULL",
                params![self.now, wid, who.org],
            )?
        } else {
            self.db.execute(
                "UPDATE workers SET draining=? WHERE id=? AND org=? AND revoked IS NULL",
                params![action == "drain", wid, who.org],
            )?
        };
        if count != 1 {
            return Err(MISSING);
        }
        self.log(
            &who.org,
            &who.id,
            &format!("worker.{action}"),
            wid,
            json!({}),
        )?;
        Ok(json!({"id":wid,"action":action}))
    }
}
