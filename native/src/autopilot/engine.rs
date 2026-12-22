//! Drive a persisted run until its next external effect. Every turn reloads
//! authority and the current order. A lost receipt never becomes a new call.
use super::{ReplayError, field, mission_receipt};
use pyo3::prelude::*;
use pyo3::types::PyDict;

const RESERVE: i64 = -1;
const RETURN: i64 = -2;

enum Step {
    Continue,
    Yield,
}

struct Run<'py> {
    mission: Bound<'py, PyAny>,
    module: Bound<'py, PyModule>,
    db: Bound<'py, PyAny>,
    run: Bound<'py, PyAny>,
    lease: Bound<'py, PyAny>,
}

impl<'py> Run<'py> {
    fn new(mission: &Bound<'py, PyAny>) -> PyResult<Self> {
        Ok(Self {
            module: mission.py().import("ios_replay.cloud.autopilot.engine")?,
            mission: mission.clone(),
            db: mission.getattr("db")?,
            run: mission.getattr("run")?,
            lease: mission.getattr("lease")?,
        })
    }

    fn receipt(&self, step: i64) -> PyResult<Bound<'py, PyAny>> {
        self.module
            .call_method1("receipt", (&self.db, &self.run, step))
    }

    fn wait(&self, reason: &str, bounded: bool) -> PyResult<Step> {
        let kwargs = PyDict::new(self.mission.py());
        kwargs.set_item("bounded", bounded)?;
        self.mission.call_method("wait", (reason,), Some(&kwargs))?;
        Ok(Step::Yield)
    }

    fn transition(
        &self,
        state: &str,
        reason: &str,
        jid: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<()> {
        let kwargs = PyDict::new(self.mission.py());
        kwargs.set_item("job", jid)?;
        self.mission
            .call_method("transition", (state, reason), Some(&kwargs))?;
        Ok(())
    }

    fn retry_placement(&self, err: PyErr) -> PyResult<Step> {
        let py = self.mission.py();
        if !err.is_instance_of::<ReplayError>(py) {
            return Err(err);
        }
        let value = err.value(py);
        let code: String = value.getattr("code")?.extract()?;
        if !self.module.getattr("WAITABLE")?.contains(&code)? {
            return Err(err);
        }
        // A sibling using the last slot is ordinary serial execution. Only
        // external capacity waits consume the per-step waiting budget.
        let sibling = matches!(code.as_str(), "quota" | "capacity")
            && self
                .db
                .call_method1(
                    "one",
                    (
                        "SELECT 1 FROM runs r JOIN leases l ON l.id=r.lease
             WHERE r.attempt=? AND r.id!=? AND l.ended IS NULL",
                        self.run.get_item("attempt")?,
                        self.run.get_item("id")?,
                    ),
                )?
                .is_truthy()?;
        let reason = value
            .getattr("reason")
            .ok()
            .and_then(|v| v.extract::<String>().ok())
            .filter(|s| !s.is_empty())
            .unwrap_or(code);
        self.wait(&reason, !sibling)
    }

    fn builder(&self) -> PyResult<Step> {
        let builder = self.run.get_item("builder")?;
        if builder.is_truthy()? {
            let now = self.module.getattr("time")?.call_method0("time")?;
            if !self
                .db
                .call_method1(
                    "one",
                    (
                        "SELECT 1 FROM builders WHERE id=? AND revoked IS NULL AND expires>?",
                        builder,
                        now,
                    ),
                )?
                .is_truthy()?
            {
                return Err(ReplayError::new_err((
                    "builder_revoked",
                    "The assigned builder lost authorization.",
                    409,
                )));
            }
            return self.wait("building", true);
        }
        let sibling = self
            .db
            .call_method1(
                "one",
                (
                    "SELECT 1 FROM runs WHERE attempt=? AND state='building'
             AND builder IS NOT NULL AND ended IS NULL",
                    self.run.get_item("attempt")?,
                ),
            )?
            .is_truthy()?;
        self.wait("builder_unavailable", !sibling)
    }

    fn prepare(
        &self,
        phase: &str,
        who: &Bound<'py, PyAny>,
        target: &Bound<'py, PyAny>,
    ) -> PyResult<Step> {
        if self.lease.is_truthy()? {
            let job = self.receipt(RESERVE)?;
            if !job.get_item("ended")?.is_truthy()? {
                return Ok(Step::Yield);
            }
            mission_receipt(&job)?;
            self.mission.call_method1("_accept_machine", (job,))?;
            return Ok(Step::Continue);
        }
        if phase == "building" {
            return self.builder();
        }
        let provider = field(&self.run, "provider")?;
        let spec = self.module.call_method1(
            "placement",
            (&self.db, self.mission.getattr("mid")?, &provider, target),
        )?;
        if phase == "pending" {
            if target.getattr("mobile")?.is_truthy()? {
                if let Err(e) = self
                    .module
                    .getattr("scheduler")?
                    .call_method1("select", (&self.db, who.getattr("org")?, spec))
                {
                    return self.retry_placement(e);
                }
                self.transition("building", "provider_available", None)?;
                return Ok(Step::Yield);
            }
            self.transition("placing", "placement_requested", None)?;
            return Ok(Step::Continue);
        }
        match self.mission.call_method1("_reserve", (who, spec)) {
            Ok(jid) => {
                self.transition("placing", &provider, Some(&jid))?;
                Ok(Step::Yield)
            }
            Err(err) => self.retry_placement(err),
        }
    }

    fn execute(
        &self,
        who: &Bound<'py, PyAny>,
        target: &Bound<'py, PyAny>,
        attempt: &Bound<'py, PyAny>,
    ) -> PyResult<Step> {
        let py = self.mission.py();
        let job = self.receipt(self.run.get_item("step")?.extract()?)?;
        if !job.is_none() {
            if !job.get_item("ended")?.is_truthy()? {
                return Ok(Step::Yield);
            }
            if let Err(err) = mission_receipt(&job) {
                if err.is_instance_of::<ReplayError>(py) {
                    self.mission
                        .call_method1("record_failure", (&job, err.value(py)))?;
                }
                return Err(err);
            }
        }
        if self.lease.get_item("ended")?.is_truthy()? {
            return Err(ReplayError::new_err((
                "lease_expired",
                "Lease unavailable.",
                409,
            )));
        }
        let call = self
            .mission
            .call_method1("_plan", (target, attempt, &job))?;
        if call.is_none() {
            self.transition("returning", "tests_complete", None)?;
            return Ok(Step::Continue);
        }
        if !job.is_none() {
            if !job.get_item("operation")?.eq(call.getattr("label")?)? {
                return Err(ReplayError::new_err((
                    "invalid_receipt",
                    "Inspect the recorded operation before continuing.",
                    409,
                )));
            }
            self.mission
                .call_method1("_project_receipt", (call, target, job))?;
            return Ok(Step::Continue);
        }
        match self.mission.call_method1("_dispatch", (who, &call)) {
            Ok(jid) => {
                self.mission
                    .call_method1("_dispatched", (call, target, jid))?;
                Ok(Step::Yield)
            }
            Err(err)
                if err.is_instance_of::<ReplayError>(py)
                    && err.value(py).getattr("code")?.eq("provider_offline")? =>
            {
                self.wait("provider_offline", true)
            }
            Err(err) => Err(err),
        }
    }

    fn worker(&self) -> PyResult<Bound<'py, PyAny>> {
        self.db.call_method1(
            "one",
            (
                "SELECT * FROM workers WHERE id=?",
                self.lease.get_item("worker")?,
            ),
        )
    }

    // Called only after confirming the lease ended and all orders settled.
    // A worker can report several sessions. Every other one must itself be
    // owned by a live lease before we can attest cleanup of this run.
    fn reconciled(&self) -> PyResult<bool> {
        if !self.lease.get_item("worker")?.is_truthy()?
            || self.lease.get_item("state")?.eq("cancelled")?
        {
            return Ok(true);
        }
        let worker = self.worker()?;
        let now = self.module.getattr("time")?.call_method0("time")?;
        if worker.is_none()
            || !self
                .module
                .getattr("scheduler")?
                .call_method1("online", (&worker, now))?
                .is_truthy()?
            || worker.get_item("seen")?.lt(self.lease.get_item("ended")?)?
        {
            return Ok(false);
        }
        let info: serde_json::Value = serde_json::from_str(&field(&worker, "info")?)
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("Invalid worker inventory."))?;
        let sid = self.lease.get_item("sid")?;
        if !(info["pending_uploads"].is_null() || info["pending_uploads"] == 0)
            || self
                .db
                .call_method1(
                    "one",
                    (
                        "SELECT 1 FROM objects WHERE org=? AND sid=? AND completed IS NULL",
                        self.lease.get_item("org")?,
                        &sid,
                    ),
                )?
                .is_truthy()?
        {
            return Ok(false);
        }
        let sessions = info["inventory"]["sessions"]
            .as_array()
            .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("Missing worker sessions."))?;
        for session in sessions {
            let Some(id) = session["id"].as_str() else {
                return Ok(false);
            };
            if sid.eq(id)?
                || !self
                    .db
                    .call_method1(
                        "one",
                        (
                            "SELECT 1 FROM leases WHERE worker=? AND sid=? AND ended IS NULL",
                            worker.get_item("id")?,
                            id,
                        ),
                    )?
                    .is_truthy()?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn halt(&self, row: &Bound<'py, PyAny>) -> PyResult<()> {
        let reason = field(row, "reason")?;
        if self.run.is_none() {
            self.mission.call_method1("_finish_stop", (reason,))?;
            return Ok(());
        }
        let ctx = self.mission.getattr("ctx")?;
        let pending = ctx.call_method1("pop", ("pending_assertion", self.mission.py().None()))?;
        if pending.is_truthy()? {
            let unobserved = pending.cast::<PyDict>()?.copy()?;
            unobserved.set_item("observation", "unavailable")?;
            unobserved.set_item("reason", &reason)?;
            ctx.set_item("unobserved", unobserved)?;
        }
        if !self.run.get_item("state")?.eq("returning")? && !self.lease.is_none() {
            return self.transition("returning", &reason, None);
        }
        if matches!(self.return_lease()?, Step::Yield) {
            return Ok(());
        }
        let unknown = !self.lease.is_none()
            && self
                .db
                .call_method1(
                    "one",
                    (
                        "SELECT 1 FROM jobs WHERE lease=? AND state='unknown'",
                        self.lease.get_item("id")?,
                    ),
                )?
                .is_truthy()?;
        self.mission.call_method1("_stop_run", (reason, unknown))?;
        Ok(())
    }

    fn return_lease(&self) -> PyResult<Step> {
        if self.lease.is_none() {
            return Ok(Step::Continue);
        }
        let pending = self.db.call_method1(
            "one",
            (
                "SELECT id FROM jobs WHERE lease=? AND ended IS NULL",
                self.lease.get_item("id")?,
            ),
        )?;
        if pending.is_truthy()? {
            return self.wait("awaiting_receipt", false);
        }
        if self.lease.get_item("ended")?.is_truthy()? {
            if !self.reconciled()? {
                return self.wait("awaiting_inventory", false);
            }
            self.mission.getattr("ctx")?.set_item("clean", true)?;
            return Ok(Step::Continue);
        }
        if !self.lease.get_item("sid")?.is_truthy()? || !self.receipt(RETURN)?.is_none() {
            return self.wait("awaiting_inventory", false);
        }
        match self.mission.call_method0("_release") {
            Ok(jid) => {
                self.transition("returning", "release_requested", Some(&jid))?;
                Ok(Step::Yield)
            }
            Err(err) => {
                let py = self.mission.py();
                if err.is_instance_of::<ReplayError>(py)
                    && matches!(
                        err.value(py).getattr("code")?.extract::<String>()?.as_str(),
                        "unknown_session" | "provider_offline"
                    )
                {
                    self.wait("worker_offline", false)
                } else {
                    Err(err)
                }
            }
        }
    }
}

/// No database guard, native borrow or monitor lock may survive evidence I/O.
#[pyfunction]
fn mission_advance<'py>(mission: &Bound<'py, PyAny>) -> PyResult<Option<Bound<'py, PyAny>>> {
    let row = mission.getattr("row")?;
    let state = field(&row, "state")?;
    if state == "stopping" {
        Run::new(mission)?.halt(&row)?;
        return Ok(None);
    }
    let checks = mission.call_method0("check")?;
    if state == "needs_repair" {
        return Ok(None);
    }
    let who = checks.get_item(0)?;
    let mut driver = Run::new(mission)?;
    let records = driver.module.getattr("records")?;
    let mid = mission.getattr("mid")?;
    let project = records.call_method1("approved_project", (checks.get_item(1)?,))?;
    let attempt = records.call_method1("latest", (&driver.db, &mid))?;
    if driver.run.is_none() {
        mission.call_method1("conclude", (project, attempt))?;
        return Ok(None);
    }
    let target = project
        .getattr("targets")?
        .get_item(driver.run.get_item("provider")?)?;
    // A final result, tests_complete and a release request may share one turn.
    // Yield as soon as a new order exists; never issue a second one here.
    for _ in 0..3 {
        let step = match field(&driver.run, "state")?.as_str() {
            "returning" => {
                if matches!(driver.return_lease()?, Step::Continue) {
                    driver.transition("verifying", "inventory_reconciled", None)?;
                }
                Step::Yield
            }
            "verifying" => {
                return driver
                    .module
                    .getattr("evidence")?
                    .call_method1(
                        "seal",
                        (
                            mission.getattr("library")?,
                            &row,
                            project,
                            attempt,
                            &driver.run,
                            &driver.lease,
                            driver.worker()?,
                            mission.getattr("ctx")?,
                        ),
                    )
                    .map(Some);
            }
            "running" => driver.execute(&who, &target, &attempt)?,
            phase => driver.prepare(phase, &who, &target)?,
        };
        if matches!(step, Step::Yield) {
            break;
        }
        driver.run = driver
            .module
            .call_method1("current", (&driver.db, &mid, driver.run.get_item("id")?))?;
        mission.setattr("run", &driver.run)?;
    }
    Ok(None)
}

#[pyfunction]
fn mission_verified(mission: &Bound<'_, PyAny>, report: &str) -> PyResult<()> {
    let ctx = mission.getattr("ctx")?;
    ctx.set_item("report", report)?;
    let mut passed = true;
    for assertion in ctx.get_item("assertions")?.try_iter()? {
        if !assertion?.get_item("passed")?.is_truthy()? {
            passed = false;
            break;
        }
    }
    let kwargs = PyDict::new(mission.py());
    kwargs.set_item("done", true)?;
    let state = if passed { "passed" } else { "tested_failed" };
    mission.call_method("transition", (state, "proof_verified"), Some(&kwargs))?;
    Ok(())
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(mission_advance, module)?)?;
    module.add_function(wrap_pyfunction!(mission_verified, module)?)
}
