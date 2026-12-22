//! Translate only frozen steps. The broker still binds the issuing
//! principal, exact lease and approved artifact in its write transaction.
use super::ReplayError;
use base64::Engine;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyInt, PyList};
use serde_json::json;
use sha2::{Digest, Sha256};

#[pyfunction]
fn mission_mobile_call<'py>(
    plan: &Bound<'py, PyAny>,
    provider: &str,
    step: usize,
    binary: &Bound<'py, PyAny>,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    let py = plan.py();
    let module = py.import("ios_replay.cloud.autopilot.plan")?;
    let call = module.getattr("Call")?;
    let params = PyDict::new(py);
    let operation = match step {
        0 => {
            params.set_item(
                "media",
                module.getattr(if provider == "android" { "APK" } else { "ZIP" })?,
            )?;
            params.set_item("data", binary)?;
            call.call(("install", "install"), Some(&params))?
        }
        1 => {
            let bundle: String = plan.getattr("bundle")?.extract()?;
            params.set_item(
                "data",
                PyBytes::new(py, json!({"bundle": bundle}).to_string().as_bytes()),
            )?;
            call.call(("launch", "launch"), Some(&params))?
        }
        2 => {
            params.set_item("data", PyBytes::new(py, br#"{"touches":true}"#))?;
            call.call(("record", "record/start"), Some(&params))?
        }
        _ => {
            let index = step - 3;
            let steps = plan.getattr("steps")?;
            let count = steps.len()?;
            if index < count {
                let action = steps.get_item(index)?;
                if action.is_instance(&module.getattr("Assertion")?)? {
                    let query = PyDict::new(py);
                    query.set_item("limit", "500")?;
                    params.set_item("params", query)?;
                    call.call(("assert", "inspect", "GET"), Some(&params))?
                } else {
                    let kwargs = PyDict::new(py);
                    kwargs.set_item("exclude_none", true)?;
                    let action_json = action.call_method("model_dump_json", (), Some(&kwargs))?;
                    params.set_item("data", action_json.call_method0("encode")?)?;
                    call.call((action.getattr("op")?, "actions"), Some(&params))?
                }
            } else if index == count {
                call.call1(("encode", "record/stop"))?
            } else if index == count + 1 {
                call.call1(("report", "report"))?
            } else {
                return Ok(None);
            }
        }
    };
    Ok(Some(operation))
}

#[pyfunction]
fn mission_compute_call<'py>(
    compute: &Bound<'py, PyAny>,
    files: &Bound<'py, PyDict>,
    step: usize,
    ctx: &Bound<'py, PyDict>,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    let py = compute.py();
    let module = py.import("ios_replay.cloud.autopilot.plan")?;
    let call = module.getattr("Call")?;
    let params = PyDict::new(py);
    let query = PyDict::new(py);
    if step < files.len() {
        let mut names: Vec<String> = files.keys().extract()?;
        names.sort_unstable();
        let name = &names[step];
        let contents: String = files.as_any().get_item(name)?.extract()?;
        query.set_item("path", format!("/work/{name}"))?;
        query.set_item("sha256", crate::hash(&contents))?;
        params.set_item("data", PyBytes::new(py, contents.as_bytes()))?;
        params.set_item("media", module.getattr("BINARY")?)?;
        params.set_item("params", query)?;
        return call.call(("upload", "vm/files"), Some(&params)).map(Some);
    }
    let Some(command) = ctx.get_item("command")? else {
        let data = compute
            .getattr("command")?
            .call_method0("model_dump_json")?
            .call_method0("encode")?;
        params.set_item("data", data)?;
        return call
            .call(("execute", "vm/commands"), Some(&params))
            .map(Some);
    };
    if !ctx.contains("exit")? {
        for key in ["out", "err"] {
            query.set_item(key, ctx.call_method1("get", (key, 0))?.str()?)?;
        }
        query.set_item("wait", "2")?;
        params.set_item("params", query)?;
        return call
            .call(
                (
                    "observe",
                    format!("vm/commands/{}", command.extract::<String>()?),
                    "GET",
                ),
                Some(&params),
            )
            .map(Some);
    }
    let required = ctx.get_item("required")?;
    for name in compute.getattr("outputs")?.try_iter()? {
        let name: String = name?.extract()?;
        if let Some(keys) = &required
            && keys.contains(&name)?
        {
            continue;
        }
        query.set_item("path", format!("/work/{name}"))?;
        params.set_item("params", query)?;
        return call
            .call(("download", "vm/files", "GET"), Some(&params))
            .map(Some);
    }
    Ok(None)
}

fn check(ok: bool, code: &'static str) -> PyResult<()> {
    if !ok {
        return Err(ReplayError::new_err((
            code,
            "Inspect the recorded operation before continuing.",
            409,
        )));
    }
    Ok(())
}

fn counts(ctx: &Bound<'_, PyDict>, passed: usize, total: usize) -> PyResult<()> {
    let count = PyDict::new(ctx.py());
    count.set_item("passed", passed)?;
    count.set_item("total", total)?;
    ctx.set_item("counts", count)
}

fn add_assertion(ctx: &Bound<'_, PyDict>, result: &Bound<'_, PyAny>) -> PyResult<usize> {
    let assertions = ctx.call_method1("setdefault", ("assertions", PyList::empty(ctx.py())))?;
    assertions.call_method1("append", (result,))?;
    assertions.len()
}

fn bind_artifact(ctx: &Bound<'_, PyDict>, name: &str, hash: Option<&str>) -> PyResult<()> {
    ctx.call_method1("setdefault", ("required", PyDict::new(ctx.py())))?
        .set_item(name, hash)
}

/// Leave numeric equality to Python for arbitrary-size approved integers.
/// Only a JSON integer counts as an actual result, never a truth value.
fn suite(
    ctx: &Bound<'_, PyDict>,
    value: &Bound<'_, PyAny>,
    expected: &Bound<'_, PyAny>,
) -> PyResult<String> {
    let tests = value.get_item("tests")?;
    let total = expected.len()?;
    check(tests.len()? == total, "invalid_receipt")?;
    let assertions = PyList::empty(ctx.py());
    let mut count = 0;
    for i in 0..total {
        let case = tests.get_item(i)?;
        let want = expected.get_item(i)?;
        let actual = case.get_item("actual")?;
        check(
            actual.is_exact_instance_of::<PyInt>() && case.get_item("expected")?.eq(&want)?,
            "invalid_receipt",
        )?;
        let passed = actual.eq(&want)?;
        let verdict = case.get_item("passed")?;
        check(
            verdict.is_instance_of::<PyBool>() && verdict.eq(passed)?,
            "invalid_receipt",
        )?;
        count += usize::from(passed);
        let assertion = PyDict::new(ctx.py());
        assertion.set_item("label", format!("Test {}", i + 1))?;
        assertion.set_item("actual", actual)?;
        assertion.set_item("expected", want)?;
        assertion.set_item("passed", passed)?;
        assertions.append(assertion)?;
    }
    check(
        ctx.as_any().get_item("exit")?.eq(0)? == (count == total)
            && value.get_item("success")?.eq(count == total)?,
        "invalid_receipt",
    )?;
    ctx.set_item("assertions", assertions)?;
    counts(ctx, count, total)?;
    Ok(format!("{count}/{total}"))
}

fn observe(ctx: &Bound<'_, PyDict>, value: &Bound<'_, PyAny>) -> PyResult<String> {
    // Match b64decode(validate=True), which permits nonzero unused tail
    // bits while rejecting invalid alphabet characters and missing padding.
    const DECODER: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    let command = value.get_item("command")?;
    check(
        command
            .get_item("id")?
            .eq(ctx.as_any().get_item("command")?)?,
        "invalid_receipt",
    )?;
    for (stream, key) in [("stdout", "out"), ("stderr", "err")] {
        let data = value
            .get_item(format!("{stream}_b64"))?
            .extract::<String>()?;
        let bytes = DECODER
            .decode(data)
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("Invalid command encoding."))?;
        let offset: u64 = ctx
            .call_method1("get", (key, 0))?
            .extract()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("Invalid command offset."))?;
        let next = value.get_item(format!("{stream}_next"))?;
        let expected = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("Invalid command offset."))?;
        check(next.eq(expected)?, "invalid_receipt")?;
        ctx.set_item(key, next)?;
    }
    if !value.get_item("done")?.is_truthy()? {
        return Ok("running".into());
    }
    check(command.get_item("status")?.eq("exited")?, "outcome_unknown")?;
    for flag in ["timed_out", "cancelled", "truncated"] {
        check(!command.get_item(flag)?.is_truthy()?, "incomplete_command")?;
    }
    let code = command.get_item("code")?;
    ctx.set_item("exit", &code)?;
    Ok(format!("exit {code}"))
}

fn digest(data: &Bound<'_, PyBytes>) -> String {
    let bytes = data.as_bytes();
    data.py().detach(|| crate::hex(&Sha256::digest(bytes)))
}

#[pyfunction]
fn mission_compute_receipt(
    call: &Bound<'_, PyAny>,
    compute: &Bound<'_, PyAny>,
    data: &Bound<'_, PyBytes>,
    sha: Option<&str>,
    ctx: &Bound<'_, PyDict>,
) -> PyResult<String> {
    let py = call.py();
    let decode = || py.import("json")?.call_method1("loads", (data,));
    match call.getattr("label")?.extract::<String>()?.as_str() {
        "upload" => {
            let result = decode()?;
            let payload = call.getattr("data")?;
            let payload = payload.cast::<PyBytes>()?;
            check(
                result
                    .get_item("path")?
                    .eq(call.getattr("params")?.get_item("path")?)?
                    && result.get_item("sha256")?.eq(digest(payload))?
                    && result.get_item("size")?.eq(payload.as_bytes().len())?,
                "checksum_mismatch",
            )?;
        }
        "execute" => {
            let command: String = decode()?.get_item("id")?.extract()?;
            check(
                command.len() == 32 && command.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f')),
                "invalid_receipt",
            )?;
            ctx.set_item("command", command)?;
            return Ok("started".into());
        }
        "observe" => return observe(ctx, &decode()?),
        "download" => {
            let path: String = call.getattr("params")?.get_item("path")?.extract()?;
            let name = path.rsplit('/').next().unwrap_or_default();
            let hash = digest(data);
            check(
                !data.as_bytes().is_empty() && sha == Some(hash.as_str()),
                "checksum_mismatch",
            )?;
            bind_artifact(ctx, name, sha)?;
            let checksums = compute.getattr("checksums")?;
            if checksums.is_truthy()? {
                let want = checksums.get_item(name)?;
                let passed = want.eq(&hash)? && ctx.as_any().get_item("exit")?.eq(0)?;
                let assertion = PyDict::new(py);
                assertion.set_item("label", name)?;
                assertion.set_item("expected", want)?;
                assertion.set_item("actual", hash)?;
                assertion.set_item("passed", passed)?;
                add_assertion(ctx, &assertion)?;
            } else if name == "report.json" {
                return suite(ctx, &decode()?, &compute.getattr("expected")?);
            } else {
                ctx.set_item("binary_sha", hash)?;
            }
        }
        _ => {}
    }
    Ok("confirmed".into())
}

/// A diagnostic selector can explain what was actually observed; it must
/// never satisfy the primary assertion. Continue scanning all primary nodes
/// to reject malformed snapshots even after a matching node.
#[pyfunction]
fn mission_assess<'py>(
    step: &Bound<'py, PyAny>,
    tree: &Bound<'py, PyAny>,
    ctx: &Bound<'py, PyDict>,
) -> PyResult<Bound<'py, PyAny>> {
    let py = step.py();
    let module = py.import("ios_replay.cloud.autopilot.plan")?;
    let truncated = tree.call_method1("get", ("truncated",))?;
    let nodes = tree.call_method1("get", ("nodes",))?;
    check(
        truncated.is_instance_of::<PyBool>()
            && !truncated.is_truthy()?
            && nodes.is_instance_of::<PyList>(),
        "incomplete_snapshot",
    )?;
    let matches = module.getattr("matches")?;
    let target = step.getattr("target")?;
    let value = step.getattr("value")?;
    let selected = step.getattr("selected")?;
    let mut observed = None;
    let mut matched = false;
    for node in nodes.try_iter()? {
        let node = node?;
        if !matches.call1((&node, &target))?.is_truthy()? || matched {
            continue;
        }
        let present = (value.is_none() || node.call_method1("get", ("value",))?.eq(&value)?)
            && (selected.is_none()
                || node
                    .call_method1("get", ("selected", false))?
                    .eq(&selected)?);
        if present || observed.is_none() {
            observed = Some(node);
        }
        matched = present;
    }
    let primary = observed.is_some();
    let diagnostic = step.getattr("observe")?;
    if !primary && !diagnostic.is_none() {
        for node in nodes.try_iter()? {
            let node = node?;
            if matches.call1((&node, &diagnostic))?.is_truthy()? {
                observed = Some(node);
                break;
            }
        }
    }
    let result = module.call_method1("expectation", (step, ctx))?;
    let observation = if primary {
        "present"
    } else if observed.is_some() {
        "alternative"
    } else {
        "absent"
    };
    let mut actual = String::from("absent");
    if let Some(node) = observed {
        let mut text = String::from("present");
        for key in ["value", "label"] {
            let value = node.call_method1("get", (key,))?;
            if value.is_truthy()? {
                text = value.str()?.extract()?;
                break;
            }
        }
        actual = module.call_method1("filtered", (text,))?.extract()?;
        if !selected.is_none() {
            actual.push_str(" · selected=");
            actual.push_str(
                &node
                    .call_method1("get", ("selected", false))?
                    .str()?
                    .to_string(),
            );
        }
    }
    result.set_item("observation", observation)?;
    result.set_item("actual", actual)?;
    result.set_item("passed", step.getattr("present")?.eq(matched)?)?;
    Ok(result)
}

fn gesture(
    module: &Bound<'_, PyModule>,
    action: &Bound<'_, PyAny>,
    label: &str,
    ctx: &Bound<'_, PyDict>,
) -> PyResult<Option<String>> {
    let selector = action.getattr("target")?;
    if !selector.is_instance(&module.getattr("Selector")?)? {
        return Ok(None);
    }
    // Never use coordinates, typed text or a worker-provided label.
    let mut value = selector.getattr("text")?;
    if !value.is_truthy()? {
        value = selector.getattr("identifier")?;
    }
    let filtered: String = module.call_method1("filtered", (value,))?.extract()?;
    let clean: String = filtered.chars().take(96).collect();
    if !clean.is_empty() {
        ctx.set_item(format!("last_{label}"), &clean)?;
        if label == "tap" {
            let prefix: String = module.getattr("CONFIRMED_TAP")?.extract()?;
            return Ok(Some(prefix + &clean));
        }
    }
    Ok(None)
}

fn movie(
    module: &Bound<'_, PyModule>,
    value: &Bound<'_, PyAny>,
    ctx: &Bound<'_, PyDict>,
) -> PyResult<()> {
    let movie = module
        .getattr("Movie")?
        .call_method1("model_validate", (value,))?;
    let video = movie.getattr("video")?;
    check(
        movie.getattr("frames")?.gt(0)?
            && movie.getattr("duration")?.gt(0)?
            && video.getattr("bytes")?.gt(0)?,
        "invalid_movie",
    )?;
    let evidence = PyDict::new(value.py());
    let name: String = video.getattr("name")?.extract()?;
    let hash: String = movie.getattr("sha256")?.extract()?;
    evidence.set_item("name", &name)?;
    for key in ["sha256", "frames", "duration"] {
        evidence.set_item(key, movie.getattr(key)?)?;
    }
    ctx.set_item("video", evidence)?;
    bind_artifact(ctx, &name, Some(&hash))
}

#[pyfunction]
fn mission_mobile_receipt(
    call: &Bound<'_, PyAny>,
    plan: &Bound<'_, PyAny>,
    step: usize,
    value: &Bound<'_, PyAny>,
    ctx: &Bound<'_, PyDict>,
) -> PyResult<String> {
    let py = call.py();
    let module = py.import("ios_replay.cloud.autopilot.plan")?;
    let label: String = call.getattr("label")?.extract()?;
    let action = || {
        let index = step
            .checked_sub(3)
            .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("Invalid step."))?;
        plan.getattr("steps")?.get_item(index)
    };
    match label.as_str() {
        "install" | "launch" => check(
            value.get_item("bundle")?.eq(plan.getattr("bundle")?)?,
            "wrong_application",
        )?,
        _ if call.getattr("path")?.eq("actions")? => {
            check(value.get_item("op")?.eq(&label)?, "invalid_receipt")?;
            if label != "wait" {
                ctx.call_method1("pop", ("last_wait", py.None()))?;
            }
            if matches!(label.as_str(), "wait" | "tap")
                && let Some(note) = gesture(&module, &action()?, &label, ctx)?
            {
                return Ok(note);
            }
        }
        "assert" => {
            let result = mission_assess(&action()?, value, ctx)?;
            ctx.call_method1("pop", ("pending_assertion", py.None()))?;
            let total = add_assertion(ctx, &result)?;
            let mut count = 0;
            for assertion in ctx.as_any().get_item("assertions")?.try_iter()? {
                count += usize::from(assertion?.get_item("passed")?.is_truthy()?);
            }
            counts(ctx, count, total)?;
            let verdict = if result.get_item("passed")?.is_truthy()? {
                "passed"
            } else {
                "failed"
            };
            return Ok(format!("{verdict} · {}", result.get_item("label")?));
        }
        "encode" => movie(&module, value, ctx)?,
        "report" => {
            let name: String = value.get_item("artifact")?.get_item("name")?.extract()?;
            check(
                name.ends_with(".html") && value.get_item("errors")?.eq(0)?,
                "report_error",
            )?;
            bind_artifact(ctx, &name, None)?;
        }
        _ => {}
    }
    Ok("confirmed".into())
}
pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(mission_assess, module)?)?;
    module.add_function(wrap_pyfunction!(mission_mobile_receipt, module)?)?;
    module.add_function(wrap_pyfunction!(mission_compute_receipt, module)?)?;
    module.add_function(wrap_pyfunction!(mission_mobile_call, module)?)?;
    module.add_function(wrap_pyfunction!(mission_compute_call, module)?)
}
