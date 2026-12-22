//! Request permissions for browser sessions and project-scoped agents.
//! A scoped agent owned by an administrator never inherits the console.
use super::id;
use pyo3::prelude::*;

#[pyfunction]
pub(super) fn allowed_route(method: &str, path: &str, web: bool, owner: bool) -> bool {
    let Some(action) = path.strip_prefix("/v1/") else {
        return false;
    };
    let components: Vec<_> = action.split('/').take(7).collect();
    let parts = components.as_slice();
    if web && owner {
        let infra = match (method, parts) {
            (
                "GET",
                [
                    "organization" | "stats" | "metrics" | "hosts" | "history" | "activity"
                    | "images" | "deployment" | "incidents",
                ]
                | ["usage", "statement"],
            ) => true,
            ("GET", ["timeline" | "jobs", key]) => id(key),
            ("GET" | "POST" | "DELETE", ["artifacts", key, "replay"]) => id(key),
            ("POST", ["estimate"]) => true,
            ("POST", ["hosts", host, "drain" | "resume"]) => id(host),
            _ => false,
        };
        if infra {
            return true;
        }
    }
    if let (true, ["google", "agents", tail @ ..]) = (web, parts) {
        return match tail {
            [] => true,
            [key] | [key, "kit"] => id(key),
            ["pair", key] => matches!(method, "GET" | "POST") && id(key),
            _ => false,
        };
    }
    match (method, parts) {
        ("GET", ["whoami" | "capacity" | "projects" | "missions" | "artifacts"]) => true,
        (
            "GET",
            ["missions" | "artifacts" | "agent-links", key]
            | ["missions", key, "source"]
            | ["missions", key, "proposals", "2" | "3" | "4" | "5"]
            | ["artifacts", key, "download"],
        ) => id(key),
        ("GET", ["missions", mid, "live", run]) => id(mid) && id(run),
        ("GET", ["google", "library"]) | ("POST", ["google", "launch"]) => web,
        ("POST", ["missions", mid, "cancel"]) => id(mid),
        ("POST", ["missions"]) => !web,
        ("POST", ["missions", key, "repair"]) | ("DELETE", ["agent-links", key]) => !web && id(key),
        (
            "GET",
            [
                "projects",
                project,
                "build-missions",
                "ios" | "android",
                "approval",
            ],
        )
        | ("POST", ["projects", project, "build-missions", "ios" | "android"]) => {
            !web && id(project)
        }
        _ => false,
    }
}
