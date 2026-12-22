//! Accessibility parity with accessibility.py and android/driver.py. Read retries
//! stop before the gesture. A suggestion must never act as a selector.
use super::*;
use icu_normalizer::ComposingNormalizer;
use std::time::{Duration, Instant};
const ROLES: &[&str] = &[
    "any",
    "other",
    "application",
    "group",
    "window",
    "sheet",
    "drawer",
    "alert",
    "dialog",
    "button",
    "radioButton",
    "radioGroup",
    "checkBox",
    "disclosureTriangle",
    "popUpButton",
    "comboBox",
    "menuButton",
    "toolbarButton",
    "popover",
    "keyboard",
    "key",
    "navigationBar",
    "tabBar",
    "tabGroup",
    "toolbar",
    "statusBar",
    "table",
    "tableRow",
    "tableColumn",
    "outline",
    "outlineRow",
    "browser",
    "collectionView",
    "slider",
    "pageIndicator",
    "progressIndicator",
    "activityIndicator",
    "segmentedControl",
    "picker",
    "pickerWheel",
    "switch",
    "toggle",
    "link",
    "image",
    "icon",
    "searchField",
    "scrollView",
    "scrollBar",
    "staticText",
    "textField",
    "secureTextField",
    "datePicker",
    "textView",
    "menu",
    "menuItem",
    "menuBar",
    "menuBarItem",
    "map",
    "webView",
    "incrementArrow",
    "decrementArrow",
    "timeline",
    "ratingIndicator",
    "valueIndicator",
    "splitGroup",
    "splitter",
    "relevanceIndicator",
    "colorWell",
    "helpTag",
    "matte",
    "dockItem",
    "ruler",
    "rulerMarker",
    "grid",
    "levelIndicator",
    "cell",
    "layoutArea",
    "layoutItem",
    "handle",
    "stepper",
    "tab",
    "touchBar",
    "statusItem",
];
const TEXT: &[&str] = &["label", "value", "title", "placeholder"];
fn control(role: &str) -> bool {
    matches!(
        role,
        "button"
            | "link"
            | "textField"
            | "secureTextField"
            | "switch"
            | "toggle"
            | "key"
            | "searchField"
            | "slider"
            | "stepper"
            | "textView"
    )
}
fn role(node: &Value) -> &str {
    node["role"].as_str().unwrap_or("other")
}
fn num(n: &Value) -> f64 {
    n.as_f64().unwrap_or_default()
}
fn normalize(raw: &Value) -> Value {
    let i = raw["elementType"].as_u64().unwrap_or(1) as usize;
    let role = ROLES
        .get(i)
        .map_or_else(|| format!("role{i}"), |s| s.to_string());
    let rect = ["X", "Y", "Width", "Height"]
        .map(|k| (num(&raw["frame"][k]) * 100.).round_ties_even() / 100.);
    let mut node = json!({"role":role,"frame":rect});
    for (from, to) in [
        ("identifier", "id"),
        ("label", "label"),
        ("title", "title"),
        ("placeholderValue", "placeholder"),
        ("value", "value"),
    ] {
        if raw[from].is_null() || raw[from] == "" || (to == "value" && role == "secureTextField") {
            continue;
        }
        let s = if let Some(s) = raw[from].as_str() {
            s.to_string()
        } else {
            raw[from].to_string()
        };
        node[to] = json!(s.chars().take(4096).collect::<String>());
    }
    for (from, to, wanted) in [
        ("enabled", "enabled", false),
        ("selected", "selected", true),
        ("hasFocus", "focused", true),
    ] {
        if raw[from] == wanted {
            node[to] = json!(wanted);
        }
    }
    if let Some(children) = raw["children"].as_array().filter(|v| !v.is_empty()) {
        node["children"] = Value::Array(children.iter().map(normalize).collect());
    }
    node
}
fn label_controls(n: &mut Value) {
    let label = matches!(
        role(n),
        "textField" | "secureTextField" | "button" | "switch" | "checkBox"
    ) && n["label"].as_str().is_none_or(str::is_empty);
    if role(n) == "secureTextField"
        && let Some(map) = n.as_object_mut()
    {
        map.remove("value");
    }
    if let Some(children) = n.get_mut("children").and_then(Value::as_array_mut) {
        for child in children.iter_mut() {
            label_controls(child);
        }
        if label {
            let mut labels = children
                .iter()
                .filter(|c| matches!(role(c), "group" | "staticText"))
                .filter_map(|c| c["label"].as_str())
                .filter(|s| !s.is_empty());
            if let Some(first) = labels.next()
                && labels.all(|s| s == first)
            {
                n["label"] = json!(first);
            }
        }
    }
}
fn walk<'a>(n: &'a Value, v: &mut Vec<&'a Value>) {
    v.push(n);
    if let Some(a) = n["children"].as_array() {
        for c in a {
            walk(c, v)
        }
    }
}
fn viewport(root: &Value) -> Result<[f64; 2]> {
    let size = [num(&root["frame"][2]), num(&root["frame"][3])];
    if size.iter().any(|n| *n <= 0.) {
        return Err(conflict("empty_screen", "No active application window."));
    }
    Ok(size)
}
fn center(n: &Value) -> [f64; 2] {
    let f = &n["frame"];
    [0, 1].map(|i| ((num(&f[i]) + num(&f[i + 2]) / 2.) * 10.).round_ties_even() / 10.)
}
fn inside([x, y]: [f64; 2], [w, h]: [f64; 2]) -> bool {
    (0.0..w).contains(&x) && (0.0..h).contains(&y)
}
fn visible(root: &Value) -> Result<Vec<&Value>> {
    let size = viewport(root)?;
    let mut nodes = Vec::new();
    walk(root, &mut nodes);
    nodes.retain(|n| {
        num(&n["frame"][2]) > 0. && num(&n["frame"][3]) > 0. && inside(center(n), size)
    });
    Ok(nodes)
}
fn norm(s: &str) -> String {
    crate::mcp::casefold(&ComposingNormalizer::new_nfc().normalize(s.trim()))
}
pub(super) fn matches(n: &Value, target: &Value) -> bool {
    if target["role"]
        .as_str()
        .is_some_and(|r| !r.eq_ignore_ascii_case(role(n)))
    {
        return false;
    }
    if let Some(id) = target["identifier"].as_str() {
        return n["id"] == id;
    }
    let Some(text) = target["text"].as_str() else {
        return false;
    };
    let text = norm(text);
    TEXT.iter().filter_map(|&k| n[k].as_str()).any(|s| {
        if target["contains"] == true {
            norm(s).contains(&text)
        } else {
            norm(s) == text
        }
    })
}
fn find<'a>(root: &'a Value, t: &Value) -> Result<&'a Value> {
    let mut choices = visible(root)?
        .into_iter()
        .filter(|n| matches(n, t))
        .collect::<Vec<_>>();
    if t["role"].is_null() && choices.iter().any(|n| control(role(n))) {
        choices.retain(|n| control(role(n)));
    }
    if choices.len() > 1 && t["index"].is_null() {
        return Err(conflict(
            "ambiguous",
            "Multiple matching elements. Provide role or zero-based index.",
        ));
    }
    choices
        .get(t["index"].as_u64().unwrap_or_default() as usize)
        .copied()
        .ok_or_else(|| {
            Error::new(
                "not_found",
                "No matching element on screen. Inspect or scroll first.",
                404,
            )
        })
}

fn compact(root: &Value, limit: usize) -> Result<Value> {
    let mut seen = Vec::new();
    let mut result = Vec::new();
    let mut truncated = false;
    for n in visible(root)? {
        let r = role(n);
        if matches!(
            r,
            "application" | "window" | "image" | "scrollBar" | "key" | "other"
        ) || (!control(r) && n["id"].is_null() && TEXT.iter().all(|&k| n[k].is_null()))
        {
            continue;
        }
        if r == "staticText" && seen.contains(&&n["label"]) && n["id"].is_null() {
            continue;
        }
        if control(r) || r == "cell" {
            seen.push(&n["label"]);
        }
        if result.len() == limit {
            truncated = true;
            break;
        }
        let mut item = n.clone();
        let fields = item.as_object_mut().ok_or_else(invalid)?;
        fields.remove("children");
        fields.remove("frame");
        for val in fields.values_mut() {
            if let Some(s) = val.as_str() {
                *val = json!(s.chars().take(200).collect::<String>());
            }
        }
        item["at"] = json!(center(n));
        result.push(item);
    }
    Ok(json!({"nodes":result,"size":viewport(root)?,"truncated":truncated}))
}
pub(super) fn observe(root: &Value) -> Value {
    let labels = visible(root)
        .unwrap_or_default()
        .into_iter()
        .filter(|n| matches!(role(n), "button" | "staticText" | "link" | "checkBox"))
        .filter_map(|n| n["label"].as_str())
        .map(|s| s.chars().take(140).collect::<String>())
        .take(24)
        .collect::<Vec<_>>();
    json!(labels)
}
// An app can show again what was typed into it, whole or cut.
fn private(label: &str, withheld: &[String]) -> bool {
    let label = norm(label);
    withheld
        .iter()
        .any(|secret| label.contains(secret) || secret.contains(&label))
}
/// Say what was searched and what was there instead, with only a few short labels.
fn unseen(target: &Value, labels: &Value, withheld: &[String]) -> String {
    let mut what = match (target["text"].as_str(), target["identifier"].as_str()) {
        (Some(s), _) if private(s, withheld) => "The target".to_owned(),
        (Some(s), _) => crate::quote(s, 80),
        (_, Some(id)) => format!("Identifier {}", crate::quote(id, 80)),
        _ => "The target".to_owned(),
    };
    if let Some(role) = target["role"].as_str() {
        what.push_str(&format!(" with role {}", crate::quote(role, 64)));
    }
    if let Some(index) = target["index"].as_u64() {
        what.push_str(&format!(" at index {index}"));
    }
    let mut shown = Vec::new();
    for label in labels.as_array().into_iter().flatten() {
        let label = crate::quote(label.as_str().unwrap_or_default().trim(), 40);
        if label != "“”" && !shown.contains(&label) && shown.len() < 6 {
            shown.push(label);
        }
    }
    let seen = if shown.is_empty() {
        "No label is visible.".to_owned()
    } else {
        format!("Visible labels: {}.", shown.join(", "))
    };
    format!("{what} is not on screen. {seen} Inspect or scroll first.")
}
pub(super) fn snapshot(driver: &mut dyn device::Driver) -> Result<Value> {
    let android = driver.android();
    for _ in 0..if android { 10 } else { 1 } {
        let mut data = driver.call(&json!({"op":"inspect"}))?;
        if data["root"].is_object() {
            let mut root = data["root"].take();
            if android {
                label_controls(&mut root);
            } else {
                root = normalize(&root);
            }
            viewport(&root)?;
            return Ok(root);
        }
        if android {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Err(conflict("empty_screen", "No active application window."))
}
pub(super) fn inspect(driver: &mut dyn device::Driver, query: &Value) -> Result<Value> {
    let root = snapshot(driver)?;
    if query["full"] == "true" || query["full"] == true {
        return Ok(json!({"root":root}));
    }
    let limit = query["limit"]
        .as_str()
        .unwrap_or("80")
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=500).contains(n))
        .ok_or_else(invalid)?;
    compact(&root, limit)
}

fn point(t: &Value) -> [f64; 2] {
    [num(&t["x"]), num(&t["y"])]
}
pub(super) fn perform(
    driver: &mut dyn device::Driver,
    step: &Value,
    observed: &mut Value,
) -> Result<Value> {
    let op = step["op"].as_str().ok_or_else(invalid)?;
    let android = driver.android();
    match op {
        "type" => {
            if step["sensitive"] == true
                && let Some(secret) = step["text"].as_str().map(norm).filter(|s| !s.is_empty())
            {
                driver.withheld().push(secret);
            }
            return driver.call(&json!({"op":if android{"text"}else{"type"},"text":step["text"]}));
        }
        "key" if !android => {
            let value = match step["key"].as_str() {
                Some("return") => "\n",
                Some("space") => " ",
                Some("delete") => "\u{8}",
                _ => {
                    return Err(Error::new(
                        "unsupported_action",
                        "Use Android for system navigation keys.",
                        422,
                    ));
                }
            };
            return driver.call(&json!({"op":"type","text":value}));
        }
        "tap" | "long_press" | "swipe" | "scroll" | "wait" => (),
        _ => return driver.system(step),
    }
    let t = &step["target"];
    let mut data = json!({});
    let target = !t.is_null() && t["x"].is_null();
    let deadline = Instant::now() + Duration::from_secs_f64(num(&step["timeout"]));
    let (size, start, end) = loop {
        let root = match snapshot(driver) {
            Ok(v) => v,
            Err(e) if target && e.code == "empty_screen" && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(150));
                continue;
            }
            Err(e) => return Err(e),
        };
        let size = viewport(&root)?;
        if target {
            let n = match find(&root, t) {
                Ok(n) => n,
                Err(e) if e.code == "not_found" && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(150));
                    continue;
                }
                Err(mut e) => {
                    let withheld = driver.withheld();
                    *observed = observe(&root);
                    if let Some(labels) = observed.as_array_mut() {
                        labels.retain(|s| !private(s.as_str().unwrap_or_default(), withheld));
                    }
                    if e.code == "not_found" {
                        e.message = unseen(t, observed, withheld);
                    }
                    return Err(e);
                }
            };
            if op == "wait" {
                let mut hit = n.clone();
                hit.as_object_mut().unwrap().remove("children");
                return Ok(json!({"match":hit}));
            }
            if n["enabled"] == false {
                return Err(conflict("disabled", "The matching control is disabled."));
            }
            if !android && control(role(n)) && t["index"].is_null() {
                data["role"] = json!(ROLES.iter().position(|v| v == &role(n)));
                data["identifier"] = n["id"].clone();
                data["label"] = n["label"].clone();
            }
            break (size, center(n), None);
        }
        if !t.is_null() {
            break (size, point(t), None);
        }
        if !step["start"].is_null() {
            break (size, point(&step["start"]), Some(point(&step["end"])));
        }
        let dir = step["direction"].as_str().ok_or_else(invalid)?;
        let d = if op == "swipe" { 0.30 } else { 0.18 };
        let axis = usize::from(matches!(dir, "up" | "down"));
        let sign = if matches!(dir, "up" | "left") {
            1.
        } else {
            -1.
        };
        let pair = |f: f64| {
            [0, 1].map(|i| {
                ((0.5 + if axis == i { sign * d * f } else { 0. }) * size[i] * 10.)
                    .round_ties_even()
                    / 10.
            })
        };
        break (size, pair(1.), Some(pair(-1.)));
    };
    if !inside(start, size) || end.is_some_and(|p| !inside(p, size)) {
        return Err(Error::new(
            "outside_screen",
            "Point outside the screen.",
            422,
        ));
    }
    let [x, y] = start;
    data["x"] = json!(x);
    data["y"] = json!(y);
    let mut touch = json!({"size":size,"x":x,"y":y});
    data["op"] = if let Some([x2, y2]) = end {
        let velocity =
            step["velocity"]
                .as_f64()
                .unwrap_or(if op == "swipe" { 1500. } else { 650. });
        data["x2"] = json!(x2);
        data["y2"] = json!(y2);
        data["velocity"] = json!(velocity);
        touch["x2"] = json!(x2);
        touch["y2"] = json!(y2);
        touch["duration"] = json!((x - x2).hypot(y - y2) / velocity);
        json!("drag")
    } else if op == "long_press" {
        data["duration"] = step["duration"].clone();
        touch["duration"] = step["duration"].clone();
        json!("press")
    } else {
        json!("tap")
    };
    let result = driver.call(&data)?;
    for axis in ["x", "y"] {
        if result[axis].is_number() {
            touch[axis] = result[axis].clone();
        }
    }
    Ok(json!({"touch":touch,"started":result["started"]}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn raw(role: u32, label: &str, y: f64) -> Value {
        json!({"elementType":role,"label":label,"frame":{"X":0,"Y":y,"Width":402,"Height":48}})
    }
    #[test]
    fn rc14_tree_and_selectors() {
        let mut root = raw(2, "", 0.);
        root["frame"]["Height"] = json!(874);
        let mut button = raw(9, "Été", 112.);
        button["identifier"] = json!("summer");
        button["children"] = json!([raw(48, "Été", 0.)]);
        let mut field = raw(49, "", 0.);
        field["placeholderValue"] = json!("Prénom");
        field["value"] = json!("Maya");
        let mut secure = raw(50, "Password", 0.);
        secure["value"] = json!("private");
        root["children"] = json!([button, raw(9, "Été", 1000.), field, secure]);
        let tree = normalize(&root);
        assert_eq!(
            find(&tree, &json!({"text":"e\u{301}te\u{301}"})).unwrap()["id"],
            "summer"
        );
        assert_eq!(
            find(&tree, &json!({"identifier":"summer"})).unwrap()["label"],
            "Été"
        );
        assert_eq!(
            find(&tree, &json!({"text":"Prénom"})).unwrap()["value"],
            "Maya"
        );
        assert_eq!(
            find(&tree, &json!({"text":"may","contains":true})).unwrap()["placeholder"],
            "Prénom"
        );
        assert!(!tree.to_string().contains("private"));
        let c = compact(&tree, 80).unwrap();
        assert_eq!(c["nodes"].as_array().unwrap().len(), 3);
        assert_eq!(c["nodes"][0]["at"], json!([201., 136.]));
        assert_eq!(compact(&tree, 1).unwrap()["truncated"], true);
        root["children"] = json!([raw(9, "Go", 20.), raw(9, "Go", 80.)]);
        let tree = normalize(&root);
        assert_eq!(
            find(&tree, &json!({"text":"Go"})).unwrap_err().code,
            "ambiguous"
        );
        assert_eq!(
            find(&tree, &json!({"text":"Go","index":1})).unwrap()["frame"][1],
            80.
        );
        assert_eq!(
            find(&tree, &json!({"text":"Goo"})).unwrap_err().code,
            "not_found"
        );
    }
    #[test]
    fn a_missing_target_lists_a_few_short_labels() {
        let many = (0..9).map(|n| format!("Row {n}")).collect::<Vec<_>>();
        assert_eq!(
            unseen(&json!({"identifier":"save","index":2}), &json!(many), &[]),
            "Identifier “save” at index 2 is not on screen. Visible labels: “Row 0”, “Row 1”, “Row 2”, “Row 3”, “Row 4”, “Row 5”. Inspect or scroll first."
        );
        let odd = json!(["", " ", "Go", "Go", "a\u{1b}[2J", "x".repeat(50)]);
        assert_eq!(
            unseen(&json!({"text":"Goo"}), &odd, &[]),
            format!(
                "“Goo” is not on screen. Visible labels: “Go”, “a [2J”, “{}…”. Inspect or scroll first.",
                "x".repeat(40)
            )
        );
        assert_eq!(
            unseen(&json!({"text":"Goo"}), &json!([]), &[]),
            "“Goo” is not on screen. No label is visible. Inspect or scroll first."
        );
        let secret = [norm("Hunter2 blue")];
        assert!(private("Hello HUNTER2 Blue!", &secret) && private("hunter2", &secret));
        assert!(!private("Save", &secret));
    }
}
