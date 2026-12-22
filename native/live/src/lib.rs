//! Browser client, compiled with wasm-bindgen. It has no input or control API.
//! Each visible screen pulls only a new frame after the last decoded one.
use gloo_timers::{callback::Timeout, future::TimeoutFuture};
use serde_json::Value;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};
use wasm_bindgen::{JsCast, prelude::*};
use wasm_bindgen_futures::{JsFuture, spawn_local};
use web_sys::{
    AbortController, Blob, Document, Element, HtmlImageElement, RequestInit, Response, Url,
};

fn text(node: &Element, sel: &str, s: &str) {
    if let Ok(Some(el)) = node.query_selector(sel)
        && el.text_content().as_deref() != Some(s)
    {
        el.set_text_content(Some(s));
    }
}
fn now() -> f64 {
    web_sys::window().unwrap().performance().unwrap().now()
}
fn caption(mode: &str) -> &'static str {
    match mode {
        "live" => "Live",
        "preview" => "JPEG preview",
        "ended" => "Device released",
        "hidden" => "Paused",
        "denied" => "Access revoked",
        "interrupted" => "Connection lost · Reconnecting",
        "quarantined" => "Release not confirmed",
        "unavailable" => "Preview unavailable",
        _ => "Connecting…",
    }
}
fn activity(op: &str) -> &'static str {
    match op {
        "tap" => "Tap",
        "long_press" => "Long press",
        "wait" => "Check",
        "type" => "Text input (hidden)",
        "key" => "Key press",
        "swipe" | "scroll" => "Scroll",
        "screenshot" => "Screenshot",
        "appearance" => "Appearance",
        "rotate" => "Rotation",
        "permission" => "Permission",
        "location" => "Location",
        "waiting" => "Waiting",
        "starting" => "Starting",
        "preparing" => "Preparing",
        "installing" => "Installing",
        "synchronizing" => "Waiting for the second device",
        "testing" => "Testing",
        "collecting" => "Collecting evidence",
        "cleaning" => "Releasing device",
        "returned" => "Done",
        "quarantined" => "Needs attention",
        _ => "Ready",
    }
}
fn status_label(row: &Value) -> String {
    let s = &row["stream"];
    if row["phase"] == "testing" && s["step"].as_u64().unwrap_or_default() > 0 {
        let step = s["step"].as_u64().unwrap();
        let total = s["total"].as_u64().unwrap_or_default();
        let action = activity(s["gesture"].as_str().unwrap_or_default());
        if total > 0 {
            return format!("Step {step} / {total} · {action}");
        }
        return format!("Action {step} · {action}");
    }
    if row["clean"] == true {
        return match row["passed"].as_bool() {
            Some(true) => "Test passed",
            Some(false) => "Test failed",
            _ => "Done",
        }
        .into();
    }
    activity(row["phase"].as_str().unwrap_or_default()).into()
}

struct Screen {
    id: String,
    node: Element,
    image: HtmlImageElement,
    last: RefCell<Option<String>>,
    cursor: RefCell<String>,
    generation: Cell<u64>,
    heartbeat: Cell<f64>,
    ended: Cell<bool>,
    denied: Cell<bool>,
    request: RefCell<Option<AbortController>>,
}
impl Screen {
    fn mode(&self, which: &str) {
        text(&self.node, "[data-status]", caption(which));
        let _ = self.node.set_attribute("data-mode", which);
    }
    fn clear(&self, mode: &str) {
        self.generation.set(self.generation.get() + 1);
        if let Some(abort) = self.request.take() {
            abort.abort();
        }
        self.cursor.take();
        self.heartbeat.set(now());
        self.image.set_hidden(true);
        let _ = self.image.remove_attribute("src");
        if let Some(url) = self.last.take() {
            let _ = Url::revoke_object_url(&url);
        }
        let _ = self.node.remove_attribute("data-frame");
        if let Ok(Some(marker)) = self.node.query_selector("mark") {
            let _ = marker.set_attribute("hidden", "");
        }
        if mode == "denied" {
            self.denied.set(true);
            text(&self.node, "[data-action]", "Ask for a new Live code.");
        }
        self.mode(mode);
    }
    fn update(&self, row: &Value) {
        let _ = self
            .node
            .set_attribute("data-phase", row["phase"].as_str().unwrap_or_default());
        if row["id"] != self.id || self.denied.get() {
            self.clear("denied");
            return;
        }
        text(&self.node, "[data-action]", &status_label(row));
        if let Some(app) = row["app"].as_str() {
            text(&self.node, "[data-app]", app);
        }
        if row["clean"] == true || row["phase"] == "quarantined" {
            self.ended.set(true);
            self.clear(if row["clean"] == true {
                "ended"
            } else {
                "quarantined"
            });
            if row["replay"].is_string()
                && let Ok(Some(a)) = self.node.query_selector("[data-replay]")
            {
                let _ = a.remove_attribute("hidden");
            }
            return;
        }
        let stream = &row["stream"];
        let reason = stream["reason"]
            .as_str()
            .map_or_else(String::new, |r| format!("No picture. {r}"));
        text(&self.node, "[data-reason]", &reason);
        let mode = stream["mode"].as_str().unwrap_or("connecting");
        if mode == "interrupted" || mode == "unavailable" {
            self.clear(mode);
            return;
        }
        if let Some(age) = stream["age_ms"].as_f64()
            && age < 2000.
        {
            self.heartbeat.set(now() - age);
        }
        if self.last.borrow().is_some() {
            self.mode(mode);
        }
        if let Ok(Some(marker)) = self.node.query_selector("mark") {
            if let (Some(x), Some(y)) =
                (stream["touch"]["x"].as_f64(), stream["touch"]["y"].as_f64())
            {
                let _ = marker.set_attribute(
                    "style",
                    &format!("left:{:.2}%;top:{:.2}%", x * 100., y * 100.),
                );
                let _ = marker.remove_attribute("hidden");
            } else {
                let _ = marker.set_attribute("hidden", "");
            }
        }
    }

    async fn frame(&self, doc: &Document) -> Result<(), JsValue> {
        let generation = self.generation.get();
        let cursor = self.cursor.borrow().clone();
        let suffix = if cursor.is_empty() {
            String::new()
        } else {
            format!("?after={cursor}")
        };
        let abort = AbortController::new()?;
        self.request.replace(Some(abort.clone()));
        let r = fetch(&format!("frames/{}{suffix}", self.id), &abort).await?;
        if self.generation.get() != generation || doc.hidden() {
            return Ok(());
        }
        match r.status() {
            204 => {
                if cursor.is_empty() {
                    TimeoutFuture::new(120).await;
                }
                return Ok(());
            }
            401 | 403 | 404 | 410 => {
                self.clear("denied");
                return Ok(());
            }
            429 => {
                TimeoutFuture::new(750).await;
                return Ok(());
            }
            200 => (),
            _ => return Err(JsValue::NULL),
        }
        let frame = r.headers().get("x-frame-id")?.unwrap_or_default();
        if frame.len() != 32
            || !frame.bytes().all(|b| b.is_ascii_hexdigit())
            || r.headers().get("content-type")?.as_deref() != Some("image/jpeg")
        {
            return Err(JsValue::NULL);
        }
        let blob: Blob = JsFuture::from(r.blob()?).await?.dyn_into()?;
        if !(1.0..=262144.0).contains(&blob.size()) {
            return Err(JsValue::NULL);
        }
        let url = Url::create_object_url_with_blob(&blob)?;
        let pic = HtmlImageElement::new()?;
        pic.set_src(&url);
        let success = JsFuture::from(pic.decode()).await.is_ok();
        if !success
            || generation != self.generation.get()
            || doc.hidden()
            || self.ended.get()
            || self.denied.get()
        {
            Url::revoke_object_url(&url)?;
            if !success {
                return Err(JsValue::NULL);
            }
            return Ok(());
        }
        self.image.set_src(&url);
        self.image.set_hidden(false);
        self.node.set_attribute("data-frame", &frame)?;
        if self.node.get_attribute("data-mode").as_deref() == Some("interrupted") {
            self.mode("connecting");
        }
        self.cursor.replace(frame);
        self.heartbeat.set(now());
        if let Some(old) = self.last.replace(Some(url)) {
            Url::revoke_object_url(&old)?;
        }
        Ok(())
    }
}
async fn fetch(url: &str, controller: &AbortController) -> Result<Response, JsValue> {
    let init = RequestInit::new();
    init.set_signal(Some(&controller.signal()));
    let cancel = controller.clone();
    let _timeout = Timeout::new(1450, move || cancel.abort());
    JsFuture::from(
        web_sys::window()
            .unwrap()
            .fetch_with_str_and_init(url, &init),
    )
    .await?
    .dyn_into()
}
async fn state() -> Result<Value, JsValue> {
    let r = fetch("state", &AbortController::new()?).await?;
    if matches!(r.status(), 401 | 403 | 404 | 410) {
        return Ok(Value::Null);
    }
    if r.status() != 200 {
        return Err(JsValue::NULL);
    }
    let s = JsFuture::from(r.text()?)
        .await?
        .as_string()
        .ok_or(JsValue::NULL)?;
    serde_json::from_str(&s).map_err(|_| JsValue::NULL)
}

#[wasm_bindgen(start)]
pub fn start() -> Result<(), JsValue> {
    let doc = web_sys::window().unwrap().document().ok_or(JsValue::NULL)?;
    let panels = doc.query_selector_all("article[data-id]")?;
    let mut list = Vec::new();
    for i in 0..panels.length() {
        let node: Element = panels.item(i).ok_or(JsValue::NULL)?.dyn_into()?;
        let image: HtmlImageElement = node
            .query_selector("img")?
            .ok_or(JsValue::NULL)?
            .dyn_into()?;
        let screen = Rc::new(Screen {
            id: node.get_attribute("data-id").ok_or(JsValue::NULL)?,
            image,
            node,
            last: Default::default(),
            cursor: Default::default(),
            generation: Cell::new(0),
            heartbeat: Cell::new(now()),
            denied: Cell::new(false),
            ended: Cell::new(false),
            request: Default::default(),
        });
        list.push(screen.clone());
        let d = doc.clone();
        spawn_local(async move {
            while !screen.ended.get() && !screen.denied.get() {
                if d.hidden() {
                    TimeoutFuture::new(150).await;
                    continue;
                }
                let generation = screen.generation.get();
                if screen.frame(&d).await.is_err() && generation == screen.generation.get() {
                    screen.clear("interrupted");
                    TimeoutFuture::new(500).await;
                }
            }
        });
    }
    let watch = list.clone();
    let d = doc.clone();
    let listener = Closure::<dyn FnMut()>::new(move || {
        for screen in &watch {
            if !screen.ended.get() && !screen.denied.get() {
                screen.clear(if d.hidden() { "hidden" } else { "connecting" });
            }
        }
    });
    doc.add_event_listener_with_callback("visibilitychange", listener.as_ref().unchecked_ref())?;
    listener.forget();
    let watchdog = list.clone();
    let visible = doc.clone();
    spawn_local(async move {
        while watchdog.iter().any(|s| !s.denied.get() && !s.ended.get()) {
            TimeoutFuture::new(100).await;
            for screen in &watchdog {
                if !visible.hidden()
                    && !screen.ended.get()
                    && !screen.denied.get()
                    && now() - screen.heartbeat.get() > 1850.
                {
                    screen.clear("interrupted");
                }
            }
        }
    });
    spawn_local(async move {
        while list.iter().any(|s| !s.denied.get() && !s.ended.get()) {
            if !doc.hidden() {
                let result = state().await;
                if !doc.hidden() {
                    for screen in &list {
                        if screen.ended.get() || screen.denied.get() {
                            continue;
                        }
                        match &result {
                            Ok(data) => match data["runs"]
                                .as_array()
                                .and_then(|a| a.iter().find(|r| r["id"] == screen.id))
                            {
                                Some(row) => screen.update(row),
                                None => screen.clear("denied"),
                            },
                            Err(_) => screen.clear("interrupted"),
                        }
                    }
                }
            }
            TimeoutFuture::new(180).await;
        }
    });
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overlays_never_echo_typed_input() {
        let row = serde_json::json!({"phase":"testing","stream":{"step":9,"total":24,"gesture":"type","text":"private"}});
        assert_eq!(status_label(&row), "Step 9 / 24 · Text input (hidden)");
        assert_eq!(activity("sensitive"), "Ready");
    }
}
