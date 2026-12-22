"use strict";
const byId = id => document.getElementById(id);
const videos = Array.from(document.querySelectorAll("video"));
const rows = Array.from(document.querySelectorAll(".event"));
const timeline = byId("timeline");
const download = byId("download");
const picker = byId("chooser");
let current;
let previous = null;
let manualScrollUntil = 0;
for (const event of ["wheel", "touchstart", "pointerdown"]) {
  timeline.addEventListener(event, () => { manualScrollUntil = Date.now() + 3500; }, { passive: true });
}

function sync() {
  const match = rows.filter(row => row.dataset.clip === current.id &&
    Number(row.dataset.seek) <= current.currentTime + 0.035).pop();
  if (match === previous) return;
  if (previous) previous.classList.remove("current");
  previous = match;
  if (match) {
    match.classList.add("current");
    if (Date.now() > manualScrollUntil && !match.hidden) {
      const area = timeline.getBoundingClientRect();
      const bounds = match.getBoundingClientRect();
      if (bounds.top < area.top || bounds.bottom > area.bottom) {
        timeline.scrollTop += bounds.top - area.top - area.height * 0.35;
      }
    }
  }
}

function show(video) {
  if (current && current !== video) current.pause();
  current = video;
  for (const other of videos) other.hidden = other !== current;
  if (picker) picker.value = current.id;
  download.href = current.src;
  download.download = current.dataset.name;
  download.hidden = false;
  byId("format").textContent = current.dataset.format;
  byId("duration").textContent = current.dataset.duration;
  sync();
}

if (videos.length) {
  for (const video of videos) {
    video.addEventListener("timeupdate", () => { if (current === video) sync(); });
    video.addEventListener("error", () => {
      byId("format").textContent = "Lecture indisponible. Téléchargez le MP4.";
    });
  }
  show(videos[0]);
  if (picker) picker.addEventListener("change", () => show(byId(picker.value)));
}
for (const row of rows.filter(row => row.dataset.clip)) {
  row.addEventListener("click", () => {
    const video = byId(row.dataset.clip);
    show(video);
    video.currentTime = Number(row.dataset.seek);
    if (window.matchMedia("(max-width:767px)").matches) {
      video.scrollIntoView({ block: "center" });
    }
    sync();
  });
}

function filter(errors) {
  byId("all").setAttribute("aria-pressed", String(!errors));
  byId("errors").setAttribute("aria-pressed", String(errors));
  for (const row of rows) row.hidden = errors && !row.classList.contains("bad");
  byId("no-errors").hidden = !errors || rows.some(row => !row.hidden);
  timeline.scrollTop = 0;
}
byId("all").addEventListener("click", () => filter(false));
byId("errors").addEventListener("click", () => filter(true));

const dialog = byId("lightbox");
for (const shot of document.querySelectorAll(".shots button")) {
  shot.addEventListener("click", () => {
    const image = shot.querySelector("img");
    byId("preview").src = image.src;
    byId("caption").textContent = image.alt;
    byId("save").download = image.dataset.name;
    byId("save").href = image.src;
    dialog.showModal();
  });
}
byId("close").addEventListener("click", () => dialog.close());
dialog.addEventListener("click", event => {
  if (event.target === dialog) dialog.close();
});
