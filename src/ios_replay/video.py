"""Frame-accurate post-processing of variable-frame-rate simctl recordings."""

from __future__ import annotations

import hashlib
import signal
import subprocess as sp
import time
from pathlib import Path

import av
import imageio_ffmpeg
from PIL import Image, ImageDraw

from ._native import backend
from .common import ReplayError, write_json
from .journal import Journal, describe
from .models import Canvas, Recording
from .simctl import Device, tool_env


def idle_cuts(steps: list[dict], duration: float) -> list[tuple[float, float]]:
    """Cut only gaps between actions. Keep a short introduction and the final state."""
    if backend is not None:
        return backend.video_idle_cuts(steps, duration)
    cuts = []
    last = 0.35
    for step in steps:
        if step["op"] == "wait":
            continue
        end = step["time"] + step["duration"]
        # A tap can spend several seconds waiting for its selector to appear.
        # The driver reports when injection began, separately from the request.
        at = min(end, step.get("gesture_time", step["time"]))
        if at - last > 1.8:
            cuts.append((last + 0.9, at - 0.25))
        # Preserve the screen at capture time. Encoding a screenshot is not a
        # visible interaction and can be particularly slow on a busy Mac.
        last = max(last, at if step["op"] == "screenshot" else end)
    if duration - last > 2.2:
        cuts.append((last + 1.0, duration - 0.4))
    return cuts


def edited_time(t: float, cuts: list[tuple[float, float]]) -> float:
    if backend is not None:
        return backend.video_edited_time(t, cuts)
    return round(t - sum(max(0, min(t, end) - start) for start, end in cuts), 3)


def timeline(
    events: list[dict], start_ms: int, duration: float, trim: bool
) -> tuple[list[dict], list[dict], list]:
    if backend is not None:
        return backend.video_timeline(events, start_ms, duration, trim)
    actions = []
    marks = []
    previous = 0
    for event in events:
        if "step" not in event:
            continue
        offset = max(0, event["at_ms"] - start_ms)
        actions.append({**event["step"], "pause_ms": min(3600000, max(0, offset - previous))})
        previous = offset + event["duration_ms"]
        mark = {"op": event["op"], "time": offset / 1000, "duration": event["duration_ms"] / 1000}
        if "touch" in event:
            mark["touch"] = event["touch"]
            mark["gesture_time"] = (offset + event.get("input_delay_ms", 0)) / 1000
        if "file" in event:
            mark["file"] = event["file"]
        marks.append(mark)
    cuts = idle_cuts(marks, duration) if trim else []
    for mark in marks:
        mark["video_time"] = edited_time(mark["time"], cuts)
        if "touch" in mark:
            mark["gesture_time"] = edited_time(mark["gesture_time"], cuts)
    return actions, marks, cuts


def marker_image(path: Path) -> None:
    # Anti-aliased, semi-transparent ring so a touch never hides the whole label.
    image = Image.new("RGBA", (288, 288))
    draw = ImageDraw.Draw(image)
    draw.ellipse((4, 4, 284, 284), fill=(0, 30, 30, 52))
    draw.ellipse(
        (13, 13, 275, 275), fill=(255, 137, 72, 112), outline=(255, 255, 255, 238), width=13
    )
    draw.ellipse((99, 99, 189, 189), fill=(255, 255, 255, 220))
    image.resize((72, 72), Image.Resampling.LANCZOS).save(path)


def time_expression(clock: str, values: list[tuple[float, str]]) -> str:
    """Select the latest segment at time t with logarithmic expression depth.

    FFmpeg rejects deeply nested conditionals and long sums. A flat sequence of
    200 touches or idle cuts exceeds its expression parser's recursion limit.
    """
    if len(values) == 1:
        return values[0][1]
    mid = len(values) // 2
    before = time_expression(clock, values[:mid])
    after = time_expression(clock, values[mid:])
    return f"if(lt({clock},{values[mid][0]:.4f}),{before},{after})"


def marker_filter(marks: list[dict]) -> str:
    if backend is not None:
        return backend.video_marker_filter(marks)
    gates = []
    axes = {"x": [], "y": []}
    for mark in marks:
        if not (touch := mark.get("touch")):
            continue
        start = mark["gesture_time"] + 0.08
        dt = max(0.10, touch.get("duration", 0.28))
        end = start + dt + 0.13
        gates.append((start, f"between(t,{start:.4f},{end:.4f})"))
        for index, key in enumerate(axes):
            value = touch[key] / touch["size"][index]
            pos = f"{value:.6f}"
            if key + "2" in touch:
                delta = touch[key + "2"] / touch["size"][index] - value
                pos += f"+({delta:.6f})*clip((t-{start:.4f})/{dt:.4f},0,1)"
            axes[key].append((start, pos))
    if not gates:
        return ""
    x = time_expression("t", axes["x"])
    y = time_expression("t", axes["y"])
    gate = time_expression("t", gates)
    return (
        f"overlay=x='W*({x})-w/2':y='H*({y})-h/2':enable='{gate}':eof_action=repeat:format=yuv420"
    )


def filter_graph(
    duration: float,
    cuts: list[tuple[float, float]],
    marks: list[dict],
    canvas: Canvas = "native",
    rotation: int = 0,
) -> tuple[str, bool]:
    if backend is not None:
        return backend.video_filter_graph(duration, cuts, marks, canvas, rotation)
    length = max(0.5, edited_time(duration, cuts))
    parts = ["setpts=PTS-STARTPTS"]
    if rotation:
        parts.append({1: "transpose=cclock", 2: "hflip,vflip", 3: "transpose=clock"}[rotation])
    if cuts:
        remove = time_expression("t", [(a, f"between(t,{a:.4f},{b:.4f})") for a, b in cuts])
        cumulative = 0.0
        shifts = [(0.0, "0")]
        for a, b in cuts:
            cumulative += b - a
            shifts.append((b, f"{cumulative:.4f}"))
        shift = time_expression("T", shifts)
        parts += [f"select='not({remove})'", f"setpts='PTS-({shift})/TB'"]
    # Scale the sparse simctl frames once, before fps and tpad repeat them.
    # Overlay still runs at 30 fps so touches move even on a static screen.
    parts += [
        "scale='min(iw,1080)':-2:flags=lanczos",
        f"tpad=stop_mode=clone:stop_duration={length:.4f}",
        "fps=30",
        f"trim=duration={length:.4f}",
        "setsar=1",
    ]
    graph = "[0:v]" + ",".join(parts)
    marker = marker_filter(marks)
    if marker:
        graph += f"[base];[base][1:v]{marker}"
    if canvas != "native":
        width, height = {"story": (1080, 1920), "wide": (1920, 1080), "square": (1080, 1080)}[
            canvas
        ]
        graph += (
            f",scale={width}:{height}:force_original_aspect_ratio=decrease:force_divisible_by=2"
            f",pad={width}:{height}:(ow-iw)/2:(oh-ih)/2:color=0x10251f,setsar=1"
        )
    return graph + ",format=yuv420p[out]", bool(marker)


def transcode(
    source: Path,
    destination: Path,
    duration: float,
    marks: list[dict],
    cuts: list,
    canvas: Canvas = "native",
    rotation: int = 0,
) -> None:
    graph, overlay = filter_graph(duration, cuts, marks, canvas, rotation)
    args = [
        imageio_ffmpeg.get_ffmpeg_exe(),
        "-hide_banner",
        "-nostdin",
        "-loglevel",
        "error",
        "-y",
        "-threads",
        "2",
        "-i",
        str(source),
    ]
    if overlay:
        marker = source.with_suffix(".png")
        marker_image(marker)
        args.extend(["-i", str(marker)])
    args.extend(
        [
            "-filter_complex_threads",
            "3",
            "-filter_complex",
            graph,
            "-map",
            "[out]",
            "-an",
            "-c:v",
            "libx264",
            "-preset",
            "veryfast",
            "-crf",
            "18",
            "-threads",
            "4",
            "-pix_fmt",
            "yuv420p",
            "-movflags",
            "+faststart",
            str(destination),
        ]
    )
    try:
        job = sp.run(args, env=tool_env(), capture_output=True, timeout=max(120, duration * 3))
    except sp.TimeoutExpired as e:
        raise ReplayError("encoding_timeout", "FFmpeg exceeded its time budget.", 504) from e
    if job.returncode:
        reason = job.stderr.decode(errors="replace").replace(str(Path.home()), "~")
        raise ReplayError("encoding_failed", reason[-700:] or "MP4 export failed.", 502)


def analyze(path: Path, thumbnail: Path, *, verify_all: bool = False) -> dict:
    try:
        with av.open(str(path)) as container:
            video = container.streams.video[0]
            ctx = video.codec_context
            first = next(container.decode(video))
            if ctx.name != "h264" or first.format.name != "yuv420p" or not container.duration:
                raise ReplayError("invalid_video", "Expected an H.264 yuv420p video.", 502)
            info = {
                "codec": ctx.name,
                "pixel_format": first.format.name,
                "width": first.width,
                "height": first.height,
                "duration": round(container.duration / av.time_base, 3),
                "fps": float(video.average_rate),
                "frames": video.frames,
            }
            image = first.to_image()
            image.thumbnail((600, 1000), Image.Resampling.LANCZOS)
            image.save(thumbnail, quality=88)
            if verify_all:
                container.seek(0)
                decoded = sum(1 for _ in container.decode(video))
                if not decoded or decoded != video.frames:
                    raise ReplayError(
                        "invalid_video", "Decoded frame count differs from the MP4 index.", 502
                    )
                info["decoded"] = decoded
        with path.open("rb") as f:
            info["sha256"] = hashlib.file_digest(f, "sha256").hexdigest()
        return info
    except (av.error.FFmpegError, IndexError, StopIteration, OSError) as exc:
        raise ReplayError("invalid_video", "Could not decode the video.", 502) from exc


def replayable(bundle: str | None, events: list[dict], steps: list[dict]) -> bool:
    # The scenario only carries foreground actions. A bundle switch, a fresh
    # install or a redacted field cannot be reproduced from those alone.
    if backend is not None:
        return backend.video_replayable(bundle, events, steps)
    return (
        bool(bundle and steps)
        and not any(s.get("sensitive") for s in steps)
        and not any(
            e["op"]
            in {"stop", "launch", "reset", "install", "uninstall", "exit", "replay_failed", "error"}
            for e in events
        )
    )


class Recorder:
    """One owned simctl process. The raw movie and marker stay private."""

    def __init__(
        self, device: Device, journal: Journal, bundle: str | None, options: Recording, number: int
    ):
        self.device = device
        self.journal = journal
        self.bundle = bundle
        self.options = options
        self.tag = f"{number:03d}"
        self.raw = journal.path / "work" / f"source-{self.tag}.mov"
        self.log = self.raw.with_suffix(".log")
        self.process: sp.Popen | None = None
        self.start_time = 0.0
        self.event_index = 0
        self.rotation = 0

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.start_time

    def start(self) -> dict:
        requested = time.monotonic()
        with self.log.open("wb") as stream:
            self.process = sp.Popen(
                [
                    "xcrun",
                    "simctl",
                    "io",
                    self.device.udid,
                    "recordVideo",
                    "--codec=h264",
                    "--mask=ignored",
                    self.raw,
                ],
                env=tool_env(),
                stdin=sp.DEVNULL,
                stderr=stream,
                stdout=sp.DEVNULL,
                start_new_session=True,
            )
        try:
            while time.monotonic() - requested < 25:
                if self.process.poll() is not None:
                    raise ReplayError("capture_failed", "simctl could not start recording.", 502)
                if b"Recording started" in self.log.read_bytes():
                    self.start_time = time.monotonic()
                    self.journal.record("record_start", requested, recording=self.tag)
                    self.event_index = len(self.journal.events)
                    return {"recording": self.tag, **self.options.model_dump()}
                time.sleep(0.06)
            raise ReplayError("capture_timeout", "simctl did not produce its first frame.", 504)
        except BaseException:
            self.abort()
            raise

    def abort(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGINT)
            try:
                self.process.wait(timeout=12)
            except sp.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.raw.unlink(missing_ok=True)

    def finish(self) -> dict:
        start = time.monotonic()
        duration = start - self.start_time
        if not self.process or self.process.poll() is not None:
            raise ReplayError("capture_interrupted", "Recording stopped unexpectedly.", 502)
        self.process.send_signal(signal.SIGINT)
        try:
            rc = self.process.wait(timeout=45)
        except sp.TimeoutExpired as e:
            self.abort()
            raise ReplayError(
                "capture_timeout", "simctl did not finalize the recording.", 504
            ) from e
        if rc or not self.raw.is_file() or not self.raw.stat().st_size:
            raise ReplayError("capture_failed", "simctl failed to save its QuickTime file.", 502)
        return self.publish(start, duration)

    def publish(self, start: float, duration: float) -> dict:
        """Both backends share timing, overlays, encoding, metadata and replay files."""
        start_ms = round((self.start_time - self.journal.start) * 1000)
        events = self.journal.events[self.event_index :]
        steps, marks, cuts = timeline(events, start_ms, duration, self.options.trim_idle)
        movie = self.raw.with_suffix(".mp4")
        transcode(
            self.raw,
            movie,
            duration,
            marks if self.options.touches else [],
            cuts,
            self.options.canvas,
            self.rotation,
        )
        thumbnail = self.raw.with_suffix(".jpg")
        info = analyze(movie, thumbnail)
        folder = self.journal.files
        video = folder / f"video-{self.tag}.mp4"
        poster = folder / f"poster-{self.tag}.jpg"
        actions = folder / f"actions-{self.tag}.json"
        metadata = folder / f"video-{self.tag}.json"
        movie.replace(video)
        thumbnail.replace(poster)
        self.raw.unlink()
        self.raw.with_suffix(".png").unlink(missing_ok=True)
        write_json(actions, {"version": 1, "bundle": self.bundle, "steps": steps})
        summary = {
            **info,
            "recording": self.tag,
            "source_seconds": round(duration, 3),
            "trimmed_seconds": round(sum(b - a for a, b in cuts), 3),
            "touches": self.options.touches,
            "canvas": self.options.canvas,
            "steps": len(steps),
            "replayable": replayable(self.bundle, events, steps),
            "video": describe(video),
            "thumbnail": describe(poster),
            "actions": describe(actions),
        }
        write_json(metadata, {**summary, "events": marks, "cuts": cuts})
        self.journal.record("record_stop", start, file=video.name, recording=self.tag)
        self.journal.flush()
        return {**summary, "metadata": describe(metadata)}
