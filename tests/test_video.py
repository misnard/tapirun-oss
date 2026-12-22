import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import av
import pytest
from PIL import Image

from ios_replay.apps import archive
from ios_replay.models import Recording, Replay, Scenario
from ios_replay.session import Session
from ios_replay.simctl import catalog, choose
from ios_replay.video import analyze, edited_time, idle_cuts, timeline

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "Sentiers"
OUT = ROOT / "out"


def test_cut_mapping():
    cuts = idle_cuts(
        [{"op": "tap", "time": 8, "duration": 2}, {"op": "tap", "time": 10.25, "duration": 0.5}], 20
    )
    assert cuts == [(1.25, 7.75), (11.75, 19.6)]
    assert edited_time(9, cuts) == 2.5
    assert edited_time(7, cuts) == edited_time(2, cuts) == 1.25
    assert edited_time(20, cuts) == 5.65


def test_slow_capture_and_selector_wait_do_not_freeze_a_demo():
    # A capture on a loaded device took 5098 ms. Keep its timestamp, not its encoding wait.
    events = [
        {
            "op": "screenshot",
            "step": {"op": "screenshot"},
            "file": "screen-0001.png",
            "at_ms": 298,
            "duration_ms": 5098,
        },
        {
            "op": "tap",
            "step": {"op": "tap", "target": {"text": "Next"}},
            "at_ms": 5984,
            "duration_ms": 1956,
            "input_delay_ms": 916,
            "touch": {"x": 20, "y": 40, "size": [400, 800]},
        },
    ]
    steps, marks, cuts = timeline(events, 0, 9.0, True)
    assert cuts == [(1.25, 6.65)]
    assert marks[0]["video_time"] == 0.298
    assert marks[1]["gesture_time"] == 1.5
    assert edited_time(9.0, cuts) == 3.6
    original, raw, cuts = timeline(events, 0, 9.0, False)
    assert not cuts and raw[1]["gesture_time"] == 6.9
    assert steps == original and steps[1]["pause_ms"] == 588


def test_scenario_roundtrip():
    scenario = Scenario.model_validate_json((SAMPLE / "scenario.json").read_bytes())
    events = [
        {
            "op": step.op,
            "step": step.model_dump(exclude_none=True, exclude_defaults=True),
            "at_ms": i * 2500,
            "duration_ms": 100,
        }
        for i, step in enumerate(scenario.steps)
    ]
    actions, marks, cuts = timeline(events, 0, 60, True)
    result = Scenario(bundle=scenario.bundle, steps=actions)
    assert len(result.steps) == len(scenario.steps)
    assert actions[1]["pause_ms"] == 2400
    assert cuts
    assert marks[0]["video_time"] == 0


def verify_movie(s, result):
    path = s.files / result["video"]["name"]
    assert path.is_file()
    info = analyze(path, s.work / "check.jpg", verify_all=True)
    assert info["decoded"] > 100
    assert info["sha256"] == result["sha256"]
    assert info["fps"] == 30
    with path.open("rb") as f:
        header = f.read(256 * 1024)
        assert 0 < header.index(b"moov") < header.index(b"mdat")
    with Image.open(s.files / result["thumbnail"]["name"]) as thumb:
        assert thumb.format == "JPEG"
        thumb.verify()
    return json.loads((s.files / result["metadata"]["name"]).read_text())


@pytest.mark.simulator
@pytest.mark.skipif(
    os.environ.get("IOS_REPLAY_SIMULATOR_TESTS") != "1", reason="Real iOS device opt-in"
)
def test_capture_and_replay():
    subprocess.run([sys.executable, SAMPLE / "build.py"], check=True)
    s = Session(OUT / "engine", uuid.uuid4().hex)
    try:
        print(s.provision(*choose(catalog())), flush=True)
        with archive(OUT / "Sentiers.app") as f:
            s.launch(s.install(f)["bundle"])
        scenario = Scenario.model_validate_json((SAMPLE / "scenario.json").read_bytes())
        s.start_recording(Recording(touches=True, trim_idle=True))
        assert s.inspect()["nodes"]
        for i, step in enumerate(scenario.steps):
            if i == 3:
                time.sleep(3)
            s.action(step)
        video = s.stop_recording()
        print(video, flush=True)
        meta = verify_movie(s, video)
        assert meta["trimmed_seconds"] > 1.5
        assert any("touch" in e for e in meta["events"])
        assert len(list(s.files.glob("screen-*"))) == 5
        s.reset()
        saved = Scenario.model_validate_json((s.files / video["actions"]["name"]).read_bytes())
        replay = s.replay(Replay(scenario=saved, pace_ms=250, touches=False))
        print(replay, flush=True)
        assert not verify_movie(s, replay)["touches"]
        assert replay["steps"] == len(scenario.steps)
        assert len(list(s.files.glob("screen-*"))) == 10
        with av.open(str(s.files / replay["video"]["name"])) as media:
            assert media.streams.video[0].codec_context.name == "h264"
    finally:
        s.destroy()


def test_ffmpeg_two_hundred_touch_markers_and_cuts(tmp_path):
    """Exercise the actual encoder at the API limit, including expression parser depth."""
    import imageio_ffmpeg

    from ios_replay.video import transcode

    source = tmp_path / "input.mp4"
    movie = tmp_path / "output.mp4"
    subprocess.run(
        [
            imageio_ffmpeg.get_ffmpeg_exe(),
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=black:s=320x480:r=30:d=3",
            "-an",
            "-c:v",
            "libx264",
            str(source),
        ],
        check=True,
        timeout=30,
    )
    marks = [
        {
            "gesture_time": i * 0.002,
            "touch": {"x": 160, "y": 260, "x2": 220, "y2": 180, "size": [320, 480]},
        }
        for i in range(198)
    ] + [
        {"gesture_time": 0.8, "touch": {"x": 80, "y": 130, "size": [320, 480]}},
        {"gesture_time": 1.96, "touch": {"x": 240, "y": 360, "size": [320, 480]}},
    ]
    cuts = [(1.55 + i * 0.004, 1.552 + i * 0.004) for i in range(200)]
    transcode(source, movie, 3.0, marks, cuts)
    with av.open(str(movie)) as container:
        frames = {
            i: f.to_image() for i, f in enumerate(container.decode(video=0)) if i in (30, 46, 66)
        }
        assert container.streams.video[0].frames == 78
    assert min(frames[30].getpixel((80, 130))) > 135
    assert max(frames[30].getpixel((240, 360))) < 20
    assert frames[46].getextrema()[0][1] < 20
    assert min(frames[66].getpixel((240, 360))) > 135
    assert max(frames[66].getpixel((80, 130))) < 20


def test_sparse_frames_keep_swipe_and_static_tail_at_30_fps(tmp_path):
    import imageio_ffmpeg

    from ios_replay.video import filter_graph, transcode

    source = tmp_path / "sparse.mov"
    movie = tmp_path / "output.mp4"
    subprocess.run(
        [
            imageio_ffmpeg.get_ffmpeg_exe(),
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=black:s=1200x600:r=2:d=1",
            "-c:v",
            "libx264",
            str(source),
        ],
        check=True,
        timeout=30,
    )
    touch = {"x": 200, "y": 300, "x2": 1000, "y2": 300, "size": [1200, 600], "duration": 0.4}
    marks = [{"gesture_time": 0.02, "touch": touch}]
    graph, overlay = filter_graph(1.5, [], marks)
    assert overlay and graph.index("scale=") < graph.index("fps=30") < graph.index("overlay=")
    transcode(source, movie, 1.5, marks, [])
    with av.open(str(movie)) as container:
        frames = list(container.decode(video=0))
        assert len(frames) == 45 and container.streams.video[0].average_rate == 30
        assert frames[-1].to_image().size == (1080, 540)
        # A swipe between two source frames must be visible at intermediate positions.
        for i, x in [(6, 360), (9, 540), (12, 720)]:
            assert min(frames[i].to_image().getpixel((x, 270))) > 135
        assert frames[-1].to_image().getextrema()[0][1] < 20


def test_replay_flag_requires_complete_inputs_and_single_app():
    from ios_replay.video import replayable

    steps = [{"op": "tap", "target": {"text": "OK"}}]
    assert replayable("org.app", [{"op": "tap"}], steps)
    assert not replayable("org.app", [], [])
    assert not replayable(None, [], steps)
    assert not replayable("org.app", [], [{"op": "type", "sensitive": True}])
    for op in ("launch", "reset", "replay_failed", "error", "exit"):
        assert not replayable("org.app", [{"op": op}], steps)


@pytest.mark.parametrize(
    ("canvas", "size"), [("story", (1080, 1920)), ("wide", (1920, 1080)), ("square", (1080, 1080))]
)
def test_canvas_preserves_touch_alignment(tmp_path, canvas, size):
    import imageio_ffmpeg

    from ios_replay.video import transcode

    source = tmp_path / "source.mov"
    movie = tmp_path / "result.mp4"
    subprocess.run(
        [
            imageio_ffmpeg.get_ffmpeg_exe(),
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=black:s=320x640:r=30:d=1",
            "-c:v",
            "libx264",
            str(source),
        ],
        check=True,
        timeout=30,
    )
    transcode(
        source,
        movie,
        1,
        [{"gesture_time": 0, "touch": {"x": 160, "y": 320, "size": [320, 640]}}],
        [],
        canvas,
    )
    with av.open(str(movie)) as container:
        frames = list(container.decode(video=0))
        assert len(frames) == 30
        assert container.streams.video[0].name == "h264"
        frame = frames[6].to_image()
        assert frame.size == size
        center = (size[0] // 2, size[1] // 2)
        assert min(frame.getpixel(center)) > 130
        assert max(frames[-1].to_image().getpixel(center)) < 20
