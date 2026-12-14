"""A failed segment is discarded independently of a completed sibling."""
import io
import random
import subprocess
import time
import zipfile
from pathlib import Path

import pytest

from tests.helpers.native_fixture import native_fixture

pytestmark = pytest.mark.requires_watch_broker


def _wait_display(events, predicate):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            display = native_fixture("display_events", path=str(events))
        except subprocess.CalledProcessError:
            pass
        else:
            result = predicate(display)
            if result:
                return result
        time.sleep(0.05)
    pytest.fail("Retained missing-volume policy transition did not settle")


def _retained_carrier(package, tmp_path):
    # The correct middle volume is absent. Two supplied candidates for its slot
    # both fail after the first complete member; the real worker exhausts them.
    # A separate successful ZIP in the head must survive cleanup and retry.
    watched = tmp_path / "watched"
    watched.mkdir()
    nested = io.BytesIO()
    with zipfile.ZipFile(nested, "w") as archive:
        archive.writestr("nested.txt", b"verified nested member")
    first = nested.getvalue()
    (tmp_path / "a.zip").write_bytes(first)
    (tmp_path / "b.txt").write_bytes(random.Random(2026).randbytes(2600))
    # Compress each member separately so the inner ZIP signature is not a
    # second top-level embedded input. Stored (-mx=0) bytes exercise carrier
    # boundary discovery instead of this retained-member recovery transition.
    subprocess.run(
        [str(package.tools / "7z.exe"), "a", "-t7z", "-mx=1", "-ms=off", "-v1k",
         str(watched / "series.7z"), "a.zip", "b.txt"],
        cwd=tmp_path, check=True, capture_output=True,
    )
    parts = sorted(watched.glob("series.7z.*"))
    assert len(parts) == 3
    correct_middle = parts[1].read_bytes()
    first_candidate = bytearray(correct_middle)
    first_candidate[20] ^= 0xFF
    parts[1].write_bytes(first_candidate)
    second_candidate = bytearray(first_candidate)
    second_candidate[30] ^= 0xFF
    (watched / "series.7z.02").write_bytes(second_candidate)
    sibling = io.BytesIO()
    with zipfile.ZipFile(sibling, "w") as archive:
        archive.writestr("sibling.txt", b"independent successful segment")
    head = parts[0]
    head.write_bytes(b"prefix" + sibling.getvalue() + b"between" + head.read_bytes())
    return watched, head, parts, correct_middle, first


def _retained_blocker(display, head):
    # Diagnostic history is size-bounded and may omit owner/path after a large
    # recovery payload. The live blocker is the durable completion boundary;
    # callers verify the actual retained member bytes below.
    for row in display["live"]:
        if (row.get("event") == "suspended_missing_volume"
                and Path(row.get("path", "")) == head):
            return row["task_id"].split("|", 1)[0]
    return None


def _accepted(display, head, owner):
    if any(row.get("event") == "suspended_missing_volume"
           and Path(row.get("path", "")) == head for row in display["live"]):
        return False
    return any(row.get("event") == "done" and Path(row.get("path", "")) == head
               and row.get("owner") != owner for row in display["history"])


@pytest.mark.parametrize("partial", [False, True])
def test_watch_retries_only_discarded_segment_after_volume_change(package, tmp_path, partial):
    watched, head, parts, correct_middle, first = _retained_carrier(package, tmp_path)
    output = tmp_path / "out"
    # This case tests recovery eligibility, not main's independent size/project
    # authorization gate (the large partial b.txt would reject the small ZIP).
    package.configure(recursive_extract=1, extraction={"content_requirement": "complete"},
                      recursive_authorization={"enabled": False},
                      post_extract={"archive_cleanup_mode": "k", "flatten_single_directory": False})
    package.json("watch", "add", watched, "-d", "-o", output)
    package.json("daemon", "start", "-nt")
    events = package.data / ".sunpack_watch" / "events.json"

    owner = _wait_display(events, lambda display: _retained_blocker(display, head))
    display = native_fixture("display_events", path=str(events))
    segments = {row["event"]: row for row in display["live"]
                if "members" in row and Path(row["path"]) == head}
    assert set(segments) == {"done", "suspended_missing_volume"}
    assert segments["done"]["members"] == [str(head)]
    assert set(map(Path, segments["suspended_missing_volume"]["members"])) >= {head, parts[-1]}
    assert segments["done"]["task_id"] != segments["suspended_missing_volume"]["task_id"]
    sibling, = output.rglob("sibling.txt")
    container = sibling.parent.parent
    assert list(container.iterdir()) == [sibling.parent]
    assert not list(output.rglob("a.zip"))
    assert not list(output.rglob("b.txt"))
    sibling_before = (sibling.stat().st_ino, sibling.stat().st_mtime_ns, sibling.read_bytes())
    head_before = (head.stat().st_ino, head.stat().st_mtime_ns, head.read_bytes())
    if partial:
        package.configure(extraction={"content_requirement": "allow_partial"})
        package.json("watch", "reload")
        assert _retained_blocker(package.watch_display(), head) == owner
        # A new, still corrupt middle volume triggers a fresh partial extraction.
        changed = bytearray(correct_middle)
        changed[40] ^= 0xFF
        # A producer can truncate the peer and keep writing across a restart.
        # The other corrupt alias must not satisfy the head in that interval.
        with parts[1].open("wb") as writer:
            package.await_watch_event("candidate_busy", path=parts[1].name)
            assert _retained_blocker(package.watch_display(), head) == owner
            assert package.json("daemon", "stop")["summary"]["running"] is False
            assert package.run("--persistent-shutdown").returncode == 0
            package.json("daemon", "start", "-nt")
            # Restored live cards receive a fresh task ID on cold start.
            assert _retained_blocker(package.watch_display(), head) is not None
            assert not list(output.rglob("a.zip"))
            writer.write(changed)
    else:
        parts[1].write_bytes(correct_middle)

    _wait_display(events, lambda display: _accepted(display, head, owner))
    assert package.json("daemon", "stop")["summary"]["running"] is False
    retained, = output.rglob("a.zip")
    assert retained.read_bytes() == first
    assert retained.parent.parent == container and retained.parent != sibling.parent
    if not partial:
        assert list(output.rglob("b.txt")) == [retained.parent / "b.txt"]
        assert (retained.parent / "b.txt").read_bytes() == (tmp_path / "b.txt").read_bytes()
    assert list(output.rglob("sibling.txt")) == [sibling]
    assert (sibling.stat().st_ino, sibling.stat().st_mtime_ns, sibling.read_bytes()) == sibling_before
    assert (head.stat().st_ino, head.stat().st_mtime_ns, head.read_bytes()) == head_before
