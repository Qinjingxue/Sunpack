"""Shared split-carrier inputs and recovery for CLI, Watch and GUI contracts."""

import io
import json
import zipfile

from tests.helpers.real_archives import (
    ArchiveFixtureFactory,
    create_encrypted_rar_archive,
    create_rar4_archive,
    create_zip_multidisk_archive,
)


PASSWORD = "format-volume-key"
SIBLING = b"independent embedded archive"


def make_split_carrier(root, kind, password=None):
    options = dict(payload_size=160 * 1024, split_volume_size=48 * 1024)
    if kind.startswith("zip"):
        if kind == "zip-two-disks":
            options["split_volume_size"] = None
        case = create_zip_multidisk_archive(root, "carrier", password=password, **options)
    elif password:
        case = create_encrypted_rar_archive(
            root, "carrier", password=password, rar4=kind == "rar4",
            header_encrypt=True, split=True, **options,
        )
    elif kind == "rar4":
        case = create_rar4_archive(root, "carrier", split=True, compression_level=0, **options)
    else:
        case = ArchiveFixtureFactory().create(
            root, "carrier", "rar", split=True, compression_level=0, **options,
        )
    originals = sorted(case.archive_dir.iterdir(), key=lambda path: (path != case.entry_path, path.name))
    assert len(originals) >= 2
    parts = []
    for index, source in enumerate(originals, 1):
        target = source.with_name("shared.jpg" if index == 1 else f"shared.chunk{index}.opaque")
        source.rename(target)
        parts.append(target)
    sibling = io.BytesIO()
    with zipfile.ZipFile(sibling, "w") as archive:
        archive.writestr("sibling.txt", SIBLING)
    # Both the head offset and the boundary before an independent sibling must
    # survive discovery -> password planning -> native-volume callbacks.
    parts[0].write_bytes(b"unrecognized-carrier-prefix\0" * 211 + parts[0].read_bytes()
                        + b"gap" * 37 + sibling.getvalue() + b"suffix" * 11)
    return case, parts


def assert_split_carrier_outputs(output, case):
    paths = list(output.rglob(case.marker_name))
    assert len(paths) == 1, paths
    assert paths[0].read_text(encoding="utf-8") == case.marker_text
    siblings = list(output.rglob("sibling.txt"))
    assert len(siblings) == 1, siblings
    assert siblings[0].read_bytes() == SIBLING
    return siblings[0]


def watch_encrypted_rar5_recovery(package, tmp_path, project=None):
    # One lifecycle covers a password-blocked candidate, decrypted missing slot,
    # persisted sibling ownership, and eventual cleanup after volume arrival.
    case, parts = make_split_carrier(tmp_path, "rar5", PASSWORD)
    missing = parts[1].read_bytes()
    parts[1].unlink()
    output = tmp_path / "out"
    package.configure(post_extract={"archive_cleanup_mode": "d", "flatten_single_directory": False})
    package.json("watch", "add", "-d", "-o", output, case.archive_dir)
    with package.watch_session():
        package.await_watch_event("failed_password", root=case.archive_dir)
    events = package.watch_display()
    blocked = [row for row in (*events["history"], *events["live"])
               if row.get("event") == "failed_password"]
    assert len(blocked) == 1, blocked
    if project:
        project("password", [path for path in parts if path != parts[1]], None)
    sibling, = output.rglob("sibling.txt")
    before = (sibling, sibling.stat().st_ino, sibling.stat().st_mtime_ns)
    assert all(path.is_file() for path in parts if path != parts[1])
    assert package.run("--persistent-shutdown").returncode == 0
    package.configure(user_passwords=[PASSWORD])
    with package.watch_session():
        package.await_watch_event("suspended_missing_volume", root=case.archive_dir)
    assert all(path.is_file() for path in parts if path != parts[1])
    assert not list(output.rglob(case.marker_name))
    events = package.watch_display()
    assert any(row.get("event") == "suspended_missing_volume" for row in events["live"]), json.dumps(events, ensure_ascii=False)
    assert len(list(output.rglob("sibling.txt"))) == 1, "password retry repeated an intact sibling"
    if project:
        project("volumes", [path for path in parts if path != parts[1]], parts[0])
    parts[1].write_bytes(missing)
    with package.watch_session():
        package.await_watch_event("done", root=case.archive_dir)
    sibling = assert_split_carrier_outputs(output, case)
    assert (sibling, sibling.stat().st_ino, sibling.stat().st_mtime_ns) == before
    assert all(not path.exists() for path in parts)
    if project:
        project("done", parts, parts[0])
