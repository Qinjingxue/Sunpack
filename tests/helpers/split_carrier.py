"""Split-carrier fixtures for discovery, delivery and recovery tests."""

import io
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
