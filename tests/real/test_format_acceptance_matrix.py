"""Public discovery and delivery across compressed TAR and legacy TAR representations."""

import gzip
from collections import Counter

import pytest

from tests.helpers.native_fixture import assemble_carrier, create_lz4_frames
from tests.helpers.real_archives import create_tar_archive, run_cmd
from tests.real.archive_boundary import extract_report, require_generator
from tests.real.enc_support import ENC_MARKER_NAME, ENC_MARKER_TEXT, ENC_PASSWORD, ENC_VECTOR


# Each wrapper exercises its own discovery validator. Name the root with its
# short alias when there is one, and force an Embedded candidate via a carrier.
TAR_WRAPPERS = (
    ("tar.gz", ".tgz", "gzip"),
    ("tar.bz2", ".tbz2", "bzip2"),
    ("tar.xz", ".txz", "xz"),
    ("tar.zst", ".tzst", "zstd"),
    ("tar.lz4", ".tar.lz4", "lz4"),
)


@pytest.mark.parametrize(("archive_format", "alias", "stream_format"), TAR_WRAPPERS)
def test_compressed_tar_alias_and_carrier_reach_same_members(
    package, tmp_path, archive_format, alias, stream_format,
):
    require_generator(archive_format)
    original = tmp_path / "original"
    original.mkdir()
    members = {"payload.txt": f"{archive_format} valid archive\n".encode(), "empty.bin": b""}
    for name, data in members.items():
        (original / name).write_bytes(data)
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    root = inputs / f"known{alias}"
    create_tar_archive(original, root, archive_format)
    carrier = inputs / "unrelated.dat"
    segment, = assemble_carrier(carrier, [root], seed=0x5A17)["segments"]

    # The selected root goes through default discovery, while the opaque input
    # uses Embedded. A scan report must retain the format and physical range.
    root_report = package.json("scan", root)
    assert root_report["summary"]["failed_count"] == 0, root_report
    root_item, = root_report["items"]
    assert root_item["format"] == stream_format, root_item
    embedded_report = package.json("scan", "-d", carrier)
    assert embedded_report["summary"]["failed_count"] == 0, embedded_report
    carrier_item, = embedded_report["items"]
    assert (carrier_item["format"], carrier_item["offset"], carrier_item["end_offset"]) == (
        stream_format, segment["offset"], segment["offset"] + segment["length"],
    ), carrier_item

    output = tmp_path / "output"
    report = extract_report(package, inputs, output)
    assert report["summary"]["failed_count"] == 0, report
    trees = list(output.iterdir())
    assert len(trees) == 2 and all(tree.is_dir() for tree in trees), trees
    expected = Counter(members.items())
    for tree in trees:
        actual = Counter((file.name, file.read_bytes()) for file in tree.rglob("*") if file.is_file())
        assert actual == expected, tree
    assert root.is_file() and carrier.is_file()


def test_leading_v7_tar_without_magic_delivers_alongside_gzip_peer(package, tmp_path):
    # The scanner's ustar hit cannot find V7. Only the leading legacy-header
    # path can claim this archive without claiming the appended peer.
    tar_member = tmp_path / "legacy.txt"
    tar_member.write_bytes(b"member written by the system V7 TAR writer\n")
    tar_payload = tmp_path / "v7.tar"
    run_cmd(["tar.exe", "--format=v7tar", "-cf", str(tar_payload), tar_member.name], tmp_path)
    raw_tar = tar_payload.read_bytes()
    assert raw_tar[257:265] == bytes(8)
    peer_data = b"independent gzip archive\n"
    source = tmp_path / "legacy.opaque"
    source.write_bytes(raw_tar + gzip.compress(peer_data, mtime=0))

    scan = package.json("scan", "-d", source)
    assert scan["summary"]["failed_count"] == 0, scan
    assert {(item["format"], item["offset"], item["end_offset"]) for item in scan["items"]} == {
        ("tar", 0, len(raw_tar)), ("gzip", len(raw_tar), source.stat().st_size),
    }, scan

    output = tmp_path / "output"
    report = extract_report(package, source, output)
    assert report["summary"]["failed_count"] == 0, report
    assert Counter(file.read_bytes() for file in output.rglob("*") if file.is_file()) == {
        tar_member.read_bytes(): 1, peer_data: 1,
    }
    legacy, = output.rglob("legacy.txt")
    assert legacy.read_bytes() == tar_member.read_bytes()


def test_lz4_skippable_frames_stay_with_their_data_stream(package, tmp_path):
    def skippable(marker, data):
        return marker.to_bytes(4, "little") + len(data).to_bytes(4, "little") + data

    payloads = [b"first LZ4 member\n" * 5, b"second LZ4 member\n" * 7]
    frames = []
    for index, data in enumerate(payloads):
        member = tmp_path / f"member-{index}.txt"
        member.write_bytes(data)
        frame = tmp_path / f"member-{index}.lz4"
        create_lz4_frames(frame, [member])
        frames.append(frame.read_bytes())

    stream = skippable(0x184D2A50, b"leading metadata") + frames[0]
    stream += skippable(0x184D2A5F, b"inter-frame metadata") + frames[1]
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    root = inputs / "misleading.wrapped"
    root.write_bytes(stream)
    prefix = b"unrelated carrier prefix"
    carrier = inputs / "unrelated.dat"
    carrier.write_bytes(prefix + stream + b"unrelated carrier suffix")

    item, = package.json("scan", root)["items"]
    assert item["format"] == "lz4", item
    item, = package.json("scan", "-d", carrier)["items"]
    assert (item["format"], item["offset"], item["end_offset"]) == (
        "lz4", len(prefix), len(prefix) + len(stream),
    ), item

    output = tmp_path / "output"
    report = extract_report(package, inputs, output)
    assert report["summary"]["failed_count"] == 0, report
    assert Counter(path.read_bytes() for path in output.rglob("*") if path.is_file()) == {
        b"".join(payloads): 2,
    }


def test_enc_v4_official_cipher_vectors_deliver_through_cli(package, tmp_path):
    # The AES entry and error paths are already covered by the ENC black-box
    # cases. Exercise the complete non-AES dispatch, including the cascade,
    # through discovery, the password plan and execution in one request.
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    algorithms = range(1, 10)
    for algorithm in algorithms:
        original = ENC_VECTOR.with_name(f"algorithm_{algorithm}.mov")
        suffix = "enc" if algorithm % 2 == 0 else "opaque"
        (inputs / f"cipher-{algorithm}.{suffix}").write_bytes(original.read_bytes())

    output = tmp_path / "output"
    report = extract_report(package, inputs, output, passwords=[ENC_PASSWORD], deep=False)
    assert report["summary"]["failed_count"] == 0, report
    assert report["summary"]["partial_success_count"] == 0, report
    assert Counter((file.name, file.read_bytes()) for file in output.rglob("*") if file.is_file()) == {
        (ENC_MARKER_NAME, ENC_MARKER_TEXT.encode()): len(algorithms),
    }


def test_rar3_low_distance_repeat_state_resets_at_next_lz_table(package, tmp_path, repo_root):
    archive = repo_root / "tests/data/rar3_lowdist_reset/test_read_format_rar3_lowdist_reset.rar"
    prefix = b"unrelated archive prefix"
    payload = archive.read_bytes()
    carrier = tmp_path / "legacy.bin"
    carrier.write_bytes(prefix + payload + b"unrelated archive suffix")

    item, = package.json("scan", "-d", carrier)["items"]
    assert (item["format"], item["offset"], item["end_offset"]) == (
        "rar", len(prefix), len(prefix) + len(payload),
    ), item

    output = tmp_path / "output"
    report = extract_report(package, carrier, output)
    assert report["summary"]["success_count"] == 1, report
    assert report["summary"]["failed_count"] == 0, report
    member, = (file for file in output.rglob("*") if file.is_file())
    assert member.name == "lowdist-reset.bin"
    assert member.read_bytes() == (
        bytes(range(0x28)) + bytes.fromhex("02 03 04 05 06 07 0d 0e 0f") + bytes(range(0x28, 0x37))
    )
