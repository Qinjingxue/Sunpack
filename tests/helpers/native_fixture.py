from __future__ import annotations

import json
import subprocess
from functools import lru_cache
from pathlib import Path

from tests.helpers.native_build import ROOT, rust_build_dir, selected_build


@lru_cache(maxsize=1)
def _fixture_tool() -> Path:
    tool = rust_build_dir(ROOT, *selected_build()) / "examples" / "real_fixture.exe"
    if not tool.is_file():
        raise FileNotFoundError(
            f"Native test fixture tool is missing: {tool}. "
            "Run scripts/setup_windows_dev.ps1 before pytest; tests never build it."
        )
    return tool


def native_fixture(operation: str, **arguments) -> dict:
    result = subprocess.run(
        [str(_fixture_tool())], input=json.dumps({"operation": operation, **arguments}),
        capture_output=True, text=True, encoding="utf-8",
    )
    try:
        result.check_returncode()
    except subprocess.CalledProcessError as error:
        raise error from RuntimeError(result.stderr.strip())
    return json.loads(result.stdout)


def assemble_carrier(
    output: Path, paths: list[Path], *, seed: int = 0x5A17C0DE,
    junk_min: int = 192, junk_max: int = 6144,
    prefix_lengths: list[int] | None = None, decoys: bool = False,
) -> dict:
    return native_fixture(
        "assemble", output=str(output), paths=[str(path) for path in paths],
        seed=seed, junk_min=junk_min, junk_max=junk_max,
        prefix_lengths=prefix_lengths, decoys=decoys,
    )


def create_lz4_frames(output: Path, paths: list[Path]) -> dict:
    """Use the independent upstream encoder in the test-only native tool."""
    return native_fixture("lz4", output=str(output), paths=[str(path) for path in paths])


def apate_bytes(data: bytes, mask: bytes) -> bytes:
    return mask + data[len(mask):] + data[:len(mask)][::-1] + len(mask).to_bytes(4, "little")


def file_inventory(root: Path) -> dict[str, dict]:
    return {
        item["path"]: {"size": item["size"], "crc32": item["crc32"]}
        for item in native_fixture("inventory", root=str(root))["files"]
    }


def assert_exact_tree(root: Path, expected: dict[str, dict]) -> None:
    actual = file_inventory(root)
    assert actual == expected, f"output tree mismatch: expected={expected!r}, actual={actual!r}"
