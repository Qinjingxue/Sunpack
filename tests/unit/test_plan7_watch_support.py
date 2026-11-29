import ctypes
import json
from types import SimpleNamespace

from tests.helpers.marker_utils import open_shared_file
from tests.real.plan7_watch_downloads import plan7_support


def test_password_replacement_with_open_shared_reader(tmp_path):
    package = SimpleNamespace(data=tmp_path)
    path = tmp_path / "builtin_passwords.json"
    plan7_support.write_passwords(package, tmp_path, ["old"])
    with open_shared_file(path, encoding="utf-8") as old:
        plan7_support.write_passwords(package, tmp_path, ["new"])
        assert json.load(old)["passwords"][0]["value"] == "old"
        assert json.loads(path.read_text(encoding="utf-8"))["passwords"][0]["value"] == "new"


def test_cleanup_waits_for_a_readable_empty_or_missing_directory(tmp_path, monkeypatch):
    directory = tmp_path / "sources"
    directory.mkdir()
    remaining = directory / "still-present"
    remaining.touch()

    def deny_scandir(_path):
        raise ctypes.WinError(5)

    with monkeypatch.context() as context:
        context.setattr(plan7_support.os, "scandir", deny_scandir)
        assert not plan7_support.source_directory_cleaned(directory)
    assert not plan7_support.source_directory_cleaned(directory)
    remaining.unlink()
    assert plan7_support.source_directory_cleaned(directory)
    directory.rmdir()
    assert plan7_support.source_directory_cleaned(directory)
