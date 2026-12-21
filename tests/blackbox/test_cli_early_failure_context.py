"""Report the resolved inputs only once request setup has reached them."""
import json
import zipfile

import pytest


def test_password_file_error_reuses_resolved_paths(package, tmp_path):
    archive = tmp_path / "input.zip"
    with zipfile.ZipFile(archive, "w") as payload:
        payload.writestr("member.txt", "payload")
    arguments = ["scan", archive.name, "-P", "absent.txt", "-j"]
    result = package.run(*arguments, cwd=tmp_path)
    assert result.returncode == 2, (result.stdout, result.stderr)
    receipt = json.loads(result.stdout)
    assert receipt["inputs"] == {"paths": [str(archive)]}
    assert receipt["errors"]


def test_invalid_configuration_stops_before_resolving_archive_inputs(package):
    package.configure(runtime={"process_mode": 42})
    receipt = package.json("extract", "input.zip", code=3)
    assert receipt["errors"]
    assert receipt["inputs"] == {}


@pytest.mark.parametrize("action", ["show", "validate"])
def test_cold_config_schema_failure_keeps_empty_command_context(package, action):
    package.configure(runtime={"process_mode": 42})
    receipt = package.json("config", action, code=2)
    assert receipt["inputs"] == {}
    assert receipt["summary"] == {}
    assert receipt["items"] == []
    assert receipt["errors"] == [
        "Operation failed: runtime.process_mode must be background, normal, or high",
    ]
