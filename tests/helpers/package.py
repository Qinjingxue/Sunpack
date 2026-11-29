import json
import os
import shutil
import subprocess
import time
from contextlib import contextmanager
from dataclasses import dataclass
from itertools import chain
from pathlib import Path

import pytest
import psutil


from tests.helpers.marker_utils import replace_shared_file
from tests.helpers.native_build import native_build_dir, rust_build_dir, selected_build
from tests.helpers.native_fixture import native_fixture


def wait_for(condition, description, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = condition()
        if value:
            return value
        time.sleep(0.025)
    pytest.fail(f"Did not observe {description}")


@dataclass
class Package:
    launcher: Path
    data: Path
    tools: Path
    env: dict[str, str]

    def run(self, *arguments, cwd=None, input=None, timeout=60):
        return subprocess.run(
            [str(self.launcher), *map(str, arguments)],
            cwd=cwd or self.data,
            env=self.env,
            text=True,
            encoding="utf-8",
            input=input,
            capture_output=True,
            timeout=timeout,
        )

    def json(self, *arguments, cwd=None, code=0, timeout=60):
        result = self.run(*arguments, "-j", cwd=cwd, timeout=timeout)
        assert result.returncode == code, (result.stdout, result.stderr)
        return json.loads(result.stdout)

    @contextmanager
    def watch_session(self, *, cwd=None):
        self.json("daemon", "start", "-nt", cwd=cwd)
        try:
            yield
        finally:
            assert self.json("daemon", "stop", cwd=cwd)["summary"]["running"] is False

    def await_watch_admission(self):
        # Start publishes the recovered pending count. Once the scheduler has
        # submitted it, stop drains the submitted work, including ignored inputs.
        def admitted():
            status = self.json("watch", "status")["summary"]
            assert status["running"] and not status["last_error"], status
            return status["pending"] == 0

        wait_for(admitted, "admission of startup Watch candidates")

    @property
    def watch_event_file(self):
        return self.data / ".sunpack_watch" / "events.json"

    def try_watch_display(self):
        try:
            return native_fixture("display_events", path=str(self.watch_event_file))
        except subprocess.CalledProcessError as error:
            # A manifest or run can be replaced between the reader's opens.
            if error.returncode in (2, 32):
                return None
            raise

    def watch_display(self):
        return wait_for(self.try_watch_display, "readable Watch event snapshot")

    def watch_event(self, *kinds, path=None, after=None, root=None, raw=False):
        if not self.watch_event_file.is_file():
            return None
        display = self.try_watch_display()
        if display is None:
            return None
        if raw:
            # Download scenarios also inspect grouped cards and historical events.
            rows = chain(display["history"], display["live"])
        else:
            if after is None:
                after = 0
            live = (row for row in display["live"]
                    if "members" not in row or row["event"] in ("failed_password", "suspended_missing_volume"))
            history = (row for row in display["history"] if "members" not in row)
            rows = chain(live, history)
        for row in rows:
            if row["event"] not in kinds or (after is not None and row["ts"] <= after):
                continue
            source = Path(row.get("path", ""))
            if (path is None or source.name == path) and (root is None or source.parent == root):
                return row
        return None

    def await_watch_event(self, *kinds, path=None, after=None, root=None, raw=False):
        return wait_for(
            lambda: self.watch_event(*kinds, path=path, after=after, root=root, raw=raw),
            f"Watch event {kinds} for {path or root or self.data}", timeout=15,
        )

    def configure(self, *, live=True, **overrides):
        path = self.data / "sunpack_config.json"
        config = json.loads(path.read_text(encoding="utf-8"))
        for section, values in overrides.items():
            if isinstance(values, dict) and isinstance(config.get(section), dict):
                config[section].update(values)
            else:
                config[section] = values
        text = json.dumps(config, ensure_ascii=False)
        if live:
            pending = path.with_suffix(".tmp")
            pending.write_text(text, encoding="utf-8")
            replace_shared_file(pending, path)
        else:
            path.write_text(text, encoding="utf-8")


@pytest.fixture
def package(tmp_path, repo_root):
    arch, profile = selected_build()
    built = rust_build_dir(repo_root, arch, profile)
    wrapper = native_build_dir(repo_root, arch, profile, "sevenzip_bridge")
    tool_root = repo_root / "tools"
    if arch == "arm64":
        tool_root /= "arm64"
    sources = {
        "bin/sunpack.exe": wrapper / "sunpack_launcher.exe",
        "sunpack-runtime.exe": built / "sunpack-runtime.exe",
        "tools/sunpack_sevenzip_worker.exe": wrapper / "sunpack_sevenzip_worker.exe",
        "sunpack_advanced_config.json": repo_root / "sunpack_advanced_config.json",
        "VERSION.txt": None,
    }
    staged = tmp_path / "程序"
    data = tmp_path / "ProgramData" / "SunPack"
    staged.mkdir()
    data.mkdir(parents=True)
    for relative, source in sources.items():
        destination = staged / relative
        destination.parent.mkdir(exist_ok=True)
        if source is None:
            destination.write_text("product=SunPack\nversion=test\n", encoding="utf-8")
            continue
        assert source.is_file(), f"Run scripts/setup_windows_dev.ps1 first: {source}"
        try:
            os.link(source, destination)
        except OSError:
            shutil.copyfile(source, destination)
    overrides = {
        "cli": {"language": "en"},
        "passwords": {"clipboard_passwords_enabled": False},
        "watch": {"tray_enabled": False, "toast_enabled": False, "clipboard_monitor_enabled": False},
        "post_extract": {"archive_cleanup_mode": "k"},
    }
    (data / "sunpack_config.json").write_text(json.dumps(overrides), encoding="utf-8")
    (data / "builtin_passwords.json").write_text('{"passwords":[],"recent_success_history":[]}', encoding="utf-8")
    env = {**os.environ, "PROGRAMDATA": str(data.parent)}
    env.pop("SUNPACK_CONFIG_OVERRIDES", None)
    app = Package(staged / "bin" / "sunpack.exe", data, tool_root, env)
    try:
        yield app
    finally:
        owners = []
        for state in data.glob("runtime-*.state"):
            try:
                owners.append(psutil.Process(int(state.read_text(encoding="utf-8").splitlines()[3])))
            except (OSError, ValueError, IndexError, psutil.NoSuchProcess):
                pass
        result = app.run("--persistent-shutdown")
        assert result.returncode == 0, (result.stdout, result.stderr)
        for owner in owners:
            owner.wait(timeout=30)
