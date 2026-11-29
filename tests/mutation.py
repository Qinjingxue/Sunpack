"""Run curated Rust implementation mutations in an isolated source copy."""

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ROOT_INPUTS = (
    ".cargo",
    "benchmarks/native",
    "sunpack",
    "sunpack.ico",
    "sunpack.manifest",
    "sunpack_config.json",
    "sunpack_advanced_config.json",
    "builtin_passwords.json",
)
RUNTIME = "sunpack-runtime"
VIEW = Path("sunpack/sunpack_runtime/src/io/view.rs")
VIEW_TEST = "io::view::tests::mapped_reads_match_materialized_bytes"


@dataclass(frozen=True)
class Mutation:
    id: str
    path: Path
    anchor: str
    replacement: str
    oracle: str
    failure_marker: str


MUTATIONS = (
    Mutation(
        "mapped-no-reverse",
        VIEW,
        "            if span.reverse {\n                dest.reverse();\n            }",
        "            // Mutation: leave a reversed span in physical order.",
        VIEW_TEST,
        "seed=",
    ),
    Mutation(
        "mapped-no-short-read-retry",
        VIEW,
        "                done += count;\n            }\n            if span.reverse {",
        "                done = n;\n            }\n            if span.reverse {",
        VIEW_TEST,
        "seed=",
    ),
)


def copy_source(destination):
    listing = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *ROOT_INPUTS],
        cwd=ROOT, check=True, stdout=subprocess.PIPE,
    )
    for name in sorted(set(listing.stdout.decode("utf-8").split("\0")) - {""}):
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"Git listed a path outside the source tree: {name!r}")
        source = ROOT / relative
        if source.is_file():
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)


def build(source, logs, label, *, require_fresh):
    stdout = logs / f"{label}.cargo.jsonl"
    stderr = logs / f"{label}.cargo.stderr"
    with stdout.open("wb") as out, stderr.open("wb") as err:
        result = subprocess.run(
            [
                "cargo", "test", "--locked", "--manifest-path", "sunpack/Cargo.toml",
                "--bin", RUNTIME, "--package", RUNTIME, "--profile", "ci", "--no-run",
                "--target-dir", str(source / "target"), "--message-format", "json",
            ],
            cwd=source, stdout=out, stderr=err,
        )
    if result.returncode:
        return None, f"Cargo exited {result.returncode}, see {stdout.name} and {stderr.name}"

    artifacts = []
    for line in stdout.read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        if (
            event.get("reason") == "compiler-artifact"
            and event["target"]["name"] == RUNTIME
            and event["profile"]["test"]
            and event["executable"]
        ):
            artifacts.append(event)
    if len(artifacts) != 1:
        return None, f"Expected one {RUNTIME} test executable, Cargo reported {len(artifacts)}"
    artifact, = artifacts
    if require_fresh and artifact["fresh"]:
        return None, "Cargo reused an executable without recompiling the changed source"
    executable = Path(artifact["executable"]).resolve()
    if not executable.is_relative_to(source / "target") or not executable.is_file():
        return None, f"Test executable is missing from the isolated target: {executable}"
    return executable, ""


def run_oracle(executable, source, logs, label, oracle, *, failure_marker=None):
    log = logs / f"{label}.test.log"
    with log.open("wb") as output:
        result = subprocess.run(
            [str(executable), oracle, "--exact", "--color", "never"],
            cwd=source, stdout=output, stderr=subprocess.STDOUT,
        )
    transcript = log.read_text(encoding="utf-8", errors="replace")
    if (
        result.returncode == 0
        and re.search(rf"^test {re.escape(oracle)} \.\.\. ok$", transcript, re.MULTILINE)
        and "test result: ok. 1 passed; 0 failed;" in transcript
    ):
        return "baseline_passed" if failure_marker is None else "survived", log.name
    if (
        result.returncode == 101
        and re.search(rf"^test {re.escape(oracle)} \.\.\. FAILED$", transcript, re.MULTILINE)
        and "test result: FAILED. 0 passed; 1 failed;" in transcript
    ):
        if failure_marker is None:
            return "baseline_failed", log.name
        if re.search(r"assertion .*failed", transcript) and failure_marker in transcript:
            return "killed", log.name
    return "test_infra_error", f"Unexpected oracle result, exit {result.returncode}, see {log.name}"


def changed_bytes(original, mutation):
    newline = b"\r\n" if b"\r\n" in original else b"\n"
    anchor = mutation.anchor.encode("utf-8").replace(b"\n", newline)
    replacement = mutation.replacement.encode("utf-8").replace(b"\n", newline)
    matches = original.count(anchor)
    if matches != 1:
        raise ValueError(f"Expected one exact anchor in {mutation.path}, found {matches}")
    return original.replace(anchor, replacement, 1)


def check_mutation(mutation, source, logs):
    path = source / mutation.path
    try:
        original = path.read_bytes()
        modified = changed_bytes(original, mutation)
    except (FileNotFoundError, ValueError) as error:
        return "invalid_anchor", str(error)

    try:
        path.write_bytes(modified)
        executable, problem = build(source, logs, mutation.id, require_fresh=True)
        if executable is None:
            return "build_error", problem
        return run_oracle(
            executable, source, logs, mutation.id, mutation.oracle,
            failure_marker=mutation.failure_marker,
        )
    finally:
        path.write_bytes(original)


def run_campaign(mutations, source, logs, record):
    copy_source(source)
    executable, problem = build(source, logs, "baseline", require_fresh=False)
    if executable is None:
        record("baseline", "", "baseline_build_error", problem)
        return False

    verified = set()
    for index, oracle in enumerate(dict.fromkeys(mutation.oracle for mutation in mutations)):
        status, detail = run_oracle(executable, source, logs, f"baseline-{index}", oracle)
        record("baseline", oracle, status, detail)
        if status == "baseline_passed":
            verified.add(oracle)

    all_killed = True
    for mutation in mutations:
        if mutation.oracle not in verified:
            record(mutation.id, mutation.oracle, "baseline_unverified", "Oracle did not pass cleanly")
            all_killed = False
            continue
        status, detail = check_mutation(mutation, source, logs)
        record(mutation.id, mutation.oracle, status, detail)
        all_killed &= status == "killed"
    return all_killed


def main():
    catalog = {mutation.id: mutation for mutation in MUTATIONS}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="list curated mutation IDs and their oracles")
    parser.add_argument("ids", nargs="*", metavar="ID", help="mutation IDs to run, defaulting to all")
    args = parser.parse_args()
    if args.list:
        for mutation in MUTATIONS:
            print(f"{mutation.id}\t{mutation.oracle}")
        return 0
    unknown = set(args.ids) - catalog.keys()
    if unknown:
        parser.error(f"unknown mutation IDs: {', '.join(sorted(unknown))}")
    if os.name != "nt":
        parser.error("SunPack mutation builds require Windows")

    mutations = [catalog[name] for name in dict.fromkeys(args.ids or catalog)]
    parent = ROOT / ".cache" / "mutations"
    parent.mkdir(parents=True, exist_ok=True)
    logs = Path(tempfile.mkdtemp(prefix="run-", dir=parent))
    print(f"Mutation logs: {logs}", flush=True)
    records = []

    def record(label, oracle, status, detail):
        records.append({"id": label, "oracle": oracle, "status": status, "detail": detail})
        print(f"{label}: {status} ({detail})", flush=True)

    try:
        with tempfile.TemporaryDirectory(prefix="src-", dir=logs) as directory:
            success = run_campaign(mutations, Path(directory), logs, record)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        record("campaign", "", "test_infra_error", str(error))
        success = False
    finally:
        (logs / "results.json").write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
