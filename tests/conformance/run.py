#!/usr/bin/env python3
"""Cross-platform conformance runner for rust-ntfs-recover.

It consumes fixture directories produced by generate_linux.py and
generate_windows.ps1, derives deterministic fault scenarios with faults.py,
runs the release binary, checks structural expectations and idempotence, and
delegates external validation to the platform oracle:

  windows : chkdsk /F via windows_oracle.ps1 (VHD attach + file readback)
  linux   : ntfsfix -n plus ntfscat byte-for-byte reads
  none    : no external oracle (macOS portability run)

The result is a JSON report; any failed assertion makes the process exit 1.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CONFORMANCE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(CONFORMANCE_DIR))
import faults  # noqa: E402

FAULT_SCENARIOS = {
    "dirty": {
        "findings": ["volume_dirty"],
        "repair": True,
        "flags": ["--allow-unverified-log"],
        "windows_damaged_rejects": True,
        "linux_damaged_rejects": False,
        "requirements": ["R-LOG-001", "R-SAFE-002", "R-ORACLE-001"],
    },
    "stale_mirror": {
        "findings": ["mft_mirror_mismatch"],
        "repair": True,
        "flags": [],
        "windows_damaged_rejects": False,
        "linux_damaged_rejects": True,
        "requirements": ["R-MFT-004", "R-SAFE-002", "R-ORACLE-001"],
    },
    "claimed_unmarked": {
        "findings": ["claimed_clusters_marked_free"],
        "repair": True,
        "flags": [],
        "windows_damaged_rejects": True,
        "linux_damaged_rejects": False,
        "requirements": ["R-BMP-001", "R-SAFE-002", "R-ORACLE-001"],
    },
    "unclaimed_marked": {
        "findings": ["unclaimed_allocated_clusters"],
        "repair": True,
        "flags": ["--release-unclaimed"],
        "windows_damaged_rejects": True,
        "linux_damaged_rejects": False,
        "requirements": ["R-BMP-002", "R-SAFE-002", "R-ORACLE-001"],
    },
    "bad_fixup": {
        "findings": ["invalid_mft_slot"],
        "repair": False,
        "flags": [],
        "windows_damaged_rejects": True,
        "linux_damaged_rejects": False,
        "requirements": ["R-MFT-002", "R-SAFE-004", "R-ORACLE-001"],
    },
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_command(command: list[str], cwd: Path | None = None, timeout: int = 600):
    started = time.time()
    result = subprocess.run(
        command,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return {
        "command": command,
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "seconds": round(time.time() - started, 3),
    }


class Runner:
    def __init__(self, binary: Path, oracle: str, fixtures: Path, work_root: Path):
        self.binary = binary
        self.oracle = oracle
        self.fixtures = fixtures
        self.work_root = work_root
        self.results: list[dict] = []

    # -- record helpers -----------------------------------------------------

    def record(self, fixture: str, scenario: str, requirements: list[str], status: str, detail):
        entry = {
            "fixture": fixture,
            "scenario": scenario,
            "requirements": requirements,
            "status": status,
            "detail": detail,
        }
        self.results.append(entry)
        marker = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP"}[status]
        print(f"[{marker}] {fixture} :: {scenario}: {detail if status != 'pass' else ''}".rstrip())
        return status == "pass"

    def check(self, fixture, scenario, requirements, condition: bool, detail: str, extra=None):
        payload = detail if extra is None else {"detail": detail, "evidence": extra}
        return self.record(fixture, scenario, requirements, "pass" if condition else "fail", payload)

    # -- binary helpers -----------------------------------------------------

    def fsck(self, image: Path):
        result = run_command(
            [str(self.binary), "fsck", "--check", "--json", str(image)]
        )
        report = None
        try:
            report = json.loads(result["stdout"])
        except json.JSONDecodeError:
            pass
        return result, report

    def repair_plan(self, image: Path):
        result = run_command([str(self.binary), "repair-all", str(image), "--json"])
        report = None
        try:
            report = json.loads(result["stdout"])
        except json.JSONDecodeError:
            pass
        return result, report

    def repair_execute(self, image: Path, output: Path, flags: list[str]):
        command = [
            str(self.binary),
            "repair-all",
            str(image),
            "--execute",
            "--output",
            str(output),
            "--json",
            *flags,
        ]
        return run_command(command)

    def extract_and_compare(self, image: Path, required: dict[str, str], work: Path):
        work.mkdir(parents=True, exist_ok=True)
        result = run_command([str(self.binary), "scan", str(image)], cwd=work)
        if result["returncode"] != 0:
            return False, f"scan failed rc={result['returncode']}: {result['stderr'][-500:]}"
        out_dir = work / "recovered"
        result = run_command(
            [str(self.binary), "extract", str(image), "-o", str(out_dir)], cwd=work
        )
        if result["returncode"] != 0:
            return False, f"extract failed rc={result['returncode']}: {result['stderr'][-500:]}"
        extracted: dict[str, str] = {}
        for path in out_dir.rglob("*"):
            if path.is_file():
                extracted[path.relative_to(out_dir).as_posix()] = sha256_file(path)
        problems = []
        for rel, expected in required.items():
            actual = extracted.get(rel)
            if actual is None:
                # Some extraction modes flatten directories; accept a unique
                # basename match only when the relative path is absent.
                basename = rel.rsplit("/", 1)[-1]
                matches = [v for k, v in extracted.items() if k.rsplit("/", 1)[-1] == basename]
                if len(matches) == 1:
                    actual = matches[0]
            if actual is None:
                problems.append(f"missing {rel}")
            elif actual != expected:
                problems.append(f"hash mismatch {rel}: expected {expected} got {actual}")
        if problems:
            return False, "; ".join(problems)
        return True, f"{len(required)} files match"

    # -- oracles ------------------------------------------------------------

    def oracle_linux(self, image: Path, manifest: dict, expect_clean: bool):
        ntfsfix = shutil.which("ntfsfix")
        ntfscat = shutil.which("ntfscat")
        if not ntfsfix or not ntfscat:
            return False, "ntfsfix/ntfscat not installed"
        fix = run_command([ntfsfix, "-n", str(image)])
        if expect_clean:
            if fix["returncode"] != 0:
                return False, f"ntfsfix -n rc={fix['returncode']}: {(fix['stdout'] + fix['stderr'])[-400:]}"
            checked = 0
            for rel, expected in manifest.get("files", {}).items():
                ntfs_path = "/" + rel
                raw = subprocess.run(
                    [ntfscat, str(image), ntfs_path],
                    capture_output=True,
                    timeout=300,
                )
                if raw.returncode != 0:
                    return False, f"ntfscat {ntfs_path} rc={raw.returncode}"
                actual = hashlib.sha256(raw.stdout).hexdigest()
                if actual != expected:
                    return False, f"ntfscat {ntfs_path} hash mismatch"
                checked += 1
            return True, f"ntfsfix clean and ntfscat matched {checked} files"
        return fix["returncode"] != 0, f"ntfsfix damaged rc={fix['returncode']}"

    def oracle_windows(self, image: Path, manifest: dict, expect_clean: bool, work: Path):
        script = CONFORMANCE_DIR / "windows_oracle.ps1"
        work.mkdir(parents=True, exist_ok=True)
        manifest_path = work / "oracle-manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        out_path = work / "oracle-result.json"
        command = [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script),
            "-Image",
            str(image),
            "-Manifest",
            str(manifest_path),
            "-OutJson",
            str(out_path),
        ]
        if expect_clean:
            command.append("-ExpectClean")
        result = run_command(command, timeout=900)
        if not out_path.exists():
            return False, f"oracle produced no result rc={result['returncode']}: {result['stderr'][-600:]}"
        evidence = json.loads(out_path.read_text(encoding="utf-8"))
        if evidence.get("error"):
            return False, f"oracle error: {evidence['error']}"
        if expect_clean:
            ok = (
                evidence.get("chkdsk_exit") == 0
                and evidence.get("files_ok", False)
                and evidence.get("streams_ok", True)
            )
            detail = {
                "chkdsk_exit": evidence.get("chkdsk_exit"),
                "files_ok": evidence.get("files_ok"),
                "streams_ok": evidence.get("streams_ok"),
                "checked": evidence.get("checked"),
                "missing": evidence.get("missing"),
                "mismatched": evidence.get("mismatched"),
                "chkdsk_tail": (evidence.get("chkdsk_output") or "")[-500:],
            }
            return ok, detail
        # A dirty-only volume is repaired by chkdsk without a nonzero exit;
        # fsutil dirty query is the Windows-visible evidence for that fault.
        ok = evidence.get("chkdsk_exit") != 0 or bool(evidence.get("dirty_before"))
        return ok, {
            "chkdsk_exit": evidence.get("chkdsk_exit"),
            "dirty_before": evidence.get("dirty_before"),
            "chkdsk_tail": (evidence.get("chkdsk_output") or "")[-400:],
            "expect": "nonzero exit or dirty flag visible to Windows",
        }

    def verify_oracle(self, image: Path, manifest: dict, expect_clean: bool, work: Path):
        if self.oracle == "none":
            return "skip", "no external oracle on this platform"
        if self.oracle == "windows":
            if manifest.get("sector_size", 512) != 512:
                return (
                    "skip",
                    "Windows VHD oracle requires a 512-byte-sector fixture; "
                    "4Kn volumes need native 4Kn virtual hardware",
                )
            return self.oracle_windows(image, manifest, expect_clean, work)
        if self.oracle == "linux":
            return self.oracle_linux(image, manifest, expect_clean)
        raise ValueError(self.oracle)

    # -- scenarios ----------------------------------------------------------

    def scenario_clean(self, manifest: dict):
        name = manifest["name"]
        source = self.fixtures / manifest["image"]
        base_requirements = ["R-SAFE-001", "R-SAFE-003", "R-DATA-001"]
        with tempfile.TemporaryDirectory(prefix=f"conformance-{name}-clean-") as temp:
            work = Path(temp)
            image = work / "clean.img"
            shutil.copyfile(source, image)
            original_hash = sha256_file(image)

            checks = []

            result, report = self.fsck(image)
            ok = (
                result["returncode"] == 0
                and isinstance(report, dict)
                and report.get("findings") == []
                and report.get("dirty") is False
                and sha256_file(image) == original_hash
            )
            checks.append(
                self.check(
                    name,
                    "clean_fsck",
                    ["R-GEO-001", "R-GEO-002", "R-MFT-001", "R-I30-001", "R-SAFE-001"],
                    ok,
                    "fsck exit 0, no findings, image unchanged" if ok else "clean fsck failed",
                    {
                        "returncode": result["returncode"],
                        "report": report,
                        "stderr_tail": result["stderr"][-500:],
                    },
                )
            )

            plan_result, plan = self.repair_plan(image)
            planned = plan.get("planned_edits") if isinstance(plan, dict) else None
            ok = (
                plan_result["returncode"] == 0
                and isinstance(plan, dict)
                and plan.get("dry_run") is True
                and planned == 0
                and sha256_file(image) == original_hash
            )
            checks.append(
                self.check(
                    name,
                    "clean_repair_noop",
                    ["R-SAFE-001", "R-SAFE-003", "R-MFT-003"],
                    ok,
                    f"repair plan has {planned} edits and source unchanged" if ok else "repair plan not a no-op",
                    {"returncode": plan_result["returncode"], "plan": plan},
                )
            )

            required = {
                rel: sha for rel, sha in manifest["files"].items() if rel in manifest.get("extract_required", manifest["files"].keys())
            }
            extracted_ok, detail = self.extract_and_compare(image, required, work / "extract")
            checks.append(
                self.check(
                    name,
                    "clean_extract",
                    ["R-DATA-001", "R-FN-002", "R-I30-002"],
                    extracted_ok,
                    detail,
                )
            )

            status, detail = self.verify_oracle(image, manifest, True, work / "oracle")
            if status == "skip":
                self.record(name, "clean_oracle", ["R-ORACLE-001"], "skip", detail)
            else:
                checks.append(
                    self.check(
                        name, "clean_oracle", ["R-ORACLE-001", "R-ORACLE-002"], status, detail
                    )
                )
            return all(checks)

    def scenario_fault(self, manifest: dict, fault: str):
        config = FAULT_SCENARIOS[fault]
        name = manifest["name"]
        source = self.fixtures / manifest["image"]
        all_checks = []
        requirements = config["requirements"] + ["R-SAFE-001", "R-DATA-001"]

        with tempfile.TemporaryDirectory(prefix=f"conformance-{name}-{fault}-") as temp:
            work = Path(temp)
            damaged = work / "damaged.img"
            details = faults.inject(fault, source, damaged)
            damaged_hash = sha256_file(damaged)

            # Detection must be read-only.
            result, report = self.fsck(damaged)
            counts = report.get("finding_counts", {}) if isinstance(report, dict) else {}
            missing = [kind for kind in config["findings"] if kind not in counts]
            ok = (
                result["returncode"] == 2
                and isinstance(report, dict)
                and not missing
                and sha256_file(damaged) == damaged_hash
            )
            all_checks.append(
                self.check(
                    name,
                    f"{fault}_detect",
                    ["R-SAFE-001"] + config["findings"],
                    ok,
                    f"detected {config['findings']}" if ok else f"missing findings {missing}",
                    {
                        "inject": details,
                        "returncode": result["returncode"],
                        "finding_counts": counts,
                        "stderr_tail": result["stderr"][-400:],
                    },
                )
            )

            # External oracle should see the damaged input as non-clean where
            # the platform oracle has sufficient coverage.
            damaged_oracle_expected = (
                config["windows_damaged_rejects"] if self.oracle == "windows"
                else config["linux_damaged_rejects"] if self.oracle == "linux"
                else False
            )
            if self.oracle != "none" and damaged_oracle_expected:
                status, detail = self.verify_oracle(damaged, manifest, False, work / "oracle-damaged")
                if status == "skip":
                    self.record(name, f"{fault}_damaged_oracle", ["R-ORACLE-003"], "skip", detail)
                else:
                    all_checks.append(
                        self.check(
                            name,
                            f"{fault}_damaged_oracle",
                            ["R-ORACLE-003"],
                            status,
                            detail,
                        )
                    )

            if config["repair"]:
                fixed = work / "fixed.img"
                execute = self.repair_execute(damaged, fixed, config["flags"])
                ok = (
                    execute["returncode"] == 0
                    and fixed.exists()
                    and sha256_file(damaged) == damaged_hash
                )
                all_checks.append(
                    self.check(
                        name,
                        f"{fault}_repair",
                        ["R-SAFE-002"],
                        ok,
                        "repair-all wrote verified output; source untouched"
                        if ok
                        else "repair-all failed or modified source",
                        {
                            "returncode": execute["returncode"],
                            "stdout_tail": execute["stdout"][-800:],
                            "stderr_tail": execute["stderr"][-800:],
                        },
                    )
                )
                if not fixed.exists():
                    return False

                after_result, after_report = self.fsck(fixed)
                ok = (
                    after_result["returncode"] == 0
                    and isinstance(after_report, dict)
                    and after_report.get("findings") == []
                )
                all_checks.append(
                    self.check(
                        name,
                        f"{fault}_repaired_fsck",
                        ["R-SAFE-002", "R-I30-002"],
                        ok,
                        "repaired volume fsck-clean"
                        if ok
                        else f"repaired volume still reports {after_report and after_report.get('finding_counts')}",
                        {"returncode": after_result["returncode"], "report": after_report},
                    )
                )

                second_result, second_plan = self.repair_plan(fixed)
                planned = second_plan.get("planned_edits") if isinstance(second_plan, dict) else None
                ok = (
                    second_result["returncode"] == 0
                    and isinstance(second_plan, dict)
                    and planned == 0
                )
                all_checks.append(
                    self.check(
                        name,
                        f"{fault}_idempotent",
                        ["R-SAFE-003"],
                        ok,
                        f"second plan has {planned} edits",
                        {"returncode": second_result["returncode"], "plan": second_plan},
                    )
                )

                required = {
                    rel: sha
                    for rel, sha in manifest["files"].items()
                    if rel in manifest.get("extract_required", manifest["files"].keys())
                }
                extracted_ok, detail = self.extract_and_compare(fixed, required, work / "extract")
                all_checks.append(
                    self.check(
                        name,
                        f"{fault}_data_preserved",
                        ["R-DATA-001", "R-I30-002", "R-FN-002"],
                        extracted_ok,
                        detail,
                    )
                )

                status, detail = self.verify_oracle(fixed, manifest, True, work / "oracle-fixed")
                if status == "skip":
                    self.record(name, f"{fault}_repaired_oracle", ["R-ORACLE-001"], "skip", detail)
                else:
                    all_checks.append(
                        self.check(
                            name,
                            f"{fault}_repaired_oracle",
                            ["R-ORACLE-001", "R-ORACLE-002"],
                            status,
                            detail,
                        )
                    )
            else:
                # Blocked/unrepairable finding: repair must refuse and must not
                # leave a partial output image behind.
                fixed = work / "fixed.img"
                execute = self.repair_execute(damaged, fixed, [])
                ok = (
                    execute["returncode"] != 0
                    and not fixed.exists()
                    and sha256_file(damaged) == damaged_hash
                )
                all_checks.append(
                    self.check(
                        name,
                        f"{fault}_refused",
                        ["R-SAFE-004", "R-SAFE-002"],
                        ok,
                        "repair refused without output"
                        if ok
                        else "repair did not refuse cleanly",
                        {
                            "returncode": execute["returncode"],
                            "stderr_tail": execute["stderr"][-600:],
                            "stdout_tail": execute["stdout"][-400:],
                            "output_exists": fixed.exists(),
                        },
                    )
                )
            return all(all_checks)

    def run(self, filter_name: str | None = None) -> int:
        manifests = []
        for path in sorted(self.fixtures.glob("manifest-*.json")):
            manifests.append(json.loads(path.read_text(encoding="utf-8")))
        if not manifests:
            print(f"no manifest-*.json under {self.fixtures}", file=sys.stderr)
            return 2
        all_ok = True
        for manifest in manifests:
            if filter_name and manifest["name"] != filter_name:
                continue
            if not (self.fixtures / manifest["image"]).exists():
                all_ok = False
                self.record(manifest["name"], "fixture", [], "fail", "image file missing")
                continue
            all_ok &= self.scenario_clean(manifest)
            for fault in FAULT_SCENARIOS:
                all_ok &= self.scenario_fault(manifest, fault)
        return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="target/release/rust-ntfs-recover")
    parser.add_argument("--fixtures", required=True)
    parser.add_argument("--oracle", choices=["none", "linux", "windows"], default="none")
    parser.add_argument("--filter", default=None)
    parser.add_argument("--report", default=None)
    parser.add_argument("--keep-work", action="store_true")
    args = parser.parse_args()

    binary = Path(args.binary).resolve()
    if not binary.exists():
        print(f"binary not found: {binary}", file=sys.stderr)
        return 2
    fixtures = Path(args.fixtures).resolve()

    work_root = Path(tempfile.mkdtemp(prefix="ntfs-conformance-run-"))
    try:
        runner = Runner(binary, args.oracle, fixtures, work_root)
        exit_code = runner.run(args.filter)
        report = {
            "platform": platform.platform(),
            "oracle": args.oracle,
            "binary": str(binary),
            "binary_sha256": sha256_file(binary),
            "summary": {
                "total": len(runner.results),
                "passed": sum(1 for r in runner.results if r["status"] == "pass"),
                "failed": sum(1 for r in runner.results if r["status"] == "fail"),
                "skipped": sum(1 for r in runner.results if r["status"] == "skip"),
            },
            "results": runner.results,
        }
        text = json.dumps(report, indent=2) + "\n"
        if args.report:
            Path(args.report).write_text(text, encoding="utf-8")
        print(json.dumps(report["summary"], indent=2))
        return exit_code
    finally:
        if not args.keep_work:
            shutil.rmtree(work_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
