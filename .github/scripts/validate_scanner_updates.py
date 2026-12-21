"""Fail closed on scanner update starvation without relaxing qualification gates."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FLOOR = (4, 39, 7)
EXCLUSION = "github/codeql-action/*"


def scalar(value: str) -> str:
    value = value.strip()
    if value[:1] in {"'", '"'}:
        if len(value) < 2 or value[-1] != value[0]:
            raise ValueError("unclosed configuration scalar")
        return value[1:-1]
    return value


def mapping(block: str, key: str) -> list[str]:
    lines = block.splitlines()
    starts = [i for i, line in enumerate(lines) if line == f"    {key}:"]
    if len(starts) != 1:
        raise ValueError(f"exactly one scanner {key} mapping is required")
    result = []
    for line in lines[starts[0] + 1 :]:
        if line.strip() and not line.startswith("      "):
            break
        if line.strip():
            result.append(line)
    return result


def validate(config: str, workflows: dict[str, str]) -> None:
    # Deliberately accept only the reviewed block layout; aliases, merges and
    # duplicate mappings do not become policy through a permissive parser.
    text = "\n".join(
        line.rstrip()
        for line in config.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )
    if [line for line in text.splitlines() if not line.startswith(" ")] != [
        "version: 2",
        "updates:",
    ]:
        raise ValueError("scanner configuration requires one explicit version and updates root")
    if "\t" in text:
        raise ValueError("tab-indented scanner configuration is not reviewed")
    starts = list(re.finditer(r"^  - package-ecosystem: ([^\n]+)$", text, re.MULTILINE))
    if len(re.findall(r"^  -", text, re.MULTILINE)) != len(starts):
        raise ValueError("every update entry must name its ecosystem explicitly")
    selected = [i for i, match in enumerate(starts) if scalar(match[1]) == "github-actions"]
    if len(selected) != 1:
        raise ValueError("exactly one GitHub Actions update lane is required")
    index = selected[0]
    end = starts[index + 1].start() if index + 1 < len(starts) else len(text)
    block = text[starts[index].start() : end]
    if re.search(r"(?m)^\s*<<:|(?:[:\-])\s+[&*][A-Za-z0-9_-]", block):
        raise ValueError("scanner policy aliases and merge keys are not authorized")
    fields = re.findall(r"^    ([a-z-]+):(?: (.*))?$", block, re.MULTILINE)
    top_lines = [
        line
        for line in block.splitlines()
        if line.startswith("    ") and not line.startswith("     ") and line.strip()
    ]
    if len(top_lines) != len(fields):
        raise ValueError("scanner policy contains an unreviewed top-level field shape")
    keys = [key for key, _ in fields]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate scanner lane fields are not authorized")
    if not set(keys) <= {
        "directory",
        "rebase-strategy",
        "schedule",
        "open-pull-requests-limit",
        "groups",
        "commit-message",
        "cooldown",
        "labels",
        "assignees",
        "reviewers",
    }:
        raise ValueError("scanner policy contains an unreviewed field")
    values = {key: scalar(value) for key, value in fields}
    if (
        values.get("directory") != "/"
        or values.get("rebase-strategy") != "auto"
        or re.fullmatch(r"[1-9][0-9]?|100", values.get("open-pull-requests-limit", "")) is None
        or {"ignore", "allow", "exclude-paths", "target-branch"} & set(keys)
    ):
        raise ValueError("scanner discovery must remain enabled and unrestricted on default branch")
    schedule = mapping(block, "schedule")
    actual = []
    for line in schedule:
        match = re.fullmatch(r"      ([a-z-]+): (.+)", line)
        if not match:
            raise ValueError("scanner schedule has unreviewed structure")
        actual.append((match[1], scalar(match[2])))
    if actual != [("interval", "cron"), ("cronjob", "0 9 * * *"), ("timezone", "America/New_York")]:
        raise ValueError("scanner discovery must run every calendar day, including weekends")
    cooldown = mapping(block, "cooldown")
    if (
        len(cooldown) != 3
        or re.fullmatch(r"      default-days: ([1-9]|[1-8][0-9]|90)", cooldown[0]) is None
        or cooldown[1] != "      exclude:"
        or not cooldown[2].startswith("        - ")
        or scalar(cooldown[2][10:]) != EXCLUSION
    ):
        raise ValueError("only CodeQL actions may bypass the ordinary stabilization cooldown")
    pins = []
    for path, source in workflows.items():
        for line in source.splitlines():
            if re.match(r"\s*(?:-\s+)?uses:\s*github/codeql-action/", line):
                match = re.fullmatch(
                    r"\s*(?:-\s+)?uses: github/codeql-action/(init|analyze|upload-sarif)@"
                    r"([0-9a-f]{40}) # v([0-9]+)\.([0-9]+)\.([0-9]+)\s*",
                    line,
                )
                if not match or tuple(map(int, match.groups()[2:])) < FLOOR:
                    raise ValueError(
                        f"{path}: scanner action is mutable, malformed or below security floor"
                    )
                pins.append((match[1], match[2], tuple(map(int, match.groups()[2:]))))
    if not pins or not {"init", "analyze"} <= {p[0] for p in pins}:
        raise ValueError("actual CodeQL initialization and analysis must remain present")
    if len({(p[1], p[2]) for p in pins}) != 1:
        raise ValueError("all CodeQL action lanes must share one immutable revision/version")


def validate_controller_queues(workflows: dict[str, str]) -> None:
    """Retain pending governance/autofix work without forking existing mutexes."""
    for name in ("dependency-governance.yml", "codeql-autofix.yml"):
        if name not in workflows:
            continue
        lines = [
            line.rstrip()
            for line in workflows[name].splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        starts = [i for i, line in enumerate(lines) if line == "concurrency:"]
        rows = []
        if len(starts) == 1:
            for line in lines[starts[0] + 1 :]:
                if not line.startswith(" "):
                    break
                rows.append(line)
        prefix = "  group: " + name.removesuffix(".yml")
        if (
            len(rows) != 3
            or not rows[0].startswith(prefix + "-")
            or "github.run_id" in rows[0]
            or "github.run_attempt" in rows[0]
            or rows[1:] != ["  cancel-in-progress: false", "  queue: max"]
        ):
            raise ValueError(f"{name}: bounded pending controller queue drifted")


CONFIG = """version: 2
updates:
  - package-ecosystem: github-actions
    directory: "/"
    schedule:
      interval: cron
      cronjob: "0 9 * * *"
      timezone: "America/New_York"
    cooldown:
      default-days: 3
      exclude:
        - "github/codeql-action/*"
    rebase-strategy: auto
    open-pull-requests-limit: 5
"""
WORKFLOW = (
    "        uses: github/codeql-action/init@" + "a" * 40 + " # v4.39.7\n"
    "        uses: github/codeql-action/analyze@" + "a" * 40 + " # v4.39.7\n"
)


class ScannerUpdateTests(unittest.TestCase):
    def test_reviewed_policy_and_future_immutable_action(self):
        validate(CONFIG, {"security.yml": WORKFLOW})
        validate(CONFIG, {"security.yml": WORKFLOW.replace("4.39.7", "4.40.1")})
        validate(CONFIG.replace("default-days: 3", "default-days: 7"), {"security.yml": WORKFLOW})

    def test_configuration_mutations_fail_closed(self):
        mutations = [
            ("interval: cron", "interval: weekly"),
            ("interval: cron", "interval: daily"),
            ("0 9 * * *", "0 9 * * 1-5"),
            ("0 9 * * *", "0 9 * * 1"),
            ("America/New_York", "UTC"),
            ("default-days: 3", "default-days: 0"),
            ("default-days: 3", "default-days: true"),
            (EXCLUSION, "*"),
            (EXCLUSION, "github/other-action/*"),
            ("      exclude:", "      include:"),
            ("    cooldown:", "    cooldown: &policy"),
            ("    schedule:", "    schedule:\n    schedule:"),
            ("    cooldown:", "    cooldown:\n    cooldown:"),
            ("    rebase-strategy: auto", "        - '*'\n    rebase-strategy: auto"),
            ("github-actions", "npm"),
            ("    rebase-strategy: auto", "    <<: *hidden\n    rebase-strategy: auto"),
            ("    rebase-strategy: auto", "    groups: &hidden {}\n    rebase-strategy: auto"),
            ("    rebase-strategy: auto", "    groups: *hidden\n    rebase-strategy: auto"),
            ("version: 2", "version: 2\nupdates: []"),
            ("updates:", "updates:\n  - <<: *hidden"),
            ("    rebase-strategy: auto", '    "ignore": []\n    rebase-strategy: auto'),
            (
                "    rebase-strategy: auto",
                "    multi-ecosystem-group: hidden\n    rebase-strategy: auto",
            ),
            ("open-pull-requests-limit: 5", "open-pull-requests-limit: 0"),
            ("rebase-strategy: auto", "rebase-strategy: disabled"),
            ('directory: "/"', 'directory: "/other"'),
            ("    rebase-strategy: auto", "    ignore: []\n    rebase-strategy: auto"),
            ("    rebase-strategy: auto", "    target-branch: stale\n    rebase-strategy: auto"),
        ]
        for old, new in mutations:
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                validate(CONFIG.replace(old, new), {"security.yml": WORKFLOW})

    def test_action_identity_and_floor_fail_closed(self):
        for changed in [
            WORKFLOW.replace("4.39.7", "4.39.6"),
            WORKFLOW.replace("a" * 40, "v4"),
            WORKFLOW.replace("analyze@" + "a" * 40, "analyze@" + "b" * 40),
            WORKFLOW.replace("analyze@", "unknown@"),
            WORKFLOW.splitlines()[0],
            WORKFLOW.replace("analyze@", "upload-sarif@"),
            "",
        ]:
            with self.subTest(source=changed), self.assertRaises(ValueError):
                validate(CONFIG, {"security.yml": changed})

    def test_controller_queues_preserve_existing_serialization(self):
        for name in ("dependency-governance.yml", "codeql-autofix.yml"):
            group = name.removesuffix(".yml") + "-${{ github.repository }}"
            workflow = (
                "name: controller\nconcurrency:\n  group: "
                + group
                + "\n  cancel-in-progress: false\n  queue: max\njobs:\n  plan: {}\n"
            )
            validate_controller_queues({name: workflow})
            for old, new in [
                ("  queue: max\n", ""),
                ("queue: max", "queue: single"),
                ("queue: max", "queue: ${{ inputs.queue }}"),
                ("queue: max", "queue: max\n  queue: single"),
                ("cancel-in-progress: false", "cancel-in-progress: true"),
                ("${{ github.repository }}", "${{ github.run_id }}"),
                ("concurrency:", "concurrency:\nconcurrency:"),
                ("  queue: max", "  <<: *hidden\n  queue: max"),
            ]:
                with self.subTest(workflow=name, mutation=new), self.assertRaises(ValueError):
                    validate_controller_queues({name: workflow.replace(old, new)})

    def test_duplicate_lane_is_rejected(self):
        with self.assertRaises(ValueError):
            validate(CONFIG + CONFIG.split("updates:\n", 1)[1], {"security.yml": WORKFLOW})

    def test_comments_do_not_supply_policy(self):
        with self.assertRaises(ValueError):
            validate(CONFIG.replace("    cooldown:", "    # cooldown:"), {"security.yml": WORKFLOW})


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(ScannerUpdateTests)
    )
    if not result.wasSuccessful():
        raise SystemExit(1)
    config = ROOT / ".github" / "dependabot.yml"
    workflow_dir = ROOT / ".github" / "workflows"
    paths = sorted(workflow_dir.glob("*.yml")) + sorted(workflow_dir.glob("*.yaml"))
    if config.is_symlink() or not config.is_file() or not paths:
        raise SystemExit("scanner policy must be backed by repository-owned regular files")
    if any(path.is_symlink() or not path.is_file() for path in paths):
        raise SystemExit("workflow policy cannot follow symlinks")
    try:
        workflow_sources = {path.name: path.read_text(encoding="utf-8") for path in paths}
        validate(config.read_text(encoding="utf-8"), workflow_sources)
        validate_controller_queues(workflow_sources)
    except ValueError as exc:
        print(f"Scanner update policy failed: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    print(
        "Scanner update policy passed: daily including weekends, narrow cooldown exemption, patched immutable CodeQL."
    )
