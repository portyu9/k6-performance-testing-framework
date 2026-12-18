from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
from pathlib import Path
from typing import Any

from .github import GitHubApi
from .models import GovernanceError, load_config, parse_bool, parse_positive_integer, unique
from .qualification import fetch_assessment
from .reconcile import reconcile_one, render_status, upsert_status_comment, verify_owner_identity

def load_event() -> dict[str, Any]:
    path = os.environ.get("GITHUB_EVENT_PATH", "").strip()
    if not path:
        raise GovernanceError("GITHUB_EVENT_PATH is required")
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GovernanceError(f"unable to read GitHub event payload: {exc}") from exc


def target_pull_requests(
    api: GitHubApi,
    event_name: str,
    event: dict[str, Any],
    config: dict[str, Any],
) -> list[int]:
    if event_name == "workflow_dispatch":
        inputs = event.get("inputs") or {}
        return [parse_positive_integer(inputs.get("pr-number"), "workflow_dispatch pr-number")]
    if event_name == "workflow_run":
        run = event.get("workflow_run") or {}
        if not (
            run.get("event") == "pull_request"
            or (
                run.get("event") in {"push", "schedule", "workflow_dispatch"}
                and run.get("head_branch") == config["baseBranch"]
            )
        ):
            return []
        # The protected workflow has already authenticated the canonical
        # same-repository required check, including exact-main completions.
        # Failure is a wake hint for recovery, never merge authority. Treat it only
        # as a trusted wake: its embedded PR array is neither an authorization
        # list nor complete inventory. Reconcile every open signed bot PR,
        # each with its own independent provenance/CI/security gates.
    if event_name in {"workflow_run", "push", "schedule"}:
        pulls = api.paginate(f"/pulls?state=open&base={urllib.parse.quote(config['baseBranch'], safe='')}")
        return [
            int(pull["number"])
            for pull in pulls
            if (pull.get("user") or {}).get("login") == config["botLogin"]
            and isinstance(pull.get("number"), int)
        ]
    raise GovernanceError(f"unsupported governance event {event_name}")


def write_step_summary(lines: list[str]) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError as exc:
        raise GovernanceError(f"unable to write step summary: {exc}") from exc


def verify_scheduled_owner_readiness(
    event_name: str, owner_api: GitHubApi | None, config: dict[str, Any]
) -> dict[str, Any]:
    """Scheduled empty dependency queues require live exact-owner authentication."""
    if event_name != "schedule":
        return {"checked": False}
    verify_owner_identity(owner_api, config)
    return {"checked": True, "identity": "verified"}


def run_governance(config: dict[str, Any]) -> int:
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    api = GitHubApi(
        os.environ.get("GITHUB_TOKEN", "").strip(),
        repository,
        config["maxPaginationPages"],
    )
    owner_token = os.environ.get("DEPENDABOT_OWNER_TOKEN", "").strip()
    owner_api = (
        GitHubApi(owner_token, repository, config["maxPaginationPages"])
        if owner_token
        else None
    )
    event_name = os.environ.get("GITHUB_EVENT_NAME", "").strip()
    if not event_name:
        raise GovernanceError("GITHUB_EVENT_NAME is required")
    event = load_event()
    allow_merge = parse_bool(os.environ.get("ALLOW_MERGE", "false"), "ALLOW_MERGE")
    owner_readiness = verify_scheduled_owner_readiness(event_name, owner_api, config)
    targets = unique([str(number) for number in target_pull_requests(api, event_name, event, config)])
    if not targets:
        write_step_summary(["## Dependency governance", "", "No Dependabot pull requests required reconciliation."])
        print("no Dependabot pull requests required reconciliation")
        print(json.dumps({"reconciled": 0, "ownerReadiness": owner_readiness}, sort_keys=True))
        return 0

    results: list[str] = []
    operational_errors: list[str] = []
    for text in targets:
        number = int(text)
        try:
            results.append(reconcile_one(api, owner_api, number, config, allow_merge))
        except GovernanceError as exc:
            message = f"PR #{number}: operational failure: {exc}"
            results.append(message)
            operational_errors.append(message)
            try:
                pull = api.get(f"/pulls/{number}")
                if (pull.get("user") or {}).get("login") == config["botLogin"] and pull.get("state") == "open":
                    assessment = fetch_assessment(api, number, config)
                    upsert_status_comment(
                        api,
                        number,
                        render_status(assessment, "governance operational failure", [str(exc)]),
                        config,
                    )
            except GovernanceError:
                pass

    write_step_summary(["## Dependency governance", "", *[f"- {result}" for result in results]])
    for result in results:
        print(result)
    print(json.dumps({"reconciled": len(results), "ownerReadiness": owner_readiness}, sort_keys=True))
    if operational_errors:
        raise GovernanceError(
            f"{len(operational_errors)} reconciliation(s) failed operationally; later PRs were still evaluated"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed Dependabot dependency governance")
    parser.add_argument("--validate-config", action="store_true")
    args = parser.parse_args(argv)
    try:
        config = load_config()
        if args.validate_config:
            print("dependency governance config: ok")
            return 0
        return run_governance(config)
    except GovernanceError as exc:
        print(f"dependency governance error: {exc}", file=sys.stderr)
        return 1

