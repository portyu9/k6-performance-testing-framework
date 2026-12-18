from __future__ import annotations

import json
import re
import urllib.parse
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath
from typing import Any, Callable

from .github import GitHubApi, parse_dependabot_metadata
from .models import Assessment, GovernanceError
from .qualification import fetch_assessment
from .provenance import validate_provenance
from .semantics import validate_go_override

OWNER_REVIEW_MARKER = "<!-- dependency-owner-review:v1:"
OWNER_APPROVAL_MARKER = "<!-- dependency-owner-approval:v1:"
OWNER_REFRESH_MARKER = "<!-- dependency-owner-refresh:v2:"
# Native Dependabot regeneration is bounded by validated declarative policy.


def verify_owner_identity(owner_api: GitHubApi | None, config: dict[str, Any]) -> dict[str, Any]:
    if owner_api is None:
        raise GovernanceError(
            "DEPENDABOT_OWNER_TOKEN is required for owner-authenticated Dependabot refresh, review, and approval"
        )
    identity = owner_api.get("https://api.github.com/user")
    if not isinstance(identity, dict):
        raise GovernanceError("owner token identity response is invalid")
    if (
        identity.get("login") != config["ownerApprovalLogin"]
        or identity.get("id") != config["ownerApprovalUserId"]
    ):
        raise GovernanceError(
            "DEPENDABOT_OWNER_TOKEN does not authenticate the configured repository owner identity"
        )
    return identity


def has_exact_owner_approval(
    owner_api: GitHubApi,
    number: int,
    head_sha: str,
    config: dict[str, Any],
) -> bool:
    reviews = owner_api.paginate(f"/pulls/{number}/reviews")
    return any(
        review.get("state") == "APPROVED"
        and review.get("commit_id") == head_sha
        and (review.get("user") or {}).get("login") == config["ownerApprovalLogin"]
        and (review.get("user") or {}).get("id") == config["ownerApprovalUserId"]
        for review in reviews
    )


def ensure_owner_review_and_approval(
    owner_api: GitHubApi | None,
    assessment: Assessment,
    config: dict[str, Any],
) -> None:
    verify_owner_identity(owner_api, config)
    assert owner_api is not None
    number = int(assessment.pull["number"])
    head_sha = assessment.head_sha

    comment_marker = f"{OWNER_REVIEW_MARKER}{head_sha} -->"
    comments = owner_api.paginate(f"/issues/{number}/comments")
    owner_comments = [
        comment
        for comment in comments
        if comment_marker in str(comment.get("body") or "")
        and (comment.get("user") or {}).get("login") == config["ownerApprovalLogin"]
        and (comment.get("user") or {}).get("id") == config["ownerApprovalUserId"]
    ]
    if len(owner_comments) > 1:
        raise GovernanceError(f"PR #{number} has duplicate exact-head owner review comments")
    if not owner_comments:
        owner_api.post(
            f"/issues/{number}/comments",
            {
                "body": (
                    f"{comment_marker}\n"
                    "## Owner-authenticated Dependabot review\n\n"
                    f"- Exact head: `{head_sha}`\n"
                    "- Canonical Dependabot provenance: **pass**\n"
                    "- Semantic dependency scope: **pass**\n"
                    "- Exact-head CI / Extended / Security / Docs qualification: **pass**\n"
                    "- Action: approve this exact head, revalidate it, then merge only if it remains unchanged and qualified.\n"
                )
            },
        )

    if not has_exact_owner_approval(owner_api, number, head_sha, config):
        approval_marker = f"{OWNER_APPROVAL_MARKER}{head_sha} -->"
        owner_api.post(
            f"/pulls/{number}/reviews",
            {
                "event": "APPROVE",
                "commit_id": head_sha,
                "body": (
                    f"{approval_marker}\n"
                    "Owner-authenticated automated approval for this exact Dependabot head after "
                    "canonical provenance, governed semantic scope, and all required exact-head "
                    "qualification gates passed. Repository rules remain authoritative."
                ),
            },
        )
    if not has_exact_owner_approval(owner_api, number, head_sha, config):
        raise GovernanceError(f"PR #{number} does not have the required exact-head owner approval")


def render_status(assessment: Assessment, decision: str, extra: list[str] | None = None) -> str:
    marker = "<!-- dependency-governance:v1 -->"
    reasons = assessment.reasons + list(extra or [])
    lines = [
        marker,
        "## Dependency governance",
        "",
        f"- Decision: **{decision}**",
        f"- Ecosystem: `{assessment.ecosystem}`",
        f"- Exact head: `{assessment.head_sha or 'unknown'}`",
        f"- Current base: `{assessment.base_sha}`",
        f"- Canonical Dependabot provenance: **{'pass' if assessment.provenance.get('eligible') else 'block'}**",
        f"- Semantic dependency scope: **{'pass' if assessment.semantic.get('eligible') else 'block'}**",
        f"- Exact-head workflow qualification: **{'pass' if assessment.qualification.get('eligible') else 'block'}**",
    ]
    changes = assessment.semantic.get("changes") or []
    if changes:
        lines.extend(["", "Proven semantic changes:"])
        for change in changes[:20]:
            if "action" in change:
                lag = (
                    f" (signed Dependabot metadata: `{change.get('signedVersion')}`)"
                    if change.get("metadataLagAccepted")
                    else ""
                )
                lines.append(
                    f"- `{change['action']}` -> `{change['version']}` in `{change['file']}`{lag}"
                )
            else:
                summary = f"- `{change.get('dependency')}`: `{change.get('from')}` -> `{change.get('to')}`"
                if change.get("metadataLagAccepted"):
                    summary += (
                        f" (signed manifest authority; stale signed summary: `{change.get('signedVersion')}`; "
                        "bounded same-major patch/minor lag)"
                    )
                lines.append(summary)
    if reasons:
        lines.extend(["", "Blocking reasons:"])
        lines.extend(f"- {reason}" for reason in reasons[:30])
    lines.extend(
        [
            "",
            "Privileged reconciliation executes only trusted default-branch governance code; pull-request code is never executed with write permissions.",
        ]
    )
    return "\n".join(lines) + "\n"


def upsert_status_comment(api: GitHubApi, number: int, body: str, config: dict[str, Any]) -> None:
    comments = api.paginate(f"/issues/{number}/comments")
    marker = str(config["statusCommentMarker"])
    matches = [comment for comment in comments if marker in str(comment.get("body") or "")]
    if len(matches) > 1:
        raise GovernanceError(
            f"PR #{number} has {len(matches)} governance status comments; refusing ambiguous update"
        )
    if matches:
        api.patch(f"/issues/comments/{matches[0]['id']}", {"body": body})
    else:
        api.post(f"/issues/{number}/comments", {"body": body})


OWNER_METADATA_REFRESH_MARKER = "<!-- dependency-owner-metadata-refresh:v1:"


def request_native_go_update(
    api: GitHubApi,
    owner_api: GitHubApi,
    number: int,
    assessment: Assessment,
    config: dict[str, Any],
    current_subject: Callable[[], None],
    now: datetime,
) -> str:
    """Use GitHub's documented native update job API; no unsigned source synthesis."""
    manifests = [
        name for name in config["ecosystems"]["gomod-security-override"]["files"]
        if isinstance(name, str) and PurePosixPath(name).name == "go.mod"
    ]
    if len(manifests) != 1:
        raise GovernanceError("native update requires one accepted Go manifest")
    manifest = manifests[0]
    if (manifest.startswith("/") or "\\" in manifest
            or any(part in {"", ".", ".."} for part in manifest.split("/"))):
        raise GovernanceError("native update manifest path is not canonical")
    parent = str(PurePosixPath(manifest).parent)
    directory = "/" if parent == "." else "/" + parent
    payload = {"package_ecosystem": "gomod", "directory": directory, "target_branch": config["baseBranch"]}
    marker = f"<!-- dependency-owner-native-update:v1:{assessment.head_sha} -->"
    verify_owner_identity(owner_api, config)
    current_subject()
    comments = owner_api.paginate(f"/issues/{number}/comments")

    def authentic(item: dict[str, Any]) -> bool:
        user = item.get("user") or {}
        return (
            user.get("login") == config["ownerApprovalLogin"]
            and user.get("id") == config["ownerApprovalUserId"]
            and item.get("performed_via_github_app") is None
        )

    matches = [
        item for item in comments
        if authentic(item) and marker in str(item.get("body") or "").splitlines()
    ]
    if len(matches) > 1:
        raise GovernanceError("duplicate authenticated native update job receipts")

    def body(record: dict[str, Any]) -> str:
        return (
            marker + "\n" + json.dumps(record, sort_keys=True) + "\n"
            "GitHub-native version update transport only. The returned job is not merge authority; "
            "a replacement source still requires canonical signature, consistent signed metadata, "
            "exact-head CI/security and independent owner approval."
        )

    fresh = not matches
    if fresh:
        record = {
            "schemaVersion": 1, "head": assessment.head_sha,
            "acceptedMain": assessment.base_sha, "request": payload,
            "state": "intent", "jobId": None,
        }
        current_subject()
        receipt = owner_api.post(f"/issues/{number}/comments", {"body": body(record)})
    else:
        receipt = matches[0]
        text = str(receipt.get("body") or "")
        match = re.fullmatch(re.escape(marker) + r"\n([^\n]+)\n[^\n]+", text)
        if match is None:
            raise GovernanceError("native update job receipt is malformed")
        try:
            record = json.loads(match.group(1))
        except (TypeError, ValueError) as exc:
            raise GovernanceError("native update job receipt is invalid JSON") from exc
        if (
            not isinstance(record, dict)
            or set(record) != {"schemaVersion", "head", "acceptedMain", "request", "state", "jobId"}
            or record.get("schemaVersion") != 1
            or record.get("head") != assessment.head_sha or record.get("request") != payload
            or not re.fullmatch(r"[0-9a-f]{40}", str(record.get("acceptedMain") or ""))
            or record.get("state") not in {"intent", "submitted"}
        ):
            raise GovernanceError("native update job receipt subject is invalid")
    if type(receipt.get("id")) is not int or receipt["id"] < 1:
        raise GovernanceError("native update job receipt has no canonical comment ID")

    def receipt_time() -> datetime:
        raw = receipt.get("created_at")
        try:
            stamp = datetime.fromisoformat(raw.replace("Z", "+00:00")) if isinstance(raw, str) else None
        except ValueError:
            stamp = None
        if stamp is None or stamp.tzinfo is None or stamp.astimezone(UTC) > now:
            raise GovernanceError("native update job receipt timestamp is invalid")
        return stamp.astimezone(UTC)

    def validate_job(job: Any) -> dict[str, Any]:
        if (
            not isinstance(job, dict)
            or type(job.get("job_id")) is not int or job["job_id"] < 1
            or type(job.get("update_config_id")) is not int or job["update_config_id"] < 1
            or job.get("package_ecosystem") != payload["package_ecosystem"]
            or job.get("directories") != [directory]
            or job.get("target_branch") != config["baseBranch"]
            or job.get("multi_ecosystem_group") is not None
            or job.get("status") not in {"queued", "running", "in_progress", "completed", "failed", "cancelled"}
            or not isinstance(job.get("errors"), list)
            or not isinstance(job.get("pull_requests"), list)
        ):
            raise GovernanceError("GitHub native update job identity/subject is invalid")
        return job

    if record["state"] == "intent":
        if record["jobId"] is not None:
            raise GovernanceError("native update intent unexpectedly contains a job identity")
        # GitHub coalesces unfinished jobs and jobs started in the last minute.
        # A recovered ambiguous POST is eligible only in the first 30 seconds
        # of durable intent, leaving network headroom; no later blind replay.
        if not fresh and now - receipt_time() >= timedelta(seconds=30):
            raise GovernanceError("native update publication is uncertain outside the API coalescing window")
        current_subject()
        job = validate_job(owner_api.request(
            "POST", "/dependabot/updates", payload, api_version="2026-03-10"
        ))
        record = {**record, "state": "submitted", "jobId": job["job_id"]}
        owner_api.patch(f"/issues/comments/{receipt['id']}", {"body": body(record)})
    else:
        job_id = record["jobId"]
        if type(job_id) is not int or job_id < 1:
            raise GovernanceError("native update receipt job identity is invalid")
        job = validate_job(owner_api.request(
            "GET", f"/dependabot/updates/{job_id}", api_version="2026-03-10"
        ))
        if job["job_id"] != job_id:
            raise GovernanceError("native update monitor returned another job identity")

    print(json.dumps({
        "nativeDependabotUpdate": {
            "pr": number, "sourceHead": assessment.head_sha, "request": payload,
            "jobId": job["job_id"], "status": job["status"],
            "pullRequests": job["pull_requests"], "errors": job["errors"],
        }
    }, sort_keys=True))
    if job["errors"] or job["status"] in {"failed", "cancelled"}:
        raise GovernanceError("GitHub native update job failed; no merge or write replay is authorized")
    if job["status"] == "completed":
        live = api.get(f"/pulls/{number}")
        if live.get("state") == "open" and (live.get("head") or {}).get("sha") == assessment.head_sha:
            raise GovernanceError("native update completed without replacing the contradictory signed source")
    elif not fresh and now - receipt_time() >= timedelta(minutes=config["nativeRefreshEscalationMinutes"]):
        raise GovernanceError("native update job exceeded its bounded observation lease")
    return "version-update"


def request_go_metadata_recreation(
    api: GitHubApi,
    owner_api: GitHubApi | None,
    number: int,
    assessment: Assessment,
    config: dict[str, Any],
    *,
    observed_at: datetime | None = None,
) -> str | None:
    """Regenerate an internally contradictory signed proposal, never waive its checks."""
    if (assessment.ecosystem != "gomod-security-override" or len(assessment.commits) != 1
            or (assessment.semantic.get("eligible") is True
                and assessment.provenance.get("eligible") is True)):
        return None
    now = observed_at if observed_at is not None else datetime.now(UTC)
    if now.tzinfo is None:
        raise GovernanceError("metadata recovery clock must be timezone-aware")
    head = assessment.head_sha
    if (type(number) is not int or number < 1 or assessment.pull.get("number") != number
            or not re.fullmatch(r"[0-9a-f]{40}", head)
            or not re.fullmatch(r"[0-9a-f]{40}", assessment.base_sha)):
        raise GovernanceError("metadata recovery requires canonical source identities")
    if config.get("ownerApprovalRequired") is not True:
        return None
    stale = "Dependabot commit parent is not the current main SHA"
    provenance = validate_provenance(
        assessment.pull, assessment.commits, assessment.base_sha, config, api.repository, now=now
    )
    if (provenance.get("provenanceState") != "canonical-dependabot"
            or provenance.get("reasons") not in ([], [stale])):
        return None
    files = assessment.files
    allowed = set(config["ecosystems"]["gomod-security-override"]["files"])
    names = [item.get("filename") for item in files]
    if (not names or len(set(names)) != len(names) or not set(names).issubset(allowed)
            or any(item.get("status") != "modified" for item in files)):
        return None
    # Re-derive semantics from immutable contents and the verified commit's own
    # metadata, not caller-provided classification or a mutable PR description.
    metadata = parse_dependabot_metadata(
        str((assessment.commits[0].get("commit") or {}).get("message") or "")
    )
    semantic = validate_go_override(
        api, assessment.base_sha, head, files, metadata, config
    )
    reasons = semantic.get("reasons") or []
    mismatch_reasons = {
        str(change["dependency"]) + " signed dependency-version does not match head go.mod"
        for change in semantic.get("changes") or []
    }
    # A version-only manifest already proven by the production semantic
    # boundary needs only native freshness regeneration, not a dropped comment
    # and another lease. Recompute the proof before using the native job path.
    stale_proven_manifest = (
        provenance.get("reasons") == [stale]
        and assessment.semantic.get("eligible") is True
        and validate_go_override(
            api, assessment.base_sha, head, files, metadata, config,
            allow_signed_version_lag=True,
        ).get("eligible") is True
    )
    if not stale_proven_manifest and (
        semantic.get("eligible") or not reasons or not set(reasons).issubset(mismatch_reasons)
    ):
        return None
    verify_owner_identity(owner_api, config)
    assert owner_api is not None

    def current_subject() -> None:
        live = api.get(f"/pulls/{number}")
        current = api.get("/branches/" + urllib.parse.quote(config["baseBranch"], safe=""))
        current_sha = str((current.get("commit") or {}).get("sha") or "")
        proof = validate_provenance(
            live, assessment.commits, current_sha, config, api.repository, now=now
        )
        if (live.get("number") != number or (live.get("head") or {}).get("sha") != head
                or current_sha != assessment.base_sha
                or proof.get("provenanceState") != "canonical-dependabot"
                or proof.get("reasons") not in ([], [stale])):
            raise GovernanceError("source or accepted main changed before native metadata recreation")

    def owner_signed(item: dict[str, Any]) -> bool:
        user = item.get("user") or {}
        return (
            user.get("login") == config["ownerApprovalLogin"]
            and user.get("id") == config["ownerApprovalUserId"]
            and item.get("performed_via_github_app") is None
        )

    current_subject()
    if stale_proven_manifest:
        return request_native_go_update(
            api, owner_api, number, assessment, config, current_subject, now
        )
    comments = owner_api.paginate(f"/issues/{number}/comments")
    marker = f"{OWNER_METADATA_REFRESH_MARKER}{head} -->"
    retry_marker = f"<!-- dependency-owner-metadata-retry:v1:{head} -->"
    lease = timedelta(minutes=config["nativeRefreshEscalationMinutes"])

    def receipts(expected: str) -> list[dict[str, Any]]:
        matches = [
            item for item in comments
            if owner_signed(item) and expected in str(item.get("body") or "").splitlines()
        ]
        if len(matches) > 1:
            raise GovernanceError("duplicate authenticated exact-head metadata recreation receipts")
        return matches

    original, retries = receipts(marker), receipts(retry_marker)
    if retries and not original:
        raise GovernanceError("metadata delivery retry has no original authenticated receipt")

    def publish_receipt(expected: str, purpose: str) -> dict[str, Any]:
        current_subject()
        return owner_api.post(f"/issues/{number}/comments", {"body": (
            expected + "\n" + purpose + " "
            f"Exact source: {head}; observed accepted main: {assessment.base_sha}. "
            "Only a new canonical signed source with consistent metadata and all exact-head "
            "CI/security/owner-approval gates may merge. No ref mutation, metadata exception or "
            "new approval is authorized. At most one leased delivery retry per unchanged head."
        )})

    def executable(receipt: dict[str, Any], expected: str) -> dict[str, Any] | None:
        receipt_id = receipt.get("id")
        body = str(receipt.get("body") or "")
        if (type(receipt_id) is not int or receipt_id < 1
                or body.splitlines().count(expected) != 1
                or body.count("<!-- dependency-owner-") != 1):
            raise GovernanceError("invalid or ambiguous metadata recreation receipt")
        next_receipts = [
            item["id"] for item in comments
            if owner_signed(item) and type(item.get("id")) is int
            and item["id"] > receipt_id
            and "<!-- dependency-owner-" in str(item.get("body") or "")
        ]
        next_id = min(next_receipts) if next_receipts else None
        commands = [
            item for item in comments
            if owner_signed(item) and item.get("body") == "@dependabot recreate"
            and type(item.get("id")) is int and item["id"] > receipt_id
            and (next_id is None or item["id"] < next_id)
        ]
        if len(commands) > 1:
            raise GovernanceError("duplicate executable metadata recreation commands")
        if not commands:
            if next_id is not None:
                raise GovernanceError("metadata receipt has no attributable standalone command")
            current_subject()
            owner_api.post(f"/issues/{number}/comments", {"body": "@dependabot recreate"})
            return None
        return commands[0]

    def issued_at(command: dict[str, Any]) -> datetime:
        raw = command.get("created_at")
        try:
            issued = datetime.fromisoformat(raw.replace("Z", "+00:00")) if isinstance(raw, str) else None
        except ValueError:
            issued = None
        if issued is None or issued.tzinfo is None or issued.astimezone(UTC) > now:
            raise GovernanceError("metadata recreation execution timestamp is invalid")
        return issued.astimezone(UTC)

    if not original:
        original = [publish_receipt(
            marker, "Native recreation requested for an isolated signed Go dependency-version contradiction."
        )]
    first_command = executable(original[0], marker)
    if first_command is None:
        return "recreate"
    first_issued = issued_at(first_command)
    if now - first_issued < lease:
        if retries:
            raise GovernanceError("metadata delivery retry was published before the original lease expired")
        return "recreate"
    # Prefer the observable native API after a dropped original command.
    # Historical retry receipts stay intact; do not send more comment commands.
    return request_native_go_update(
        api, owner_api, number, assessment, config, current_subject, now
    )


def request_dependabot_refresh(
    owner_api: GitHubApi | None,
    number: int,
    assessment: Assessment,
    config: dict[str, Any],
    *,
    observed_at: datetime | None = None,
) -> str | None:
    """Bound native Dependabot regeneration to authenticated stale-head evidence.

    Only the GitHub Dependabot service mutates its own source branch. An ignored
    rebase can escalate once to a native recreate after the configured bounded
    interval; no caller can mutate a bot ref or waive any qualification gate.
    """
    stale = "Dependabot commit parent is not the current main SHA"
    if assessment.provenance.get("reasons", []) != [stale]:
        return None
    verify_owner_identity(owner_api, config)
    assert owner_api is not None
    state = str(assessment.provenance.get("provenanceState") or "")
    command = "recreate" if state == "canonical-dependabot-plus-repair" else "rebase"
    comments = owner_api.paginate(f"/issues/{number}/comments")
    def marker_for(cmd: str) -> str:
        return f"{OWNER_REFRESH_MARKER}{assessment.head_sha}:{assessment.base_sha}:{cmd} -->"

    def valid_owner(comment: dict[str, Any]) -> bool:
        return (
            (comment.get("user") or {}).get("login") == config["ownerApprovalLogin"]
            and (comment.get("user") or {}).get("id") == config["ownerApprovalUserId"]
            and comment.get("performed_via_github_app") is None
        )

    def matching(cmd: str) -> list[dict[str, Any]]:
        marker = marker_for(cmd)
        return [
            comment
            for comment in comments
            if marker in str(comment.get("body") or "") and valid_owner(comment)
        ]

    if command == "rebase":
        previous = matching("rebase")
        if len(previous) > 1:
            raise GovernanceError("duplicate authenticated exact-head Dependabot rebase commands")
        if previous:
            now = observed_at if observed_at is not None else datetime.now(UTC)
            if now.tzinfo is None:
                raise GovernanceError("Dependabot recovery clock must be timezone-aware")
            raw = previous[0].get("created_at")
            try:
                issued = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            except ValueError:
                return "rebase"  # Unverifiable age must never grant recreate authority.
            lease = timedelta(minutes=config["nativeRefreshEscalationMinutes"])
            if issued.tzinfo is None or now - issued.astimezone(UTC) < lease:
                return "rebase"
            command = "recreate"

    if len(matching(command)) > 1:
        raise GovernanceError("duplicate authenticated exact-head Dependabot refresh commands")
    if matching(command):
        return command
    owner_api.post(
        f"/issues/{number}/comments",
        {
            "body": (
                f"@dependabot {command}\n\n"
                f"{marker_for(command)}\n"
                "Requested by the configured push-capable repository owner because the exact "
                "Dependabot source commit remains unparented on accepted main. "
                "Recreate is permitted only after the same native rebase request aged "
                f"at least {config['nativeRefreshEscalationMinutes']} minutes without a new "
                "signed Dependabot head. "
                "Qualification restarts against any new bot head; no merge, ref write "
                "or security gate is bypassed."
            )
        },
    )
    return command



def dispatch_main_qualification(api: GitHubApi, config: dict[str, Any]) -> None:
    failures: list[str] = []
    for expected in config["requiredWorkflows"]:
        try:
            api.post(
                f"/actions/workflows/{urllib.parse.quote(expected['file'], safe='')}/dispatches",
                {"ref": config["baseBranch"]},
            )
        except GovernanceError as exc:
            failures.append(f"{expected['workflow']}: {exc}")
    if failures:
        raise GovernanceError(
            "post-merge main qualification dispatch failed for " + "; ".join(failures)
        )


def merge_exact_head(
    api: GitHubApi,
    owner_api: GitHubApi | None,
    assessment: Assessment,
    config: dict[str, Any],
) -> dict[str, Any]:
    number = int(assessment.pull["number"])
    refreshed = fetch_assessment(api, number, config)
    if refreshed.head_sha != assessment.head_sha:
        raise GovernanceError("PR head changed during pre-merge refresh")
    if refreshed.base_sha != assessment.base_sha:
        raise GovernanceError("main changed during pre-merge refresh")
    if not refreshed.eligible:
        return {"merged": False, "assessment": refreshed}
    verify_owner_identity(owner_api, config)
    assert owner_api is not None
    if not has_exact_owner_approval(owner_api, number, refreshed.head_sha, config):
        raise GovernanceError("exact-head owner approval disappeared before merge")
    result = api.put(
        f"/pulls/{number}/merge",
        {
            "sha": refreshed.head_sha,
            "merge_method": config["mergeMethod"],
            "commit_title": str(refreshed.pull.get("title") or "Dependabot qualified update"),
            "commit_message": (
                "Autonomously merged by the repository dependency-governance policy after "
                "canonical Dependabot provenance, semantic dependency validation, and exact-head "
                "CI/Extended/Security/Docs qualification were revalidated immediately before merge."
            ),
        },
    )
    if not isinstance(result, dict) or result.get("merged") is not True:
        raise GovernanceError(f"GitHub rejected exact-head merge for PR #{number}: {result}")
    return {"merged": True, "assessment": refreshed, "result": result}


def reconcile_one(
    api: GitHubApi,
    owner_api: GitHubApi | None,
    number: int,
    config: dict[str, Any],
    allow_merge: bool,
) -> str:
    pull = api.get(f"/pulls/{number}")
    user = pull.get("user") or {}
    if user.get("login") != config["botLogin"]:
        return f"PR #{number}: ignored non-Dependabot pull request"
    assessment = fetch_assessment(api, number, config)
    if not assessment.eligible:
        try:
            refresh = request_go_metadata_recreation(api, owner_api, number, assessment, config)
            if refresh is None:
                refresh = request_dependabot_refresh(owner_api, number, assessment, config)
        except GovernanceError as exc:
            upsert_status_comment(
                api, number, render_status(assessment, "native recovery failed closed", [str(exc)]), config
            )
            raise
        decision = f"native Dependabot {refresh} requested" if refresh else "manual review required"
        upsert_status_comment(api, number, render_status(assessment, decision), config)
        if refresh:
            return f"PR #{number}: requested Dependabot {refresh} for exact head {assessment.head_sha}"
        return f"PR #{number}: blocked ({'; '.join(assessment.reasons[:3])})"
    if not allow_merge:
        upsert_status_comment(api, number, render_status(assessment, "qualified; merge deferred"), config)
        return f"PR #{number}: qualified; merge deferred"

    ensure_owner_review_and_approval(owner_api, assessment, config)
    merged = merge_exact_head(api, owner_api, assessment, config)
    refreshed: Assessment = merged["assessment"]
    if not merged["merged"]:
        upsert_status_comment(api, number, render_status(refreshed, "manual review required"), config)
        return f"PR #{number}: pre-merge refresh blocked"

    dispatch_errors: list[str] = []
    try:
        dispatch_main_qualification(api, config)
    except GovernanceError as exc:
        dispatch_errors.append(str(exc))
    decision = "merged; main requalification dispatched" if not dispatch_errors else "merged; post-merge dispatch failed"
    try:
        upsert_status_comment(api, number, render_status(refreshed, decision, dispatch_errors), config)
    except GovernanceError as exc:
        dispatch_errors.append(f"status comment update failed after merge: {exc}")
    if dispatch_errors:
        raise GovernanceError("; ".join(dispatch_errors))
    return f"PR #{number}: merged exact head {refreshed.head_sha}"

