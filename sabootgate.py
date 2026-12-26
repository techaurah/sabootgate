#!/usr/bin/env python3
"""SabootGate: preflight receipt auditor for agent binary-analysis sessions.

Saboot means evidence in Urdu and Hindi. Decompilers built for AI agents can
turn a whole binary into readable C in seconds. That speed makes one question
easy to skip: are we allowed to analyse this binary, and can we prove what we
analysed, what the agent saw, and when the copy gets deleted?

SabootGate reads one small JSON manifest describing a planned analysis
session and reports the missing receipts before any agent touches the binary.
Standard library only, read-only, no network calls. It never opens, runs or
decompiles the binary itself.
"""

import argparse
import json
import re
import sys
from pathlib import Path

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}

# Bases that actually grant a right to analyse. "It was downloadable" is not
# one of them, so it is deliberately absent.
STRONG_BASES = {
    "own_binary",
    "owner_permission",
    "open_source_licence",
    "bug_bounty_scope",
    "client_contract",
    "court_or_regulator_order",
    "security_research_policy",
}

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def finding(code, severity, message):
    return {"code": code, "severity": severity, "message": message}


def audit(manifest):
    """Return a list of findings for one session manifest dict."""
    findings = []
    if not isinstance(manifest, dict):
        return [finding("manifest-not-object", "high",
                        "Manifest must be a JSON object describing the session.")]

    basis = str(manifest.get("authorization_basis", "")).strip()
    if not basis:
        findings.append(finding(
            "no-authorization-basis", "high",
            "No authorization_basis recorded. Name why you may analyse this "
            "binary: own_binary, owner_permission, open_source_licence, "
            "bug_bounty_scope, client_contract, or similar."))
    elif basis not in STRONG_BASES:
        findings.append(finding(
            "weak-authorization-basis", "high",
            "authorization_basis '%s' does not by itself grant a right to "
            "decompile. A public download is not permission; record the "
            "owner permission, licence, bounty scope or contract instead."
            % basis))

    sha = str(manifest.get("binary_sha256", "")).strip()
    if not sha:
        findings.append(finding(
            "no-binary-hash", "high",
            "No binary_sha256 recorded, so nobody can later prove which "
            "exact bytes were analysed."))
    elif not SHA256_RE.match(sha):
        findings.append(finding(
            "invalid-binary-hash", "medium",
            "binary_sha256 is not a 64 character hex SHA-256 digest."))

    if not str(manifest.get("binary_source", "")).strip():
        findings.append(finding(
            "no-binary-source", "medium",
            "No binary_source recorded (where the file came from, and when)."))

    if not str(manifest.get("scope", "")).strip():
        findings.append(finding(
            "no-scope", "medium",
            "No scope recorded. State which functions, modules or questions "
            "are in bounds so the agent does not wander the whole binary."))

    if manifest.get("execute_binary") is True:
        findings.append(finding(
            "binary-execution-planned", "high",
            "execute_binary is true. Decompilation is static; running an "
            "untrusted binary needs an isolated sandbox decision recorded "
            "separately, not a default."))

    egress = manifest.get("network_egress")
    if egress is True and not manifest.get("egress_allowlist"):
        findings.append(finding(
            "open-network-egress", "high",
            "network_egress is true with no egress_allowlist. Decompiled "
            "code and strings should not be able to leave to any host."))

    if manifest.get("secret_redaction") is not True:
        findings.append(finding(
            "no-secret-redaction", "high",
            "secret_redaction is not enabled. Strings and decompiled output "
            "routinely contain API keys, tokens and internal hostnames; "
            "redact before an agent or a log sees them."))

    retention = manifest.get("retention_days")
    if retention is None:
        findings.append(finding(
            "no-retention-limit", "medium",
            "No retention_days set for the analysis store, so decompiled "
            "copies can sit on disk forever."))
    elif isinstance(retention, (int, float)) and retention > 90:
        findings.append(finding(
            "long-retention", "medium",
            "retention_days is %s. Keeping decompiled third-party code "
            "beyond 90 days needs a stated reason." % retention))

    if manifest.get("store_encrypted") is not True:
        findings.append(finding(
            "store-not-encrypted", "medium",
            "store_encrypted is not true. The analysis store holds a "
            "readable copy of someone else's code; encrypt it at rest."))

    if not str(manifest.get("tool_version", "")).strip():
        findings.append(finding(
            "no-tool-version", "low",
            "No tool_version recorded, so results cannot be reproduced or "
            "compared after an upgrade."))

    if manifest.get("tool_release_signed") is not True:
        findings.append(finding(
            "unsigned-tool-release", "low",
            "tool_release_signed is not true. Record whether the analyser "
            "build was signature or checksum verified before use."))

    if manifest.get("share_decompiled_output") is True and \
            manifest.get("licence_checked_for_sharing") is not True:
        findings.append(finding(
            "sharing-without-licence-check", "medium",
            "share_decompiled_output is true but licence_checked_for_sharing "
            "is not. Decompiled output can be a derivative work; check the "
            "licence before publishing excerpts."))

    if not str(manifest.get("owner", "")).strip():
        findings.append(finding(
            "no-session-owner", "low",
            "No owner named for this session, so nobody is accountable for "
            "the receipts above."))

    return findings


def roman_urdu_summary(findings):
    high = sum(1 for f in findings if f["severity"] == "high")
    if not findings:
        return ("Saboot mukammal hai: ijazaat, hash, redaction aur retention "
                "sab darj hain. Agent ko binary de sakte hain.")
    if high:
        return ("Rukain: %d ahem saboot ghayab hain. Pehle ijazaat aur "
                "redaction ka bandobast karain, phir agent chalain." % high)
    return ("Kuch saboot adhooray hain, lekin koi ahem rukawat nahi. "
            "Record mukammal karke aagay barhain.")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit a binary-analysis session manifest for missing "
                    "authorization, provenance and redaction receipts.")
    parser.add_argument("manifest", help="Path to the session manifest JSON")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--fail-on", choices=sorted(SEVERITY_ORDER),
                        help="Exit 1 if a finding at or above this severity")
    args = parser.parse_args(argv)

    path = Path(args.manifest)
    if not path.is_file():
        print("Not a file: %s" % path, file=sys.stderr)
        return 2
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print("Cannot read manifest: %s" % exc, file=sys.stderr)
        return 2

    findings = audit(manifest)
    summary = roman_urdu_summary(findings)

    if args.json:
        print(json.dumps({"findings": findings, "summary_roman_urdu": summary},
                         indent=2))
    else:
        if findings:
            for item in findings:
                print("[%s] %s: %s" % (item["severity"].upper(),
                                        item["code"], item["message"]))
        else:
            print("No findings. Session receipts are complete.")
        print(summary)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
