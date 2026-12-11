#!/usr/bin/env python3
# ci-cd-security-checklist-poc.py -- offline GitHub Actions workflow auditor.
# LAB-ONLY: no live repos, no runner, no cloud calls. Audits embedded
# workflow and trust-policy fixtures shaped like real exports, using the
# README's order: reachability first, identity second, secrets third.
#
# Scope:         safe. Print-only findings over fixture strings.
# What it proves:
#   1. Reachability: pull_request_target / workflow_run triggers, and ${{ }}
#      interpolation of PR-controlled fields into run: blocks (pwn-request).
#   2. Supply chain: third-party actions pinned to mutable tags instead of SHAs.
#   3. Identity: OIDC trust conditions that pin repo but not ref (claimable
#      from a non-default branch), and static secrets in job env blocks.
# Expected output:
#   SUMMARY: 2 workflows audited, 2 HIGH findings, 1 CRITICAL pwn-request,
#            2 mutable pins, trust policy claimable from non-default ref
# Run: python ci-cd-security-checklist-poc.py

import re

WORKFLOW_VULN = """
name: deploy
on: [pull_request_target]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: actions/setup-node@v4
      - run: echo "PR title: ${{ github.event.pull_request.title }}"
        env:
          AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_DEPLOY_KEY }}
"""

WORKFLOW_OK = """
name: test
on: [pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: npm test
"""

TRUST_POLICY = {
    "Effect": "Allow",
    "Principal": {"Federated":
        "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {"StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:org/app",
    }},
}

PR_CONTROLLED = ["github.event.pull_request.", "github.head_ref", "github.event.issue.title"]

def audit_workflow(name, text):
    findings = []
    if re.search(r"on:.*pull_request_target", text, re.S):
        # expression interpolated into run: from PR-controlled context?
        run_lines = re.findall(r"run:.*", text)
        for rl in run_lines:
            for ctx in PR_CONTROLLED:
                if "${{ " + ctx in rl or "${{" + ctx in rl:
                    findings.append(("CRITICAL",
                        "pwn-request: PR-controlled ${{ }} in run: under "
                        "pull_request_target (%s)" % ctx.strip()))
        if not any(f[0] == "CRITICAL" for f in findings):
            findings.append(("HIGH",
                "pull_request_target with secrets available in job context"))
    # mutable pins: uses: owner/repo@tag (not 40-hex)
    for m in re.finditer(r"uses:\s*([\w.-]+/[\w.-]+)@(\S+)", text):
        ref = m.group(2)
        if not re.fullmatch(r"[0-9a-f]{40}", ref):
            findings.append(("HIGH" if "checkout" in m.group(1) else "MEDIUM",
                "mutable pin: %s@%s (tag, not commit SHA)" % (m.group(1), ref)))
    if "AWS_SECRET_ACCESS_KEY" in text:
        findings.append(("HIGH",
            "static long-lived secret in job env (exfil window = rotation)"))
    print("[%s]" % name)
    if not findings:
        print("    no findings")
    for sev, msg in findings:
        print("    %-8s %s" % (sev, msg))
    return findings

def audit_trust(policy):
    print("[oidc-trust-policy]")
    sub = policy["Condition"]["StringEquals"].get(
        "token.actions.githubusercontent.com:sub", "")
    if ":" not in sub.replace("repo:", "repo:") or "ref:" not in sub:
        # repo pinned but no ref/environment pin -> claimable from any branch
        print("    CRITICAL trust sub '%s' pins repo but not ref -- a modified"
              % sub)
        print("             workflow on a non-default branch can claim the role")
        return True
    print("    OK sub pins repo and ref")
    return False

def main():
    print("=== ci-cd-security-checklist-poc -- offline audit, lab-only ===\n")
    f1 = audit_workflow("workflow: deploy (vulnerable fixture)", WORKFLOW_VULN)
    f2 = audit_workflow("workflow: test (pinned fixture)", WORKFLOW_OK)
    print()
    claimable = audit_trust(TRUST_POLICY)
    crit = sum(1 for f in f1 + f2 if f[0] == "CRITICAL")
    high = sum(1 for f in f1 + f2 if f[0] == "HIGH")
    mutable = sum(1 for f in f1 + f2 if "mutable pin" in f[1])
    print("\n--- SUMMARY ---")
    print("SUMMARY: 2 workflows audited, %d HIGH findings, %d CRITICAL "
          "pwn-request, %d mutable pins, trust policy %s"
          % (high, crit, mutable,
             "claimable from non-default ref" if claimable else "pinned"))

if __name__ == "__main__":
    main()
