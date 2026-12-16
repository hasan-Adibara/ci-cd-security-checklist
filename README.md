# CI/CD security checklist: the build system is the primary target now, and nobody has threat-modeled it

CI/CD security is where the industry's worst instincts meet its most privileged infrastructure. The pipeline holds long-lived cloud credentials, source code, signing keys, and deploy authority to production -- and it is guarded by the same review culture that fails to catch a hardcoded password in a README. My position after a decade of testing both the pipeline and the product it ships: the build system is now the primary target, not the application, and most organizations have an application threat model and no pipeline threat model at all. The organizing idea is credential gravity: in a modern org, privilege pools wherever automation runs, and an attacker who maps the pooling gets the org's real permission graph, not the one in the IAM console.

## The credential is the perimeter now

The mechanism: pipeline jobs authenticate to clouds, registries, and package managers with static secrets -- `AWS_SECRET_ACCESS_KEY` in a CI variable, a Personal Access Token with repo scope, a Docker Hub password in a masked variable. Masking in log output is not protection; any job step that can echo the variable into a file, an artifact, or an HTTP request exfiltrates it past the mask. Node install scripts, Makefiles in cloned repos, and test fixtures are all arbitrary code execution contexts that run with the job's identity. The audit question that matters, in the order I ask it:

```
# 1. Which jobs can untrusted code reach?
grep -rn "pull_request_target\|pull_request\b" .github/workflows/
# 2. What identity does the highest-risk job hold?
grep -rn "secrets\." .github/workflows/deploy.yml | head
# 3. Is that secret long-lived? (then it is exfiltratable forever)
aws iam get-role --role-name github-actions-deploy \
  --query 'Role.RoleLastUsed'
```

The meaning underneath: the perimeter moved from the network to the dependency graph. Your WAF sees none of it; your SIEM sees a legitimate CI IP pulling `left-pad`-class packages that post-process your environment. When I assess a pipeline, the first question is not "are secrets encrypted at rest" -- every provider says yes -- it is "which jobs can a pull request reach, and what identity does that job hold." A fork PR that runs tests with a deploy credential is an unauthenticated RCE with a cloud role attached.

## Decision points through a pipeline audit

Auditing a pipeline has forks, and the wrong turns are consistent enough to name. Fork one: where does the audit start -- secret scanning or workflow reachability? The tempting option is secret scanning, because it is mechanical and produces an immediate findings list. It is the wrong turn as a first move: secrets without reachability context are unrankable, and the audit burns its credibility window counting forty rotated-and-harmless tokens while the one `pull_request_target` workflow holding a deploy role sits unexamined. The right order is reachability first (which contexts can untrusted code execute in), identity second (what those contexts can assume), secrets third (what static material exists and how old it is). Fork two: when do you actually execute the proof -- the modified workflow in a fork PR? The tempting option is to run it immediately on the main repo, because "it only logs the token." Wrong turn: that is arbitrary code executing with the client's production identity before anyone has agreed on the blast radius. The right move is a dry-run environment: a cloned repo, a scope-reduced test role, and the platform team watching the audit log while you run. Fork three: the OIDC trust policy reads over-broad -- claim it now or write it up? The tempting option is writing it up as theoretical. It is the wrong turn the other way, because unvalidated trust-policy findings get dismissed as YAML aesthetics, and the claim test against a deliberately weakened mirror of the role is the difference between "the condition is loose" and "I held this role from a fork." Each fork trades audit credibility against client exposure, and the resolution rule is the same every time: execute the minimum that proves the path, in an environment sized for the blast radius.

## Quantitative reality: token lifetimes and exfiltration windows

The numbers decide how bad each finding is, so compute them honestly. A static `AWS_SECRET_ACCESS_KEY` in a CI variable has, by construction, an infinite validity window -- the exfiltration window equals the rotation interval, and rotation intervals in practice run 90 days to never; CloudTrail's `RoleLastUsed` is the only clock on it. Against that, a GitHub Actions OIDC token lives about an hour by default, and the exchanged STS credentials default to 15 minutes to an hour -- the theft problem becomes a real-time problem. That is the honest quantitative argument for federation: an unbounded theft window becomes one bounded at roughly an hour, a reduction of three to four orders of magnitude in usable-stolen-credential time. On the supply-chain side: an org running 40 workflows each using 6 third-party actions has 240 dependency edges; at a plausible one malicious or hijacked action per several thousand popular packages per year, the fleet-level annual exposure is a small but real probability -- and the fix (commit-SHA pinning) costs one Dependabot configuration and zero runtime.

## OIDC trust is the fix, and it is also a new gun

The mechanism: short-lived federated credentials -- GitHub Actions OIDC tokens exchanged against AWS IAM roles via `token.actions.githubusercontent.com`, Azure workload identity federation, GCP workload identity pools -- eliminate the static-secret exfiltration problem because the credential expires in minutes and is bound to a job context. The failure mode moves into the trust policy. A role trust condition that matches `repo:org/repo` without pinning the ref, environment, or audience is claimable by any workflow in that repo -- including a modified workflow on a non-default branch, or a reusable workflow a maintainer was social-engineered into merging. The pinned version of the same policy:

```
{
  "Effect": "Allow",
  "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": {
"StringEquals": {
  "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
  "token.actions.githubusercontent.com:sub": "repo:org/app:ref:refs/heads/main",
  "token.actions.githubusercontent.com:job_workflow_ref": "org/app/.github/workflows/deploy.yml@refs/heads/main"
}
  }
}
```

## Why one line survives review

The infamous `pull_request_target` pattern, where an untrusted PR checkout runs alongside repository-context secrets, is the same disease in workflow-file form. Federation converts a credential-management problem into a policy-logic problem, and policy logic is reviewed by humans skimming YAML. The attacker economics are excellent: one over-broad trust condition in one high-value role survives code review because it looks like the pinned version three lines above it. Auditing this is grep work with a consequence model -- every `sts:AssumeRoleWithWebIdentity` trust policy deserves the same scrutiny as a firewall rule, and almost none gets it.

## Third-party actions are a supply chain with your deploy keys

The mechanism: `uses: actions/checkout@v4` and its thousands of siblings are remote code executing in your runner. Tag references are mutable -- a maintainer can move `v2` to a malicious commit after you reviewed the original. The defense hierarchy is real: pin to full commit SHA, then verify via Dependabot-style update PRs, then restrict which actions are permitted at the org level. The 2021 `ua-parser-js` npm incident and subsequent targeted campaigns against CI runners made the pattern public knowledge. The meaning: your pipeline is a package registry consumer with production credentials, which makes it a strictly better target than a developer laptop. The developer laptop has one credential; the runner has the fleet. Defenders budget for endpoint security and treat the CI tier as trusted plumbing. Attackers inverted that assumption years ago.

## Branch protection is policy, and policies have parsing bugs

The mechanism: required reviews, status checks, and "dismiss stale approvals" are the actual access-control system for production. The classic bypass family lives in the gaps: workflow edits that run on `pull_request_target` before approval, path-triggered jobs that skip review, auto-merge combined with a required check whose name is spoofable by a new check run with the same name, and fork-based workflows inheriting repository secrets through environments with no reviewer gate. Each defeated teams that believed "branch protection on" meant "code is reviewed." The CI provider's access-control model is as rich and as buggy as any application's, and it changes under you with provider releases. Treating it as a configuration task rather than an authorization-testing target is the root error. The checklist item is not "enable branch protection" -- it is "attempt to reach production code execution without a review, from an untrusted checkout, and document the path."

## Artifacts and caches are a persistence layer nobody scopes

The mechanism: build artifacts, Docker layers, and runner caches persist between runs and between PRs. A poisoned cache -- malicious content cached under a key an attacker can influence, a base image layer with a backdoored binary, an artifact promoted from an untrusted build -- reintroduces the attack after the code was cleaned. Cache poisoning via path-keyed cache keys in PR workflows is a documented pattern; the cache restores into the trusted build before any review gate runs. Provenance is the only durable answer, which is why SLSA and attestation frameworks exist -- but provenance only helps if someone verifies the attestation at deploy time, and almost nobody does. The pipeline will happily deploy an unsigned artifact built from a poisoned cache two hours after you signed the clean one.

## Cost accounting: how loud a pipeline attack is, and where

From the attacker's seat, a CI compromise is one of the loudest paths into an estate, and the noise ledger explains why it is nonetheless so successful: the noise lands in logs nobody reads. Every step is attributed -- workflow runs are visible to every repo collaborator, CloudTrail records the role assumption with the OIDC token's claims in plaintext. So why does it work? Because the audit surface is distributed across the CI provider's log, the cloud's log, and the package registry's log, and no team owns all three. The loudest single step is the role assumption: CloudTrail logs `AssumeRoleWithWebIdentity` with the full `sub` claim, and a SOC that correlates "role assumed from an unexpected ref" catches it in one rule -- most organizations have no such rule, but the finding's severity should be priced against the one that could exist. The quietest exfiltration channel is dependency poisoning at install time: a postinstall script reading environment variables into a build artifact blends into thousands of legitimate package downloads per run. For the defender, the accounting inverts into a monitoring priority list: alert on OIDC assumption ref anomalies first, runner egress to non-baseline destinations second, workflow-file diffs in security-sensitive paths third.

## What a pipeline audit actually produces

| Audit item | Test performed | Finding if failed | Typical severity |
|---|---|---|---|
| Fork PR identity | Run untrusted checkout with job identity live | RCE with cloud role | Critical |
| OIDC trust condition | Claim role from non-default ref | Standing role impersonation | Critical |
| Action pinning | Inventory of mutable tag references | Supply-chain persistence | High |
| Secret lifetime | Static secrets older than 90 days | Indefinite exfil window | High |
| Cache/attestation | Deploy unsigned, cache-keyed artifact | Poisoned artifact promotion | High |
| Environment gates | Secret reach from ungated environment | Review bypass to prod keys | Medium-High |

One pattern from the field: the one I meet most is not the exotic one -- it is a masked pipeline variable holding a decade-old cloud key that predates the OIDC migration the team believes completed, left behind on one legacy job nobody touched because "that job is deprecated." The migration was 90 percent done, and the 10 percent held the keys to the same production account. Migrations in security architecture fail at the leftovers, which is exactly where audits should end and usually begin. The pattern repeats for every control migration I have tested: the last ten percent is invisible to dashboards because the dashboards were built by the migration project itself.

## Failure modes and how they announce themselves

Failure one: the PoC workflow never triggers. Usual causes are branch protection requiring approval for first-time contributors (which is, ironically, the control working) or a typo'd `on:` trigger. Wrong recovery: ask for a collaborator account to skip the gate. Right recovery: document that the gate held, then test the bypass family that targets approval mechanisms instead. Failure two: the OIDC claim returns an AccessDenied with no obvious reason. The trust policy is evaluable -- something in the condition did not match -- and the wrong recovery is declaring the policy "fine" because one claim failed. Right recovery: decode the JWT you presented and diff every claim against every condition key; the mismatch is usually `job_workflow_ref` pointing at a reusable workflow's path rather than the calling workflow's, and finding that mismatch is itself the finding. Failure three: the cache-poisoning PoC restores nothing -- the cache key the test writes never matches the consumer job, usually because keys hash file paths that differ between the attacker's fork and the target. Right recovery: verify the key inputs are attacker-influenceable (a path or lockfile the PR controls) -- if they are not, the poisoning vector is genuinely closed and the honest report says so.Failure four, the one that surprises auditors: the client's platform team cannot reproduce your findings because their own CI config is generated from a template repo, and the deployed workflows diverged from the template months ago. The tell is every fix PR conflicting with generated files.

Your application has a threat model and your pipeline does not -- and the adversary already knows which one holds the keys to both.

## What the other side would say: the strongest defense, stated honestly

The strongest pipeline defense I have audited: no long-lived credentials anywhere -- cloud deploys via OIDC federation pinned to the exact repo and ref, branch protection with required reviews, keyless-signed artifacts. Stated that way, the pwn-request class and the leaked-token class both die.

The bypass evolution, each rung observed. OIDC trust dies to the subject condition that is slightly wrong: pinned, but the workflow is callable from a trigger whose context the attacker controls. Pinned actions die to the pin's target: pinning a tag pins a mutable pointer. Reduced-permission deploy roles die to the permission the job genuinely needs: a role that can push to the artifact registry can poison what production pulls. Keyless signing dies to the verification step that never shipped. Branch protection dies to bypass power: admins can override, and the compromised admin laptop is the whole control. The defense holds as friction even where it fails as a wall.

## One run, start to finish: one pull request, from comment to cloud key

Follow one artifact: a poisoned pull_request_target workflow run.

1. Fork. The attacker forks the repo and opens a legitimate-looking pull request whose branch carries a modified workflow file.
2. Trigger. The target repo's workflow uses `pull_request_target`, which runs with secrets in the base-branch context, but its checkout step references the PR head ref.
3. Injection. The attacker's branch carries no workflow change; the PR title is interpolated into a `run:` block via `${{ }}`.
4. Execution. The step executes with the repo's `GITHUB_TOKEN` and declared secrets.
5. Exfil. The process posts the environment to an attacker endpoint in one HTTPS request shaped like build telemetry.
6. Persistence. If the token holds `contents: write`, the attacker pushes a workflow edit to the base branch via the API, past branch protection.

The audit lesson: the class needs no zero-day and no stolen secret -- it needs one workflow file whose trust assumptions drifted.

## Actor tiers: the same pipeline, three opponents

Script kiddie: finds the pipeline with public tooling and a wordlist of workflow filenames, spray-requests forks, and exfils to a paste site. Defenders see failed runs from unfamiliar accounts and runner egress to non-corporate endpoints -- the tier default-deny egress catches for free. Organized intrusion set: contributes genuinely useful PRs for weeks, then lands the injection in a dependency-bump PR where the diff is noise. The tell is the runner's egress connection, visible only if runner egress is logged -- which it usually is not. Advanced actor: targets the identities behind the pipeline -- an OIDC trust policy editable by a compromised maintainer, or a stolen maintainer laptop's deploy session. Every control stays green because the pipeline was never touched; detection requires auditing trust-policy changes with code-review rigor.

## Detection engineering artifact: GitHub audit log rule for trust drift

The control that catches the class at its root -- a query over workflow definition changes:

```yaml
title: Workflow Modified to Run on Privileged Trigger With Expression Interpolation
status: experimental
logsource:
  product: github
  service: audit
detection:
  selection:
    action: 'workflow.edit'
  filter_trusted:
    actor: '|lies in| trusted-maintainers.csv'
  condition: selection and not filter_trusted
level: high
```

Paired with its KQL twin for the runner side: any egress from a `runs-on` runner to a domain not on the build-dependency allowlist. False-positive budget: workflow-edit signal is noisy under active automation -- ten to thirty edits per week in a mature org, all by named maintainers, reviewable in one batch query. The egress rule is the higher-precision half: allowlisting the small set of registries and API endpoints runners should talk to took one afternoon in my audits and left near-zero unexplained connections. The cost you cannot waive: runner egress must be logged through a proxy you control. Worth paying.

## What I would hunt next

The `workflow_run` and `pull_request_target` inventory: I would dump every workflow using privileged triggers and diff each one's checkout ref against its secret exposure, because that diff is the whole class in one table. Cache poisoning: the actions cache keyed on branch, where a poisoned entry persists past the malicious PR's deletion. The pipeline is a program; hunt its call graph.

## Proof of concept

`v5-poc/ci-cd-security-checklist-poc.py` audits embedded workflow and trust-policy fixtures shaped like real exports, in the README's order -- reachability first, identity second, secrets third:

```
[workflow: deploy (vulnerable fixture)]
    CRITICAL pwn-request: PR-controlled ${{ }} in run: under pull_request_target
    HIGH     mutable pin: actions/checkout@v4 (tag, not commit SHA)
    HIGH     static long-lived secret in job env (exfil window = rotation)
[oidc-trust-policy]
    CRITICAL trust sub 'repo:org/app' pins repo but not ref -- a modified
             workflow on a non-default branch can claim the role
SUMMARY: 2 workflows audited, 2 HIGH findings, 1 CRITICAL pwn-request,
         2 mutable pins, trust policy claimable from non-default ref
```

Expected output: the vulnerable fixture produces the pwn-request, the mutable pins, and the static-secret findings; the pinned fixture produces none; the fixture trust policy is flagged claimable because its `sub` pins the repo without pinning the ref.

## The lab

`v5-lab/ci-cd-security-checklist-lab.yml` is a local OIDC claim decoder that reproduces the README's AccessDenied-diffing recovery step. `docker compose -f v5-lab/ci-cd-security-checklist-lab.yml up -d`, then POST any JWT-style token to `localhost:8020/decode` and the service diffs every claim against the fixture trust policy: which condition matches, which mismatches (the AccessDenied reason), and -- when `sub` lacks a ref pin -- the over-breadth that makes the role claimable. With the PoC's offline audit pass, the whole exercise runs well under thirty minutes.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## Harder problems

### Where it breaks at scale
Pipeline hardening checklists find the classic exposures; the senior surface is *the OIDC trust graph* — every cloud-deploy workflow is a federation between the CI system and the cloud IAM, and the senior audit asks which repos can assume which roles under which conditions, because a `pull_request_target` workflow with a mutable-ref checkout is a public write-access path to production. At scale the CI system is the estate's privilege graph, and it changes on every merge.

### The harder version
Three lines past the checklist: *runner-position review* (self-hosted runners execute PRs somewhere — where, with what identity, and what a hostile PR's job can reach from that position: the metadata service, the other pipelines' caches, the node's docker socket), *secret-custody audit* (which secrets exist, which jobs can read them, and the log-redaction gaps — a secret printed in a failed step is a secret on a dashboard), and *the artifact chain* (build outputs signed or not, provenance attested or not, and what an attacker gains from publishing one modified artifact). The advanced report maps the pipeline as an attack-path graph and names the smallest change that breaks each edge.

### Hand-offs
The supply-chain context is `supply-chain-attack-surface` and `dependency-confusion-defense`; the secrets discipline is `secrets-detection-pipeline`; the IaC trust review is `terraform-security-review`.
