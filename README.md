CI/CD security is where the industry's worst instincts meet its most privileged infrastructure. The pipeline holds long-lived cloud credentials, source code, signing keys, and deploy authority to production -- and it is guarded by the same review culture that fails to catch a hardcoded password in a README. My position after a decade of testing both the pipeline and the product it ships: the build system is now the primary target, not the application, and most organizations have an application threat model and no pipeline threat model at all. This checklist exists because the gap is exploitable in the exact places nobody is looking.

## The credential is the perimeter now

The mechanism: pipeline jobs authenticate to clouds, registries, and package managers with static secrets -- `AWS_SECRET_ACCESS_KEY` in a CI variable, a Personal Access Token with repo scope, a Docker Hub password in a masked variable. Masking in log output is not protection; any job step that can echo the variable into a file, an artifact, or an HTTP request exfiltrates it past the mask. Node install scripts, Makefiles in cloned repos, and test fixtures are all arbitrary code execution contexts that run with the job's identity.

The second-order meaning: the trust boundary moved from the network to the dependency graph. Your WAF sees none of it; your SIEM sees a legitimate CI IP pulling `left-pad`-class packages that post-process your environment. When I assess a pipeline, the first question is not "are secrets encrypted at rest" -- every provider says yes -- it is "which jobs can a pull request reach, and what identity does that job hold." A fork PR that runs tests with a deploy credential is an unauthenticated remote code execution with a cloud role attached, regardless of how many SAST gates the code passes afterward.

## OIDC trust is the fix, and it is also a new gun

The mechanism: short-lived federated credentials -- GitHub Actions OIDC tokens exchanged against AWS IAM roles via `token.actions.githubusercontent.com`, Azure workload identity federation, GCP workload identity pools -- eliminate the static-secret exfiltration problem because the credential expires in minutes and is bound to a job context. The failure mode moves into the trust policy. A role trust condition that matches `repo:org/repo` without pinning the ref, environment, or audience is claimable by any workflow in that repo -- including a modified workflow on a non-default branch, or a reusable workflow a maintainer was social-engineered into merging. The infamous `pull_request_target` pattern, where an untrusted PR checkout runs alongside repository-context secrets, is the same disease in workflow-file form.

The second-order meaning: federation converts a credential-management problem into a policy-logic problem, and policy logic is reviewed by humans skimming YAML. The attacker economics are excellent: one over-broad trust condition in one high-value role survives code review because it *looks* like the pinned version three lines above it. Auditing this is grep work with a consequence model -- every `sts:AssumeRoleWithWebIdentity` trust policy deserves the same scrutiny as a firewall rule, and almost none gets it.

## Third-party actions are a supply chain with your deploy keys

The mechanism: `uses: actions/checkout@v4` and its thousands of siblings are remote code executing in your runner. Tag references are mutable -- a maintainer can move `v2` to a malicious commit after you reviewed the original. The defense hierarchy is real: pin to full commit SHA, then verify via dependabot-style update PRs, then restrict which actions are permitted at the org level. The 2021 `ua-parser-js` npm incident and the `codeql-action`-adjacent supply chain research made the pattern public knowledge; targeted campaign behavior against CI runners is now routine attacker tradecraft.

The second-order meaning: your pipeline is a package registry consumer with production credentials, which makes it a strictly better target than a developer laptop. The developer laptop has one credential; the runner has the fleet. Defenders budget for endpoint security and treat the CI tier as trusted plumbing. Attackers inverted that assumption years ago.

## Branch protection is policy, and policies have parsing bugs

The mechanism: required reviews, status checks, and "dismiss stale approvals" are the actual access-control system for production. The classic bypass family lives in the gaps: workflow edits that run on `pull_request_target` before approval, paths-triggered jobs that skip review, auto-merge combined with a required check whose name is spoofable by a new check run with the same name, and fork-based workflows inheriting repository secrets through environments with no reviewer gate. Each is a real-world pattern, and each defeated teams that believed "branch protection on" meant "code is reviewed."

The second-order meaning: the CI provider's access-control model is as rich and as buggy as any application's, and it changes under you with provider releases. Treating it as a configuration task rather than an authorization-testing target is the root error. The checklist item is not "enable branch protection" -- it is "attempt to reach production code execution without a review, from an untrusted checkout, and document the path." If you cannot run that test, you do not know your control works.

## Artifacts and caches are a persistence layer nobody scopes

The mechanism: build artifacts, Docker layers, and runner caches persist between runs and between PRs. A poisoned cache -- malicious content cached under a key an attacker can influence, a base image layer with a backdoored binary, an artifact promoted from an untrusted build -- reintroduces the attack after the code was cleaned. Cache poisoning via path-keyed cache keys in PR workflows is a documented pattern; the cache restores into the trusted build before any review gate runs.

The second-order meaning: provenance is the only durable answer, which is why SLSA and attestation frameworks exist. But provenance only helps if someone verifies the attestation at deploy time, and almost nobody does. The pipeline will happily deploy an unsigned artifact built from a poisoned cache two hours after you signed the clean one.

The takeaway I will attach my name to: your application has a threat model and your pipeline does not -- and the adversary already knows which one holds the keys to both.
