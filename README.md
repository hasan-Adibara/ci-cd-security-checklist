# CI/CD Security Checklist

The checklist I run when assessing CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins), ranked by how often each item turns into a real finding. The ranking is empirical, from engagements: the top items are unglamorous, appear in nearly every pipeline, and are the ones real attackers use.

## The high-yield checks

The pull_request_target check comes first because it is still the number one Actions finding: does a fork PR execute code with access to secrets? The dangerous pattern is a workflow triggered by pull_request_target that checks out and runs PR-supplied code with repository secrets in scope. I demonstrate the path with a PR from a fork in a test repository built for the purpose, never with real secrets, and the demonstration is one workflow run and one printed (fake) secret value. Secrets in logs and artifacts is second: verbose flags, debug builds, and test output are where secrets actually leak, and the check is to sample recent workflow logs and artifacts for credential patterns rather than to audit secret configuration. OIDC trust policies are third and rising: audience and subject conditions present? An unconditioned cloud role trust is a cloud takeover waiting for the right repo name, and the check reads the trust policy and asks what repository would satisfy it. Runner isolation is fourth: self-hosted runners on privileged networks executing public PR code is lateral movement as a service, and the network position of the runner matters as much as its software. Branch protection theater is fifth: required reviews bypassed by admin merge or by the bot's personal access token, which turns a control into decoration. Dependency ingestion is sixth: actions pinned by SHA or floating tags, because an unpinned tag is a rotating supply-chain risk nobody is watching rotate.

## Pipeline hardening baseline

Minimal permissions per workflow, with default GITHUB_TOKEN write scopes treated as a finding because they are one. Ephemeral runners where feasible; where not, snapshot-reset discipline after every job, because a persistent runner accumulates the trust of every job it has run. Deployment credentials via short-lived OIDC rather than long-lived keys in secret stores, which deletes an entire finding class rather than managing it. Environment protection rules with human gates for production deployments, and the gate tested during the assessment by observing whether a bypass path exists, because a gate nobody has tried to bypass is an assumption.

## Assessment evidence standards

Each finding carries the workflow file path, the trigger path demonstrated, and the blast radius: which secrets and environments the path reaches. The blast-radius statement is what makes CI/CD findings land, because "workflow misconfiguration" closes slowly while "this path reaches the production deploy secret" closes this sprint. All demonstrations run against test repositories and test secrets, and the report states that plainly, because CI/CD findings scare people and accurate scoping is part of the job.

## What this checklist deliberately excludes

No dependency-vulnerability noise: SCA findings in application dependencies are the application team's program, and this checklist governs the pipeline itself, the trust relationships between repository, runner, and cloud, and the secrets that bind them. The boundary keeps the assessment short enough that organizations actually complete it.

## Scope and authorization

Assess pipelines you own or are authorized to test under written scope, with all demonstrations against test artifacts and no extraction of real secrets under any circumstance. Where the checklist touches production deployment paths, coordinate with the platform team first, because the fastest way to lose access to an assessment is a failed deployment you caused.