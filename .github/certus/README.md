# Certus drift pilot

The job reads the PR's current base and head, fetches each by commit, and runs Certus 2.2.5 twice in separate offline Linux containers. No GitHub credentials enter the containers. The job uses the default branch's policy code. It publishes one editable comment and a separate commit status named `certus/drift`. It never merges or overrides branch rules.

## Activation

Enable Actions for the repository and install the workflow on the default branch. To evaluate an existing PR, dispatch the Certus drift workflow with its number. Newly opened, reopened, edited and updated PRs trigger it automatically. The runner needs Git, GitHub CLI, Node 20+, Docker and outbound access to package registries during the image build. The scanner itself runs without network access. Projects with private dependencies, submodules, LFS or special build steps need additional setup. This scan does not certify that the test suite passed. Keep build and test requirements separate.

Run the comparison tests with `node --test .github/certus/drift.test.mjs`. From a trusted checkout, preview with `node .github/certus/run.mjs OWNER/REPO NUMBER --dry-run`. Omit the preview flag to publish. GitHub CLI must be authenticated for the repository. Exit 0 indicates acceptance, 1 means policy blocked, and 2 means evaluation failed.

After verifying both a passing and blocking evaluation, require `certus/drift` from GitHub Actions on the default branch and remove only `certus/compliance` from the required list in the same ruleset save. Require the branch to be up to date. Preserve all other protections. Keep the old scan available for reporting. Until the change is saved, the old check can still block. If automation fails, retain protection and investigate. Revert the selection to roll back.

## Decision

Compare occurrences by scanner, rule when available, title, exact location and severity. A moved finding may count as new. Two occurrences of the same rule at the same location may be indistinguishable. Informational findings and fallback IaC findings are reported without points. Critical, high, medium and low findings score 10, 5, 2 and 1. Each degraded enforceable control adds 3. A new eligible critical independently blocks, as does a score above 10. Inherited findings add zero. Comments summarize up to five changes, plus counts and control changes. The code derives line references for single-test Go files from the head revision.

The refreshed base and head must be comparable. Incomplete scans or stale revisions cause an error. This pilot is a differential review aid. It does not verify old evidence packs, persist an attestation or provide a tamper-resistant boundary against malicious project tests. Restrict the pilot to trusted contributors.
