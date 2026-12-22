# SkillGuard

**Review before trust.** A defensive AI security portfolio project for the
agent-skill supply chain.

An agent skill is a package of instructions and sometimes supporting resources
or code. Discovering a relevant skill does not establish that it is trustworthy.
SkillGuard separates candidate intake, security evidence, human review and
eventual activation. The first milestone is a working, offline intake lab.

## Quick start

Requires Python 3.11+ on Linux or macOS. No model, API key, or third-party
dependency is required.

From the repository root:

```sh
python -m skillguard inspect examples/marketing-planner
python -m unittest discover -s tests -v
```

The JSON report includes hashes of every inspected file, the artifact digest,
report digest, coverage, findings and disposition. A clean text inventory is
`MANUAL_REVIEW_REQUIRED`, **not SAFE**. Files outside the supported text-only
policy, links, errors and limit violations are blocked. The CLI does not
execute, import, install, or transmit candidate files.

After independently reading the exact report and its candidate instructions,
the local operator can run `record-review` with the reported hash and their
reviewer label. Save the JSON to a trusted location outside the candidate
directory. `verify-review` checks if the artifact and report still match.
Neither operation authorizes an installation. Receipts are a local
demonstration, not signed approval or authenticated identity.

## Architecture

```text
Operator-selected local candidate
         |
         v
Read-only bounded intake --> file hashes + coverage + policy disposition
         |                                   |
         | blocked --> stop                  v
         |                            independent human review
         |                                   |
         +--------------------------> matching review receipt
                                     (no activation)
```

See the [roadmap](docs/ROADMAP.md) for curated online discovery, independent
scanner integrations, governed installation and update verification.
**Independent scanner evidence:** use the [SARIF evidence contract](docs/SCANNER_EVIDENCE.md)
to import versioned Cisco and NVIDIA results for the exact skill inventory.
The policy blocks missing, incomplete, mismatched, or high-severity evidence.
Scanner binaries and online discovery are not launched by SkillGuard.
The security CI workflow tests both the source and a digest-verified delivery artifact.

**Curated discovery and human review:** the [catalog walkthrough](docs/CURATED_DISCOVERY.md)
shows a marketing skill recommendation, exact staged-artifact scan plan, and
assessment-bound review brief. Discovery is metadata-only; no skill is
downloaded or installed. Human decision records bind the destination role
and scanner assessment, but do not grant installation authority.

**Governed assignment simulation:** run `python -m skillguard.assignment_demo`
for a disposable, synthetic review and assignment walkthrough. A trusted
reviewer issues a short-lived HMAC-authenticated approval, consumed once in
an atomic SQLite transaction. Revocation and evidence drift make the mock
assignment ineligible. [Read the trust boundary](docs/GOVERNED_ASSIGNMENT.md).
No skill installation or native scanner execution occurs.

The reusable [SkillGuard skill interface](skills/skillguard/SKILL.md) is
intended for a trusted host running this CLI, not as a replacement for host
permissions.

## Threat model and limitations

- Candidate files are untrusted; content is never treated as instructions.
- Intake uses bounded, no-follow directory and file reads. Use an isolated,
  operator-controlled staging directory; concurrent hostile modification,
  mutable remote content and a compromised local operator/host are outside
  this first lab's assurance. An inventory digest alone does not establish
  a trustworthy publisher or absence of malware.
- Only UTF-8 Markdown and text are supported for review. External scanner execution, LLM-based semantic analysis, authenticated
  approvals, and a production installer are deliberately not yet implemented.
- The operator must never interpret no findings as proof of safety or as
  permission to run the candidate. The reusable skill cannot approve on the
  operator's behalf.

## Related work

- [Agent Skills format specification](https://agentskills.io/specification)
- [Cisco Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner)
- [NVIDIA SkillSpector](https://github.com/nvidia/skillspector)
- [OpenAI Codex Security skill review](https://github.com/openai/codex-security/blob/main/plugins/codex-security/skills/check-skills/SKILL.md)

SkillGuard focuses on a transparent acquisition and approval lifecycle rather
than claiming to replace these scanners. AI-assisted portfolio implementation;
all examples are synthetic and no credentials are included.
