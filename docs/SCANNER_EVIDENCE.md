# Independent scanner evidence

SkillGuard accepts results from two independent engines through a narrow
SARIF 2.1.0 input profile. The adapters use documented driver names and
explicit compatibility pins: Cisco Skill Scanner 2.3.3 (`skill-scanner`)
and NVIDIA SkillSpector 2.13.8 (`skillspector`). A version pin is not
a security endorsement.

- [Cisco SARIF output reference](https://github.com/cisco-ai-defense/skill-scanner/blob/main/docs/reference/output-formats.md)
- [NVIDIA SARIF reporting implementation](https://github.com/NVIDIA/SkillSpector/blob/main/src/skillspector/nodes/report.py)

Only use reports from a trusted operator-controlled inspection environment.
Scanners should be independently installed and verified, run with no
secrets, no candidate execution and no network egress. SkillGuard does
not install, launch, or configure them in this milestone. Tests generate
inert SARIF fixtures, not malware. Native report compatibility with those
pinned scanner binaries has **not** been exercised yet; unexpected report
schemas block, rather than silently passing.

## Evidence contract

Stage the two SARIF files and the operator's manifest outside the candidate
directory. Required filenames are `cisco.sarif`, `nvidia.sarif` and
`manifest.json`. The manifest identifies the exact current inventory and
attests completion. Every scan should cover all in-scope files; a missing
coverage record is unknown, not clean.

The manifest schema is `skillguard-evidence-v1` and contains:
- `artifact_sha256`, `intake_report_sha256` and `files`: exact values from
  current SkillGuard intake.
- `scanners`: one entry for each of `cisco` and `nvidia`. For each, record
  the actual pinned `version`, `mode` of `static_only`, observed
  `exit_code`, actual `coverage_complete` (boolean), and SHA-256
  `sarif_sha256` of the exact report bytes. Never infer these values
  from an empty findings list.

Run `python -m skillguard assess <candidate-directory> <evidence-directory>`.
The output records the intake and assessment digests, scanner versions,
report hashes, bounded finding identifiers, severities and blockers.
Use the report indices to inspect the original local evidence independently.
Free-form report text is not passed into assistant instructions.

Missing scans, unknown versions, hash mismatches, reported execution
problems, incomplete coverage, unsupported profiles, and high or critical
findings block. Lower findings or a clean report leave manual review
required. Suppression flags do not override the gate. The first prototype
does not authenticate the operator manifest or claim complete detection.
Even both imports with no findings are not sufficient to install anything.
The stage-1 review receipt remains intake-only; a future authenticated
approval must bind this additional assessment digest, reviewer and destination.

## Security CI and delivery

PR and main jobs run the complete regression suite under Python 3.11
and 3.12 with read-only repository permissions and pinned actions.
A separate source-candidate job builds a tar archive of the tested commit,
records its SHA-256 and source commit, validates the archive, and reruns
the same tests against the unpacked bytes. Only a successful main push
can upload the tested source candidate to Actions storage for seven days.
No package registry, public release tag, production install, deployment
credential, paid scanner API, or candidate skill execution is involved.
These are reproducibility and workflow controls, not signed provenance
or proof of a safe release. Protect main through normal PR review before
using this workflow as an enforceable gate.
