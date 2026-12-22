# Curated discovery and review

Start with operator-supplied metadata rather than fetching skill packages.
Relevance does not imply trust. The lab never browses source repositories,
loads their content as instructions, or installs skills.

```sh
python -m skillguard recommend examples/catalog.json "marketing plan"
python -m skillguard scan-plan examples/catalog.json marketing-planner examples/marketing-planner --role marketing-agent
```

The sample catalog has two fictional candidates. The marketing query ranks
the marketing planner first and labels it **UNASSESSED**. A scan plan
compares the explicitly staged folder against the catalog's exact artifact
digest, names the two required static scanners, records the proposed role,
and reports `execution_status: not_run`. Nothing is approved.

A catalog may identify an externally reviewed GitHub repository by its
owner/name and full commit SHA, but that metadata is operator-provided and
not independently verified. It has no automatic fetch or download access.
A changing branch name is not a valid pinned revision. Declared capabilities
are hints, not enforced or measured permissions.

## Human overview

Once a trusted operator has independently collected scanner evidence under the
[offline evidence contract](SCANNER_EVIDENCE.md), use `review-brief` with the
same catalog, candidate, staged directory, proposed role and evidence
directory. The JSON overview binds the exact plan and scanner assessment
hashes, reports scanner findings and coverage limitations, and states whether
the evidence blocks further review.

The human can record a local decision on the exact brief with
`record-decision` and verify its continued match with `verify-decision`.
The decision is **approve for further review**, reject, or defer. A blocked
brief cannot be approved. Artifact, scanner report, catalog permission or
destination changes invalidate the old decision. These records have no
authenticated reviewer identity and are not installation grants.

Run the test suite for a full synthetic exercise with two offline SARIF
fixtures. No native scanners, external skill sources, provider APIs, or
candidate code execute as part of this demo.

## Native scanner boundary

The next execution milestone is a separate constrained operator-managed
scanner environment whose pinned executables and coverage can be checked.
This PR does not install/launch vendor binaries or claim that both vendors
ran; it provides an immutable manual inspection plan and review path while
that execution environment is unavailable. Never fabricate a completion
receipt to advance a candidate.
