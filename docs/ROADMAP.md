# SkillGuard roadmap

## Stage 1 — local intake (implemented)
- Review a staged text-only directory without loading its instructions or executing files.
- Bounded inventory, file hashes, policy-based blocking and JSON overview.
- A local review receipt binds exact artifact and report hashes; no installation.

## Stage 2 — independent scanning and evidence (offline import implemented)
Integrate trusted, pinned scanner adapters, such as Cisco Skill Scanner and
NVIDIA SkillSpector, in a separate constrained inspection process. Normalize
findings, coverage and scanner versions. A missing or failed required scan is
not a clean result. A semantic reviewer may summarize untrusted content as data,
but its recommendation never grants tools or changes policy. The offline SARIF adapters and evidence policy are tested on benign,
synthetic fixtures. Trusted isolated scanner execution and native-report
compatibility verification remain future work.

## Stage 3 — curated discovery and fit scoring (offline catalog implemented)
Start with a small operator-approved catalog. Keep relevance, provenance and
security evidence separate. Review a particular immutable candidate version,
not a moving branch or a popularity score. Future online discovery must not
automatically activate or execute retrieved content.

## Stage 4 — policy and human approval (local review brief implemented)
An independent policy gate decides whether the artifact can be considered for
approval. A human sees capabilities, origin, exact version, findings, scan
limitations and the proposed destination. Authorize only the immutable review
subject. Default to review for each new version; permit automatic reuse only
under explicit policy for unchanged, previously approved artifacts. Block
incomplete required analysis and require review for material scope changes.

## Stage 5 — controlled assignment (local registry simulation implemented)
Implement an authenticated approval store and separate installer with verified
artifact identity, constrained destination, least privilege, atomic activation,
rollback and audit events. Reevaluate updates before activation. A host-managed, HMAC-authenticated, single-use approval and SQLite mock
registry are implemented. Real authenticated remote reviewers, independent
scanner execution, immutable staging and installation are not implemented;
the CLI never writes to an agent's skill directory.
