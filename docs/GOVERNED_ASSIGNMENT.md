# Governed assignment simulation

This milestone implements the handoff boundary between human review and an
assignment registry. The registry is not an installer. It never copies,
activates, executes, or opens an agent's skill directory.

```text
Fresh review brief -> trusted reviewer -> short-lived, MAC-authenticated approval
                                              |
                                              v
                                    verify reviewer and scope again
                                              |
                                   recompute current evidence
                                              |
                                     atomic SQLite consumption
                                              |
                                 simulated assignment record only
```

Try the disposable walkthrough:

```sh
python -m skillguard.assignment_demo
```

The demo builds a fictional catalog candidate and explicitly **synthetic**
Cisco and NVIDIA report fixtures. Neither vendor scanner runs, and a passing
fixture is not a real safety verdict. The program shows the review brief and
asks the operator to type REVIEW before recording an assignment. Anything else
or EOF stops. The demo generates an ephemeral HMAC key in memory and uses a
temporary SQLite ledger. Nothing is installed; the final step revokes the
simulated assignment and displays the new status.

## Security properties of the simulation

- The trusted host chooses the review identity from its reviewer role map and
  supplies the freshly computed brief. The candidate cannot issue an approval.
- The HMAC binds the exact brief, artifact, scanner assessment and destination
  role to a single-use nonce, registry identity, reviewer and expiration.
  Changing any of these fields invalidates the approval.
- Consumption rechecks reviewer scope, expiry and current evidence within
  a SQLite transaction. Concurrent use of one approval records at most one
  assignment. The ledger remembers the nonce across reopenings.
- A reviewer can withdraw an unused approval, or revoke a recorded
  assignment. Replacing a current assignment requires explicit revocation and
  a fresh approval. Changes to the role policy or evidence cause a current
  status check to require new review.
- The 120-second expiry limits the approval's consumption window, not the
  lifetime of a recorded assignment. Current status revalidates the exact
  source and reviewer scope. It cannot revoke content already accessed.

## Trust boundary and limitations

The HMAC is an integrity check under a host-managed shared secret, not a
public signature or independent identity proof. A compromised host with the
key or writable ledger can change the simulation. The local demo has no
network authentication, key rotation, remote service, verified scanner
provenance, installed skill, or security-sensitive destination. The host
must restrict access to its signing and revocation functions, protect the
registry and key, and re-evaluate evidence before any future activation.
The current file checks are not atomic with hostile filesystem mutations;
a future installer would require an immutable, separately verified staged
artifact. No API exposes this demo to a model. Every output explicitly
denies installation authority.

The pinned NVIDIA static-only mode can still perform advisory lookups; the
[documented egress behavior](https://github.com/NVIDIA/SkillSpector/blob/v2.13.8/README.md#trust-model-and-data-egress)
means a future real scanner execution environment must verify network isolation
and distinguish incomplete dependency coverage from a successful process exit.
No native vendor scans were executed in this milestone.
