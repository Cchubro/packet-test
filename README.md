# packet-test

**Run it in the box. Check the claim. Verify the result. One command
seals all three into a proof packet a reviewer re-runs instead of
trusting.**

An agent hands you a diff and a green check. Three questions decide
whether you merge it, and each one is usually answered by trusting
somebody:

1. **Behavior** — what does this code actually reach when it runs?
2. **Claim** — does this code belong in this project, or did the agent
   invent utilities, bypass wrappers, and break the patterns the
   codebase actually uses?
3. **Result** — did the green check itself lie: tests that never ran,
   inputs that changed after the run, a verdict that does not
   reproduce?

packet-test answers all three mechanically, in one closed loop, and
seals the evidence under one digest:

```
packet-test prove --repo . --diff WORKTREE --out packet.json \
    -- python3 -m unittest discover -v
```

- **Claim**: the diff is checked against the project's own history
  (the ledger). Every flag carries file:line evidence or it does not
  exist. Boundary probes for changed functions are generated and
  executed — inside the sandbox, never on your machine.
- **Behavior**: your test command runs in a bubblewrap sandbox on a
  throwaway copy of the repo. No network, no home directory, no
  credentials, caps on time/CPU/memory/disk/processes, and a
  fail-closed isolation preflight before anything untrusted runs.
  If the sandbox cannot prove isolation, the command does not run
  at all — there is no host fallback.
- **Result**: the sandbox run is sealed into a receipt (command,
  input hashes, config, output), replayed in a second fresh sandbox,
  and judged by five detectors for the ways a green check lies:
  never-ran, stale-input, changed-config, uncovered-file,
  not-reproducible. Anything uncheckable is named, never silently
  passed.

The reviewer does not trust the packet. They re-derive it:

```
packet-test verify packet.json --repo .
```

Digest recomputed, claim re-run from its embedded inputs, command
replayed in a fresh sandbox, detectors re-judged. Exit 0 means the
packet holds; edit a verdict and the digest breaks, re-seal it and
the re-run disagrees.

## Install

One path, no clone (Linux, Python ≥ 3.10, `bubblewrap` installed):

```bash
uvx --from git+https://github.com/Cchubro/packet-test packet-test --help
```

## Try it

```bash
git clone https://github.com/Cchubro/packet-test
cd packet-test
python3 examples/make_demo.py   # builds /tmp/packet-test-demo
packet-test prove --repo /tmp/packet-test-demo --diff WORKTREE \
    --out /tmp/packet.json -- python3 -m unittest discover -v
packet-test verify /tmp/packet.json --repo /tmp/packet-test-demo
```

`prove` exits 0 only when all three legs hold: no claim flags, the
sandbox run exits 0, and the lie report says HOLDS. A leg that
cannot run at all exits 2 and seals nothing — a packet exists only
when the loop closed.

## The legs, standalone

The three legs were built as separate tools and still run alone:

```bash
packet-test belong check <repo> <diff> --packet claim.json
packet-test belong verify claim.json <repo>
packet-test lie-detector run --receipt receipt.json -- python3 -m unittest
packet-test lie-detector verify --receipt receipt.json
packet-test lie-detector taxonomy
packet-test sandbox --workdir /tmp/box -- python3 /work/case.py
```

Note the standalone `lie-detector verify` replays on the host — that
is its contract for your own trusted commands. For code you do not
trust, use `prove`/`verify`, where every execution, boundary probes
included, stays in the sandbox.

## Limits, plainly

- **No identity layer.** The digest proves the packet was not edited
  after sealing; it does not prove who sealed it. That is the
  SLSA/Sigstore layer, deliberately not built here.
- **Bubblewrap is not a microVM.** Namespaces on a shared kernel,
  Linux only. Stronger than running agent code on your host, weaker
  than Firecracker. The preflight checks home/credential absence,
  network, uid, and capabilities on this machine, this run — it does
  not certify every isolation property.
- **The claim leg reads Python deeply** and other languages shallowly
  (ledger and inventory, not semantics). Silence from it means
  "nothing proven wrong", not "correct".
- **Reproducibility is judged, not assumed.** A command whose output
  embeds timestamps or randomness will be flagged not-reproducible
  unless the variance is in lines the normalizer already ignores.
  That is the detector doing its job; make the command deterministic
  or read the lie report and decide.

## Lineage

packet-test merges three tools into one loop:
[belong](https://github.com/Cchubro/belong) (claim),
[lie-detector](https://github.com/Cchubro/lie-detector) (result), and
the sandbox runner from
[bwrap-isolation-results](https://github.com/Cchubro/bwrap-isolation-results)
(behavior, where the measured escape and buggy-code cases live).
Those repos stay as the record; this is the tool.

MIT. Python standard library only — no dependencies to install.
