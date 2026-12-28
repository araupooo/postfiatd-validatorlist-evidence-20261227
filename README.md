# postfiatd validator list / UNL and manifest handling

Static source analysis of validator lists, publisher lists, and
manifests at pinned commit
`0085a1ff885d6a446369cf73a4430f75af22be55`, plus a synthetic Python
standard-library model of its decision rules.

The harness does **not** execute postfiatd. It re-implements miniature
versions of rules read from source and checks 60 hand-derived cases.

## Run

```sh
python3 evidence/2026-12-27-validatorlist/harness/model.py
# passed 60/60
# digest sha256:6a0a69986a3cf2c59eedbcb3153616d66b9755f0346e9fc9983bcc8a3cf69fd1
```

Verify the pinned source tree (read-only, hashes only):

```sh
sh evidence/2026-12-27-validatorlist/scripts/verify-upstream-pin.sh /path/to/upstream
```

Verify pack integrity:

```sh
cd evidence/2026-12-27-validatorlist && sha256sum -c MANIFEST.sha256
```

Layout: `evidence/2026-12-27-validatorlist/REPORT.md` (findings with
file:line citations), `INDEX.md` (file map), `harness/model.py`,
`logs/` (unedited harness output), `scripts/verify-upstream-pin.sh`,
`clean-clone-transcript.txt`, `MANIFEST.sha256`.
