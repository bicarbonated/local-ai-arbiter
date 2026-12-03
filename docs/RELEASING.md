# Release verification

A release must come from a clean Git tree and an exact reviewed commit. Normal development commits do not carry a mutable `RELEASE_MANIFEST.json`. The manifest is generated only as a release artifact from the exact Git commit after version and tag review.

The ordinary CI gate checks Python compilation, Ruff, unit and HTTP integration tests, package build, metadata validation, and wheel installation. The tag-only release-verification workflow repeats the tests on Python 3.11, 3.12, and 3.13, builds the wheel and source distribution, and runs:

```text
python tools/build_release_manifest.py --root . --output dist/RELEASE_MANIFEST.json --tag <tag> --commit <commit> --require-tag --require-clean
```

The generator reads blobs from the exact Git commit rather than from mutable working-tree paths. It records the tag, commit, tree, Git object IDs, byte lengths, SHA-256 values, and an aggregate digest. The tag must equal `v` plus the package version and, when `--require-tag` is used, must resolve to the same commit.

The release contains source code, human documentation, tests, examples, and release tooling. It excludes installation state, SQLite files, credentials, model weights, private handovers, internal evidence, historical workspaces, developer caches, and the local `.workstreams/` directory. The generated manifest is uploaded beside the package artifacts; it is not included in the source tree or Python package.

Version `0.1.1` remains source-only. No PyPI publication is planned. Do not create or move tag `v0.1.1` until the read-only review of the complete diff and acceptance evidence is approved.

Repository Issues and Discussions remain disabled. Pull requests are discretionary and do not create a support obligation.
