# Release verification

A release must come from a clean Git tree. The release gate checks Python compilation, unit and HTTP integration tests, package build, wheel installation in a fresh virtual environment, source-archive contents, documentation links, UTF-8 text, JSON examples, high-confidence secret patterns, forbidden private paths, and absence of runtime state.

The release contains source code, human documentation, tests, and examples. It excludes installation state, SQLite files, credentials, model weights, private handovers, internal evidence, historical workspaces, and developer caches.

Version `0.1.0` is source-only. No PyPI publication is planned. A GitHub source release may be created from tag `v0.1.0` after the repository commit and release archive hashes pass independent readback.

Repository Issues and Discussions are disabled initially. Pull requests are discretionary and do not create a support obligation.
