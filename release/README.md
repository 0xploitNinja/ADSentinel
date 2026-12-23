# Offline installation bundle

Use `python3 scripts/install_release.py --verify-only` from the project root to
verify the bundled release index and artifact hashes. See
[deployment instructions](../docs/deployment.md).

The release index identifies pinned runtime, development, bootstrap and application
wheels for CPython 3.12 and 3.13 on Linux x86-64. The third-party wheels are preserved
as downloaded; their licensing information is included in their distribution
metadata. The pinned requirement lists document the versions used for validation.
The full bundle provides offline installs, while the sdist is for source builds.

The checksum index is an integrity manifest, not a digital signature or a
security audit of the supplied dependencies.
