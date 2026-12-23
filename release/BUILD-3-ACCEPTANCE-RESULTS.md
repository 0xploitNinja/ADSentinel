# Installed release acceptance — v0.3.0

| Validation | Result |
|---|---|
| Release artifact SHA-256 verification | 27 artifacts verified |
| Fresh Python 3.12.16 development installation | Pass |
| Fresh Python 3.13.5 development installation | Pass |
| Fresh Python 3.13.5 runtime-only installation | Pass |
| Installed dependency consistency (pip check) | Pass, all three installations |
| Installed package isolated CLI version and synthetic acceptance | Pass, all three installations |
| Source distribution extraction and wheel rebuild | Pass, identical wheel member names and contents |

Each installed-package acceptance run verified:

- 87 total controls and 86 passed in the complete synthetic fixture.
- JSON/HTML report creation and existing-report overwrite refusal.
- Strict-mode exit code 3 for incomplete synthetic evidence.
- Partial domain completeness 12.33%; complete domain completeness 100%.
- Aggregate history records, listing, comparison (87.67 percentage-point
  completeness change), and CSV export of two snapshots.

Installations were performed with explicit local wheel paths, no package index,
and no dependency resolution. Tests ran on Linux x86-64; minimum glibc 2.28 is
the declared bundle compatibility target, not a tested glibc version range.
No remote CI, production infrastructure, real domain assessment, automated live
discovery, publisher signature verification or independent security audit was
performed.
