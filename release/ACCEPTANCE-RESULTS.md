# Installed release acceptance — v0.4.0

| Validation | Result |
|---|---|
| SHA-256 release artifact integrity | 27 artifacts verified |
| Fresh Python 3.12.16 development install | Pass |
| Fresh Python 3.13.5 development install | Pass |
| Fresh Python 3.13.5 runtime-only install | Pass |
| Installed dependency consistency (pip check) | Pass, all three installs |
| Installed CLI isolated synthetic acceptance | Pass, all three installs |
| Source distribution wheel rebuild | Pass, identical wheel member names and contents |

Each installed-package acceptance run verified exactly 150 unique controls
in the tested inventory, 149 passing synthetic controls and one not
applicable, HTML and JSON reports, overwrite refusal, strict incomplete exit
code 3, aggregate history storage/listing/comparison and CSV export. Partial
domain completeness was 6.62%; complete synthetic domain completeness was
100% (a 93.38 percentage-point change).

The checks use only local synthetic configuration evidence. The 63 added
manual attestation controls are not independently evaluated against a live
directory. No actual production assessment, remote CI, publication,
independent security audit or package signature verification was performed.
