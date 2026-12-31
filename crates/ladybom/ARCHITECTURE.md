# Static dependency inventory

A reviewer needs to inspect dependencies without running an unfamiliar project. Ladybom reads source metadata and reports package identities, constraints and gaps in coverage.

## Responsibilities

The caller supplies the source directory to `scan_project`. The inventory retains source fingerprints so a reviewer can locate the evidence for a dependency. Static analysis leaves dynamic dependency selection to a separate review.

[Library interface](src/lib.rs) · [Features and dependencies](Cargo.toml)
