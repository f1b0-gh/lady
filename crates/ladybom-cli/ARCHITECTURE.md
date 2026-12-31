# Dependency inventory

An operator needs to know what a source tree depends on before distributing it. The CLI inventories the selected inputs and exports a bill of materials or a dependency report.

## State and failures

The operator chooses the input tree and output format. A failed scan leaves the completeness of that inventory unknown.

[Implementation](src/main.rs) · [Package manifest](Cargo.toml)
