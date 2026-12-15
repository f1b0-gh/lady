# Rust crates in lady

## ladybom

Builds source dependency inventories and CycloneDX SBOMs. Use the inventory APIs to embed collection in a build or audit.

Library target `ladybom`. [Manifest](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladybom/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladybom/src/lib.rs) · [User guide](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladybom/README.md)

## ladybom-cli

Provides the Ladybom command line for collecting inventories, exporting SBOMs and inspecting dependency graphs.

Library target `ladybom_cli`. Executable `ladybom`. [Manifest](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladybom-cli/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladybom-cli/src/lib.rs) · [Command source](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladybom-cli/src/main.rs) · [User guide](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladybom-cli/README.md)

## ladybom-graph

Persists and queries dependency graphs produced by Ladybom. Use it to trace usage or inspect dependencies across an inventory.

Library target `ladybom_graph`. [Manifest](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladybom-graph/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladybom-graph/src/lib.rs) · [User guide](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladybom-graph/README.md)

## ladyboot

Builds and inspects bootc operating-system artifacts from explicit profiles and pinned recipes.

Library target `ladyboot`. Executable `ladyboot` (features `cli`). [Manifest](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladyboot/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladyboot/src/lib.rs) · [Command source](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladyboot/src/main.rs) · [User guide](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladyboot/README.md)

## ladyhost

Manages the host side of GitHub setup, signed Jujutsu publication and reviewed integration. Supply the intended repository and publication identity.

Library target `ladyhost`. Executable `ladyhost`. [Manifest](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladyhost/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladyhost/src/lib.rs) · [Command source](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladyhost/src/bin/ladyhost.rs) · [User guide](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladyhost/README.md)

## ladyshell

Authorizes OpenShell tasks, runs them under the selected execution policy and retains audit evidence.

Library target `ladyshell`. [Manifest](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladyshell/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladyshell/src/lib.rs) · [User guide](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/crates/ladyshell/README.md)

## ladyshell-cli

Provides the Ladyshell command line and audit validator for running approved tasks and inspecting the resulting execution evidence.

Library target `ladyshell_cli`. Executable `ladyshell`. [Manifest](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/src/lib.rs) · [Command source](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/src/bin/audit-validator.rs) · [User guide](https://github.com/f1b0-gh/lady/blob/a588b538159bff565095d1baacde9da1accd04f9/README.md)
