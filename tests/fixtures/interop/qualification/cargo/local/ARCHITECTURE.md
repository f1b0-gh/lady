# interop-local architecture

The interoperability fixture needs a local member with a transitive registry dependency. This manifest supplies that edge in the synthetic Cargo graph.

## Operation and ownership

The parent workspace selects this package by path. The member declares its leaf dependency and the workspace lockfile identifies its resolved version. The inventory harness compares those edges and reports a missing leaf as an incomplete dependency graph.

[Entry point](../Cargo.toml) · [Related code and checks](../Cargo.lock) · [Package manifest](Cargo.toml)
