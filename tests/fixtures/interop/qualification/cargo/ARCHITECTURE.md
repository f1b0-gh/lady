# ladybom-cargo-synthetic architecture

The inventory test needs a graph containing a local dependency and a platform-specific dependency. This synthetic workspace records both in its Cargo inputs.

## Operation and ownership

The parent test reads the workspace and follows the local member. Unix selection controls the additional dependency. If the inventory collapses these paths, it loses the distinction the fixture is designed to test. The test owns the expected graph.

[Entry point](local/Cargo.toml) · [Related code and checks](Cargo.lock) · [Package manifest](Cargo.toml)
