# ladyshell-rust-fixture architecture

The dependency tests need a small Rust entry point with a real package manifest. This fixture gives the scanner a known source and dependency boundary.

## Operation and ownership

The parent harness supplies the fixture path and inspects its Cargo inputs. The executable is only the sample consumed by that harness. A missing or misidentified dependency changes the expected inventory. The harness owns the comparison and its temporary outputs.

[Entry point](src/main.rs) · [Related code and checks](../../..) · [Package manifest](Cargo.toml)
