# Controlled execution

An agent may need a test result without access to the private tests. Ladyshell lets a host select the allowed inputs and execute a reviewed job under its local policy.

## Responsibilities

The host enforces the execution boundary and records the outcome. A report about an operation is evidence for review. The host must authorize any later operation separately.

[Library interface](src/lib.rs) · [Features and dependencies](Cargo.toml)
