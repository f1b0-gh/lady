# Host publication

A sandbox can prepare a change without holding forge credentials. Ladyhost accepts a candidate and coordinates the signed Jujutsu publication and review on the host.

## State and failures

The host owns the signing keys, token and repository state. Check the publication result before integrating. A failed remote action can leave a local candidate ready for another attempt.

[Implementation](src/lib.rs) · [Package manifest](Cargo.toml)
