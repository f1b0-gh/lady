# Bootable artifacts

A repeatable system build needs a profile and pinned inputs. Ladyboot reads the profile and uses that selection to build or inspect the requested bootc artifact.

## State and failures

The operator owns the profiles and output location. Inspect the resulting inventory before promoting an artifact. If the build fails, the requested image is unavailable for promotion.

[Implementation](src/lib.rs) · [Package manifest](Cargo.toml)
