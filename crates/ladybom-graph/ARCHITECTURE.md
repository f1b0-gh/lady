# Inventory graphs

To explain why a package is present, the graph library connects inventory entries through dependency edges and lets a caller trace them.

## State and failures

The caller selects the inventory and owns its persisted graph. A missing edge limits the conclusions a query can support. Pruning changes the selected view.

[Implementation](src/lib.rs) · [Package manifest](Cargo.toml)
