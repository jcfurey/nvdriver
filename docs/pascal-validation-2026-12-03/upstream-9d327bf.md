# Upstream 9d327bf integration

Merge e31756e integrates upstream 9d327bf on top of ca1b757 without conflicts. The upstream change consolidates RMAPI control-object lookup into one resource-slab scan. The new regression checks missing and invalidated resources, client roots, and valid object dispatch.

- 1205 Rust unit tests and 17 integration tests passed. 150 tests were ignored.
- Kernel modules built and the static module gate passed. The SHA-256 of nvidia_rs.ko was 6df1ec1975707b50d847ea3f91c2cecea7c8a176c48c87ecee17c2a8f0ee936c.
- This update was verified offline. The published Pascal hardware reports identify the builds used in their respective runs.
