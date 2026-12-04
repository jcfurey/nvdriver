# Upstream 08757d7 integration

Merge c8a6d5f integrates upstream 08757d7 on top of c77f9c5. The upstream changes add and validate R620 GSP transport and initialization. The merge completed without conflicts. The Pascal-specific driver files and diagnostic patches were unaffected by this upstream delta.

- 1203 Rust unit tests and 17 integration tests passed. 150 tests were ignored.
- Four GSP transport oracle tests passed.
- Kernel modules built and the static module gate passed. The SHA-256 of nvidia_rs.ko was b44c23a23713c64ab29eb0e82f97c4f3e424ca5f61f38fff0329f1f838cd7276.
- This integration was verified offline. The previous P100 and P104 hardware reports refer to their respective tested builds.
