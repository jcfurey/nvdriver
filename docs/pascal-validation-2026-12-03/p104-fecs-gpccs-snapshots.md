# P104 FECS and GPCCS snapshots

The physical P104-100 test used commit 21eb2e4, module SHA-256 57101926cb9af53c1c4ffee061d039dc90d45f59eae958991d83b5547091be67.

In each of two GO_IDLE timeouts, the snapshot immediately after FECS BIND and the snapshot before cleanup had validity mask 0x7fb, FECS host pending 0, and FECS status 0x302. All four GPCs reported GPCCS pairs 0x302 and 0 in all four snapshots. This measurement found neither an outstanding FECS host interrupt nor a difference between the four sampled GPCs. It does not identify the stalled graphics operation. cuInit returned 100; no CUDA context or model inference was reached.

Four MMIO fixture cases and 1123 Rust tests passed, with 167 skipped. Module build and the static gate passed. Apply the [snapshot patch](p104-fecs-gpccs-diagnostic.patch) after the [warm graphics patch](p104-warm-graphics-diagnostic.patch) and the [fault/trap patch](p104-fault-trap-diagnostic.patch) to PR #358 commit 38e29d9fef9b89203b972c561431a4137b97424e. The three-patch series was verified to reproduce tested tree 0054305832e0a7d8370501ea8027c03136380cff.
