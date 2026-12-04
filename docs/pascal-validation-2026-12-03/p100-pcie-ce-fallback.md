# PCIe Tesla P100 copy-engine fallback

The PCIe Tesla P100 reported four copy engines because its PCE mapping registers did not answer. As reported by [dcr000 in issue #141](https://github.com/nvdriver/nvdriver/issues/141#issuecomment-7368850571), stock NVIDIA reports three. Commit 37880b3 uses the measured fallback only for PCI device 10de:15f8 with six unreadable GP100 PCE words, no measured shared GRCE and no active NVLink. Both RM controls use the same mapping.

Physical P100 with NVIDIA 580.178.04 userspace, comparing the original 0ecd155 to its direct child 37880b3:

| Observation | 0ecd155 | 37880b3 |
|---|---|---|
| First CE_GET_ALL_CAPS present mask | 0x0f | 0x07 (matches stock) |
| First four CE caps words | 0364, 0368, 0361, 0360 | 0364, 0368, 0361, 0000 (matches stock) |
| GPU_GET_ENGINES_V2 copy engines | COPY0–COPY3 | COPY0–COPY2 |
| Successful GPFIFO_SCHEDULE calls | 12 | 8 |
| PBDMA targets with PBENTRY in sampled records | 0, 6, 7, 8 | 0, 6, 7 |

cuInit and cuDeviceGet still succeeded. Context creation remained pending until the 30-second watchdog returned exit 124. This confirms the enumeration correction and rules it out as a sufficient fix for the context hang. Both cards returned to the NVIDIA driver.

1178 Rust unit tests and 17 integration tests passed, with 150 ignored. The kernel module build and static module gate passed. The physically loaded module SHA-256 was e6cd017d3ee8683b45bc7e7c6e880681a34152f593a4dce041f38c4fd9af7621. P104 hardware was outside this change.
