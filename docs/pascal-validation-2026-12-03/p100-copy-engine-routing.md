# P100 copy-engine routing validation

Physical Tesla P100, driver commit 51270e6, NVIDIA 580.178.04 userspace. Tested module SHA-256: 0b6c20056649d81604e8609d012da1b16ad81b3a7fc01525a9d8f814db4adafe.

- cuInit and cuDeviceGet succeeded. All eight CE2 allocations and all four CE0 allocations of class 0xc0b5 returned RM status 0. Before the PTOP runlist change, CE2 allocation failed with RM status 0x40.
- A subsequent RM_CONTROL 0xa06f0103 returned 0x65. cuDevicePrimaryCtxRetain returned 999. The causal relationship is unverified. CUDA context, copy verification, and inference did not complete.
- 1177 Rust unit tests and 17 integration tests passed. 150 tests were ignored. Kernel module build and static module checks passed. The published driver source matches the tested commit.
- Hardware validation of this change covered P100. Both GPUs returned to the NVIDIA driver after the run.

## Pascal runlist entries

Physical Tesla P100, commit 0ecd155, NVIDIA 580.178.04 userspace. Tested module SHA-256: f7b818bdd06a2da9d69ff9614d38a6b7de1b51e47eb642ab6c9cf1fddc3e8e1d.

- With the same CE routing and Pascal-specific runlist entries and channel enable, all twelve GPFIFO_SCHEDULE calls (0xa06f0103) returned RM status 0. The comparison build 51270e6 returned 0x65 on the first schedule call.
- cuInit and cuDeviceGet succeeded. Context creation remained pending when the test watchdog terminated the probe (exit 137). During teardown, runlists 0, 6, 7 and 8 still reported PENDING. Copy verification and model inference were not reached.
- 1177 Rust unit tests and 17 integration tests passed. 150 tests were ignored. Kernel module build and static module checks passed. Both GPUs returned to the NVIDIA driver after the run. P104 hardware coverage for this change is pending.
