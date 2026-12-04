# Standalone Pascal 0xd01 retest

An independent PCIe P100 retest in [issue #141](https://github.com/nvdriver/nvdriver/issues/141#issuecomment-7369190778) reported cuInit=0 and cuDevicePrimaryCtxRetain=801 on all five P100s at e15765d. The first failing RM control was 0xd01, with status 0x56. Our physical P100 trace with the cumulative fork showed RM 0 and framebuffer address-space type 2 for the same channel control. Its context still stalls after the subsequent GPFIFO schedules.

The [standalone patch](pascal-d01-upstream-9d327bf.patch) applies to upstream 9d327bf57c698d16312d3070e8e5cf58c618902b. It contains only the channel USERD address-space response and its test from 9f44383. Application reproduces tree 4c1ee8f5dd47aeefee459fdfb4a0ff8871bd6754. The targeted regression, module build and static module gate passed. Module SHA-256: 659d5aba40cd6889b8eda8a4c3abc901f2d0cda5adb3ade0667931263333eaa9.

The standalone build was subsequently tested on one physical PCIe Tesla P100 with NVIDIA 580.178.04 userspace. cuInit and cuDeviceGet succeeded. The framebuffer-backed channel query 0xd01 returned RM status 0 and FBMEM type 2 (trace sequence 125). The next request, RM_MAP_MEMORY 0x4e for 512 bytes of channel USERD, returned RM status 0x56 (sequence 126). cuDevicePrimaryCtxRetain returned 801. Both cards returned to the NVIDIA driver.

This isolates the address-space fix and identifies a separate USERD mapping failure. Other fixes from the cumulative fork are outside this patch.

## Retest with the BAR1 USERD mapping patch

Apply the 0xd01 patch above, then the [USERD mapping patch](pascal-userd-upstream-9d327bf.patch) from 07d85c4. Applying the series to 9d327bf reproduces tree e453b03c3460b164bbabc17f17d683556c0101e9, tested as 5808555e27a9dd46e6efdc87ebbb1410dd160e0d.

| Step | PCIe Tesla P100, NVIDIA 580.178.04 userspace |
| --- | --- |
| CUDA enumeration | cuInit and cuDeviceGet returned 0 |
| RM_CONTROL 0xd01, sequence 125 | RM status 0, FBMEM type 2 |
| RM_MAP_MEMORY 0x4e, sequence 126 | RM status 0 for 512 bytes of channel USERD. strace recorded a successful 4096-byte shared read/write mmap on the GPU device. |
| First failing RM allocation, sequence 130 | Class 0xc0b5, copy engine instance 2, RM status 0x40 |
| CUDA context | cuDevicePrimaryCtxRetain returned 401 |

The module build and static module gate passed. Across the Rust test suites, 1,219 passed and 150 were ignored. Module SHA-256: 36d1699e891e8bf4285316bea2a0bc5df02f380371bae2c11c76baa18d650630. Both cards returned to the NVIDIA driver and Nextcloud was active after the run. The P104 was outside this retest. No CUDA context or model inference was achieved.

## Retest with PTOP copy-engine routing

Apply the [PTOP routing patch](pascal-ptop-upstream-9d327bf.patch) from 51270e6 after the two patches above. The three-patch series reproduces tree 3b1a02dbca60c174e99e62451215a13c7081d814, tested as 6a89f547ea4cb3befabc989ae2eb482ed929adf1.

On the same PCIe P100 and NVIDIA 580.178.04 userspace, cuInit and cuDeviceGet returned 0. Remapping the copy-engine route allowed all 12 captured class 0xc0b5 allocations (eight for instance 2 and four for instance 0) to return RM status 0. The first GPFIFO_SCHEDULE (0xa06f0103, trace sequence 285) then returned RM status 0x65. cuDevicePrimaryCtxRetain returned 999, before a model could be run. Both cards returned to the NVIDIA driver and Nextcloud was active.

The module build and static module gate passed. Across the Rust test suites, 1,221 passed and 150 were ignored. Module SHA-256: 0b6ac49288814905e8649051efb057d9e71745853285018930ffcda45447c54f.

## Retest with Pascal runlist entries

Apply the [Pascal runlist patch](pascal-runlist-upstream-9d327bf.patch) from 0ecd155 after the three patches above. The series reproduces tree 299b878b25026091573ae1d4b711b1742ae9d047, tested as 5831cffc28a1b283f6130c40aa0865156d83ff3c.

On the same PCIe P100 and NVIDIA 580.178.04 userspace, cuInit and cuDeviceGet returned 0. All 12 captured GPFIFO_SCHEDULE controls returned RM status 0 (sequences 285–288, 336–339 and 387–390). The kernel then logged a VT-d DMA Read NO_PASID fault for the P100 with reason 0x06 (PTE read access is not set). Context creation did not return before the watchdog stopped the test, so no inference was run. The later teardown log contained runlist timeouts. Both cards returned to the NVIDIA driver and Nextcloud was active.

The module build and static module gate passed. Across the Rust test suites, 1,221 passed and 150 were ignored. Module SHA-256: 3ac4b20e177b700d0f878eaa17d748c0d27eb14acb0013e58911456335ef670d.

## Dedicated P100 bus-reset control

A repeat using the same 5831cff module without a PCI reset reproduced the VT-d read fault. The filtered trace recorded NVIDIA stock unbinding and unmapping the faulting 4 KiB IOVA before the CUDA probe began. The hardware accessed that same IOVA during the probe and timed out. A preceding run showed the same ordering with a different address. The capture lost events, so it cannot exclude an intervening remap or identify which GPU object supplied the address.

For the control we unbound the P100, used the kernel's PCI bus reset on its dedicated downstream bridge, verified the device ID through PCI config space, then loaded the same module. cuInit and cuDeviceGet still returned 0. The first RM_ALLOC for a channel of class 0xc06f (sequence 119) returned RM status 0x56 and CUDA context retention returned 801. The run did not reach GPFIFO_SCHEDULE and therefore could not compare the DMA fault at the same stage. The loss counters were zero, but the filtered capture lacked its end-of-probe markers and was treated as incomplete.

Both cards rebound to the NVIDIA driver, and Nextcloud stayed active. The joint service restart command timed out while GDM waited for gpu-manager. Later readiness checks showed that the P100 repeatedly failed stock RmInitAdapter (0x31:0xffff:2780), nvidia-smi and the inference processes blocked in the kernel, and the model endpoints were unavailable despite active systemd states. We suspended GPU experiments and requested a normal host reboot. The P104 was on a separate bridge and was not reset.

The reboot restored stock NVIDIA 580.178.04 on both GPUs. NVML enumerated both GPUs, Nextcloud reported normal service, and both Gemma and Qwen-VL returned a small inference response through their normal endpoints. These checks used stock NVIDIA.

## Cold USERD admission diagnostics

The [cold USERD diagnostic](p100-cold-userd-diagnostic.patch) adds GP100 notes for CSTATUS/VRAM admission and why an internal USERD slot is rejected. Apply it after the preceding four patches to reproduce tree 05a8afb2656b5f3b025bf4d55729b5a436acaeb5. Module build and static validation passed. The diagnostic module has not been loaded on hardware.
