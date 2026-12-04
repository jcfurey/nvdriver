# P100 first PBENTRY and NVIDIA control

On a physical PCIe Tesla P100, we ran the same CUDA probe under NVIDIA 580.178.04 three times. All three verified a byte-for-byte 4096-byte copy. The sampler took 519 snapshots (123 changed states). It observed no PBENTRY on PBDMA units 0–3.

With our nvdriver build 0ecd155 and the probe-side capture tool, the first observed PBENTRY sample had PFIFO interrupt 0x20000000 and pending unit mask 0xf. Units 0 and 1 had GP_PUT, GP_GET and GP_FETCH equal to 1. Their first GPFIFO entries decoded to pushbuffer lengths of 684 and 32 bytes. PB_FETCH was at the end of each decoded range. Within the bounds of the probe's own NVIDIA CPU mappings, the tool captured both entry words and the first eight pushbuffer words for each unit. These observations show agreement between the CPU mappings and the address ranges in the sampled registers. They do not prove which bytes the GPU fetched or that it retired the commands.

cuInit and cuDeviceGet succeeded. The watchdog stopped the probe during cuDevicePrimaryCtxRetain (exit 137). Both GPUs returned to the NVIDIA driver and Nextcloud remained active.

The capture tool opens no GPU device and changes no GPU mapping. Offline replay reproduced the two captured records and rejected four malformed counter or address cases. The loaded module matched the earlier [runlist test](p100-copy-engine-routing.md#pascal-runlist-entries). This commit adds the diagnostic tool and report, with no kernel source changes.

## Stock CE0 semaphore comparison

Two additional stock NVIDIA 580.178.04 CUDA probes each verified the 4096-byte copy. The extended diagnostic captured a later FIFO state for CE0 (PBDMA unit 1, target 6) in both runs. The GPFIFO slot described 76 bytes and both pointers were at the end of that segment. The probe read and decoded all 76 bytes from its own NVIDIA CPU mapping. Both buffers contained the incrementing semaphore method group 0x240 / 0x244 / 0x248 at byte offset 52, followed by LAUNCH_DMA, after earlier copy-engine methods.

The stock segment differs from the 32-byte nvdriver initialization segment at the first PBENTRY. This capture confirms the common method group but does not support a byte-for-byte comparison at the same execution point. The stock capture tool preserved the process-owned VMA checks. Four offline fixture cases passed for decoding, bounds and rejection of invalid input. No kernel changes are included here.
