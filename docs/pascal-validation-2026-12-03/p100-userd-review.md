# P100 USERD lifecycle review follow-ups

Apply one follow-up to its exact historical source tree. The original patches
and their hardware results describe the original builds.

| Historical source | Archived patch | Offline follow-up |
| --- | --- | --- |
| `5808555e27a9dd46e6efdc87ebbb1410dd160e0d` | [Standalone USERD](pascal-userd-upstream-9d327bf.patch) | [Standalone USERD review](p100-standalone-userd-review.patch) |
| `6f1c3a1c6a511f7940158245aae4fc3fdc6bb7dd` | [P100 runtime diagnostic](p100-runtime-diagnostic.patch) | [Runtime USERD review](p100-runtime-userd-review.patch) |

The last ordinary unmap retires the cookie and releases the file mapping
record after the PFN zap. A subsequent map on the same GPU file gets a
different cookie. Faults can wait for the USERD mutex because the zap runs
outside that mutex. Runtime revoke closes admission before the zap, including
the lost-suspend path. A verified PM resume by itself does not republish a
previous runtime. The runtime follow-up retains the historical diagnostic
tags.

The TestOs regression models a fresh cookie after all references are released
and one shared cookie for the next group of mappings. Both archived patches
were reverse-checked against their respective source trees and both review
patches passed a forward apply check against those same trees. These are
offline source checks. The review builds have no hardware test results.

## Historical PCI command read failure

Apply the [flush retirement correction](p100-runtime-flush-review.patch)
to the runtime diagnostic source at `6f1c3a1c6a511f7940158245aae4fc3fdc6bb7dd`.
It is independent of the runtime USERD follow-up. By itself it produces
tree `6d557bcae78d05208e0bd49eaed51ed4e5f584f8`. The correction checks the flush register write and readback
before releasing the DMA backing on a failed PCI command read.
The patch was checked against the exact historical tree.
