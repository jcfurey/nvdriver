# Prepare an RM-owned CE0 channel on Tesla P100

The preparation-only probe from 747ce1e was run on one physical PCIe Tesla P100 with the 37880b3 module and NVIDIA 580.178.04 userspace. The module SHA-256 was e6cd017d3ee8683b45bc7e7c6e880681a34152f593a4dce041f38c4fd9af7621.

The probe returned 0. It verified the selected GP100 and CE0 engine ID 9, created the explicit RM VA space and GPFIFO channel, and mapped the system backing and read-only USERD. GP_GET and GP_PUT were both zero. The probe did not install a GPU PTE, schedule the channel or write the doorbell. The RM root was freed without a reported error. The external harness restored both GPUs to NVIDIA and Nextcloud was active.

The C tool builds with -Wall -Wextra -Werror and passes --self-test. This result covers channel preparation and CPU mappings only. Issuing a fence requires verified retirement and backing lifetime management on submission errors, timeouts and process exit.
