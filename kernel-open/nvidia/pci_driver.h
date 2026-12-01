/* SPDX-License-Identifier: MIT */
#ifndef NV_RS_PCI_DRIVER_H
#define NV_RS_PCI_DRIVER_H
#include <linux/types.h>

bool nv_rs_non_ats_device_present(void);
int nv_rs_pci_driver_register(void);
void nv_rs_pci_driver_unregister(void);
#endif
