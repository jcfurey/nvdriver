use super::*;
use bar2_tables::LinuxArena;
use nv_rs_core::mmu::{Aperture, Architecture, Protection, Pte};
unsafe extern "C" {
    fn fixture_volta_fault_sys_pte(address: u64) -> u64;
    fn fixture_fail_nth_dma(n: u32);
}
#[test]
fn full_board_shared_root_uses_actual_c_dma_pages_and_exact_header_words() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    unsafe {
        let pci = fixture_pci_create();
        let mut target = linux_dma::LinuxDma::from_owned_pci(pci, 32).unwrap();
        let backing = target.allocate(4096, 4096).unwrap();
        let mapping = target.map(&backing).unwrap();
        let mut root = match LinuxArena::prepare(pci, 32, 24, Architecture::Volta, false) {
            Ok(r) => r,
            Err(f) => panic!("{:?}", f.error),
        };
        for va in (0..0x2000000).step_by(4096) {
            root.sparsify_4k(va).unwrap();
        }
        assert_eq!(root.table_count(), Ok(20));
        assert_eq!(fixture_live_dma(), 21);
        root.map_4k(
            0x4000,
            Pte {
                address: mapping.address,
                aperture: Aperture::SystemCoherent,
                protection: Protection::ReadWriteAtomic,
                cached: true,
                access_counters_disabled: false,
            },
        )
        .unwrap();
        let entries = root.inspect_4k(0x4000).unwrap();
        let addresses = root.inspect_addresses_4k(0x4000).unwrap();
        assert_eq!(addresses[0], root.root_address().unwrap());
        for level in 0..3 {
            assert_eq!(
                entries[level],
                fixture_volta_sys_pde(addresses[level + 1], level as u32, 0)
            );
        }
        assert_eq!(entries[3], fixture_volta_small_sys_pde(addresses[4]));
        assert_eq!(
            entries[4],
            fixture_volta_fault_sys_pte(mapping.address) & !8
        );
        root.freeze().unwrap();
        assert!(root.close().is_err());
        assert!(root.inspect_4k(0x4000).is_err());
        assert_eq!(fixture_live_dma(), 21);
        root.thaw_after_gpu_quiescence().unwrap(); // No hardware root everinstalled.
        root.restore_sparse_4k(0x4000).unwrap();
        assert_eq!(root.inspect_4k(0x4000).unwrap()[4], 8);
        fixture_fail_context_closes(1);
        assert!(root.close().is_err());
        assert_eq!(fixture_live_dma(), 1);
        root.close().unwrap();
        target.unmap(&backing, &mapping).unwrap();
        target.release(&backing).unwrap();
        assert!(target.close().is_ok());
        assert_eq!(fixture_pci_close(pci), 0);
    }
}
#[test]
fn every_partial_full_board_dma_allocation_stays_recoverably_owned() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    unsafe {
        for failure in 1..=20 {
            let pci = fixture_pci_create();
            fixture_fail_nth_dma(failure);
            let mut root = match LinuxArena::prepare(pci, 32, 24, Architecture::Volta, false) {
                Ok(r) => r,
                Err(mut f) => {
                    assert_eq!(failure, 1);
                    fixture_fail_nth_dma(0);
                    f.owner.as_mut().unwrap().close().unwrap();
                    assert_eq!(fixture_live_dma(), 0);
                    assert_eq!(fixture_pci_close(pci), 0);
                    continue;
                }
            };
            let mut failed = false;
            for va in (0..0x2000000).step_by(4096) {
                if root.sparsify_4k(va).is_err() {
                    failed = true;
                    break;
                }
            }
            assert!(failed, "failure{failure}");
            fixture_fail_nth_dma(0);
            root.close().unwrap();
            assert_eq!(fixture_live_dma(), 0);
            assert_eq!(fixture_pci_close(pci), 0);
        }
    }
}
