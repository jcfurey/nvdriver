//! Software transaction fixture only. The initialized-group capability is a
//! test model; no GPU hardware initialization/readiness is claimed or installed.
use super::{gpu, rm_devices};
use nv_rs_abi::{NvStatus, RmAlloc, RmControl, RmFree};
use nv_rs_core::{
    device_share::{self, ClientSecurityServices, ShareFacts},
    gpu::RuntimeVariant,
    rm::PerFileRm,
    transport::RmBackend,
};
use std::{cell::RefCell, rc::Rc};
#[derive(Default)]
struct Trace {
    groups: usize,
    registered: usize,
    closed: usize,
    fail_close: bool,
    deny_access: bool,
    actions: Vec<u32>,
}
struct Group {
    lease: gpu::GpuLease,
    trace: Rc<RefCell<Trace>>,
}
impl Drop for Group {
    fn drop(&mut self) {
        self.trace.borrow_mut().groups -= 1;
    }
}
// Test-only semantic model; methods never perform MMIO, DMA or grant a runtime
// capability to production. Real implementation remains the attach owner's job.
unsafe impl rm_devices::InitializedGroup for Group {
    type Subdevice = Registration;
    type Access = Access;
    fn lease(&self) -> &gpu::GpuLease {
        &self.lease
    }
    fn try_clone(&self) -> Result<Self, NvStatus> {
        let lease = self.lease.try_clone().map_err(|_| NvStatus(0x40))?;
        self.trace.borrow_mut().groups += 1;
        Ok(Self {
            lease,
            trace: self.trace.clone(),
        })
    }
    fn access(&self) -> Result<Access, NvStatus> {
        let operation = unsafe { self.lease.lock_register_io() }.map_err(|_| NvStatus(0x40))?;
        Ok(Access {
            _operation: operation,
            trace: self.trace.clone(),
        })
    }
}
struct Access {
    _operation: gpu::LockedGpuRegisters,
    trace: Rc<RefCell<Trace>>,
}
impl rm_devices::GroupAccess for Access {
    type Subdevice = Registration;
    fn api_lock_owned(&self) -> bool {
        true
    } // fixture models the separate RM API lock
    fn host_state(&mut self) -> Result<super::rm_device_controls::HostState, NvStatus> {
        Ok(super::rm_device_controls::HostState {
            kernel_bus_present: true,
            chipset_io_coherent: false,
            hostbridge_vendor: 0x10de,
            hostbridge_device: 0x803,
            br04_present: false,
        })
    }
    fn class_state(&mut self) -> Result<super::rm_device_controls::ClassState<'_>, NvStatus> {
        // Deliberately not the native capture's99-class list. Runtime producer
        // wiring remains mandatory; fixture tests only exact wire behavior.
        static ROWS: [super::rm_device_controls::ClassEntry; 4] = [
            super::rm_device_controls::ClassEntry {
                class: 0x80,
                engine: 1,
            },
            super::rm_device_controls::ClassEntry {
                class: 0x80,
                engine: 2,
            },
            super::rm_device_controls::ClassEntry {
                class: 0x2080,
                engine: 3,
            },
            super::rm_device_controls::ClassEntry {
                class: 0x90f1,
                engine: 4,
            },
        ];
        Ok(super::rm_device_controls::ClassState {
            rows: &ROWS,
            suppressed: &[0x2080],
        })
    }
    fn snapshot(&mut self) -> Result<rm_devices::Snapshot, NvStatus> {
        Ok(rm_devices::Snapshot {
            device_instance: 0,
            gpu_mask: 1,
            physical_index: 0,
            subdevice_instance: 0,
            runtime: RuntimeVariant::PfMonolithic,
            firmware_client: false,
            pending_recovery_96d: false,
            limit_fullchip_reset: true,
            fullchip_reset_917: false,
            share: ShareFacts {
                gpu_mask: 1,
                vaspace_class: Some(0x90f1),
                split_vas: false,
                virtualized: false,
                sriov: false,
                default_client_share: 0,
                pma_initialized: false,
                pma_client_tables: false,
            },
        })
    }
    fn accessible(&mut self) -> Result<bool, NvStatus> {
        Ok(!self.trace.borrow().deny_access)
    }
    fn allocation_allowed(&mut self, bit: u32) -> Result<bool, NvStatus> {
        self.trace.borrow_mut().actions.push(bit);
        Ok(true)
    }
    fn register_subdevice(
        &mut self,
        state: rm_devices::SubdeviceState,
    ) -> Result<Registration, NvStatus> {
        assert!(state.notification_actions.iter().all(|n| *n == 0));
        assert_eq!(state.notifier_memory_handle, 0);
        assert_eq!(state.semaphore_memory_handle, 0);
        assert!(!state.flag_6b2);
        self.trace.borrow_mut().registered += 1;
        Ok(Registration {
            state: Box::new(state),
            trace: self.trace.clone(),
            closed: false,
        })
    }
}
struct Registration {
    state: Box<rm_devices::SubdeviceState>,
    trace: Rc<RefCell<Trace>>,
    closed: bool,
}
impl rm_devices::SubdeviceRegistration for Registration {
    fn close(&mut self) -> Result<(), NvStatus> {
        let mut trace = self.trace.borrow_mut();
        if trace.fail_close {
            return Err(NvStatus(0x40));
        }
        assert!(!self.closed);
        self.closed = true;
        trace.closed += 1;
        assert_eq!(self.state.subdevice_instance, 0);
        Ok(())
    }
}
impl Drop for Registration {
    fn drop(&mut self) {
        assert!(self.closed);
    }
}
struct Registry {
    lease: gpu::GpuLease,
    trace: Rc<RefCell<Trace>>,
}
impl device_share::TokenValidation for Registry {
    fn validate_tokens(&mut self, _: u64, _: u64) -> NvStatus {
        panic!("self share requires no OS token comparison")
    }
}
impl ClientSecurityServices for Registry {
    fn context(&mut self) -> Result<device_share::ValidationContext, NvStatus> {
        panic!("self share requires no foreign client context")
    }
    fn lookup_identity(&mut self, _: u32) -> Result<device_share::ClientIdentity, NvStatus> {
        Err(NvStatus(0x23))
    }
}
impl rm_devices::RegistryOwner for Registry {
    type Group = Group;
    type Subdevice = Registration;
    fn acquire_device(&mut self, instance: u32) -> Result<Group, NvStatus> {
        if instance != 0 {
            return Err(NvStatus::INVALID_CLASS);
        }
        let lease = self.lease.try_clone().map_err(|_| NvStatus(0x40))?;
        self.trace.borrow_mut().groups += 1;
        Ok(Group {
            lease,
            trace: self.trace.clone(),
        })
    }
    fn acquire_subdevice(&mut self, _: &Group, instance: u32) -> Result<Group, NvStatus> {
        assert!(instance < 8);
        self.acquire_device(0)
    }
    fn caller_privilege(&mut self) -> Result<u32, NvStatus> {
        Ok(0)
    }
    fn release_vaspace(&mut self, _: u64) -> Result<(), NvStatus> {
        panic!("VA remains lazy/unallocated in this fixture")
    }
}
fn request(root: u32, parent: u32, class: u32) -> RmAlloc {
    RmAlloc {
        h_root: root,
        h_parent: parent,
        h_new: 0,
        class,
        params: 0,
        rights: 0,
        params_size: 0,
        flags: 0,
        status: 0,
    }
}
pub unsafe fn check(lease: &gpu::GpuLease) {
    unsafe {
        let trace = Rc::new(RefCell::new(Trace::default()));
        let registry = Registry {
            lease: lease.try_clone().unwrap(),
            trace: trace.clone(),
        };
        let mut rm = PerFileRm::<16, _>::with_backend(rm_devices::Devices::<_, 16>::new(registry));
        let mut root = request(0, 0, 0x41);
        assert_eq!(rm.allocate(&mut root, &mut []), NvStatus::OK);
        let root = root.h_new;
        let mut bytes = [0u8; 56];
        bytes[4..8].copy_from_slice(&root.to_le_bytes());
        bytes[48..52].copy_from_slice(&2u32.to_le_bytes());
        let mut device = request(root, root, 0x80);
        device.params = 1;
        device.params_size = 56;
        trace.borrow_mut().deny_access = true;
        assert_eq!(rm.allocate(&mut device, &mut bytes), NvStatus(0x1b));
        assert_eq!(rm.live_count(), 1);
        assert_eq!(trace.borrow().groups, 0);
        trace.borrow_mut().deny_access = false;
        device.h_new = 0;
        assert_eq!(rm.allocate(&mut device, &mut bytes), NvStatus::OK);
        let mut count = [0u8; 4];
        let mut control = RmControl {
            h_client: root,
            h_object: device.h_new,
            cmd: 0x800280,
            flags: 0,
            params: 1,
            params_size: 4,
            status: 0,
        };
        assert_eq!(rm.control(&mut control, &mut count), NvStatus::OK);
        assert_eq!(u32::from_le_bytes(count), 1);
        control.cmd = 0x801402;
        control.params_size = 3;
        let mut caps = [0xff; 3];
        assert_eq!(rm.control(&mut control, &mut caps), NvStatus::OK);
        assert_eq!(caps, [0, 0, 0x60]);
        control.cmd = 0x800292;
        control.params_size = 804;
        let mut classes = [0xa5; 804];
        assert_eq!(rm.control(&mut control, &mut classes), NvStatus::OK);
        assert_eq!(u32::from_le_bytes(classes[..4].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(classes[4..8].try_into().unwrap()), 0x80);
        assert_eq!(
            u32::from_le_bytes(classes[8..12].try_into().unwrap()),
            0x90f1
        );
        assert!(classes[12..].iter().all(|b| *b == 0xa5));
        let mut sub = request(root, device.h_new, 0x2080);
        assert_eq!(rm.allocate(&mut sub, &mut []), NvStatus::OK);
        assert_eq!(trace.borrow().groups, 2);
        assert_eq!(trace.borrow().registered, 1);
        assert_eq!(trace.borrow().actions, [2, 4]);
        let mut duplicate = request(root, device.h_new, 0x2080);
        assert_eq!(
            rm.allocate(&mut duplicate, &mut []),
            NvStatus::INSUFFICIENT_RESOURCES
        );
        assert_eq!(trace.borrow().groups, 2);
        trace.borrow_mut().fail_close = true;
        assert_eq!(rm.close(), Err(NvStatus(0x40)));
        assert_eq!(rm.live_count(), 3);
        assert_eq!(trace.borrow().groups, 2);
        assert_eq!(trace.borrow().closed, 0);
        trace.borrow_mut().fail_close = false;
        assert_eq!(
            rm.free(&mut RmFree {
                h_root: root,
                h_parent: 0,
                h_object: device.h_new,
                status: 0
            }),
            NvStatus::OK
        );
        assert_eq!(rm.live_count(), 1);
        assert_eq!(trace.borrow().groups, 0);
        assert_eq!(trace.borrow().closed, 1);
        rm.close().unwrap();
        drop(rm);
        assert_eq!(super::fixture_module_pins(), 1);
    }
}
