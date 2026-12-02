#![allow(dead_code)]
#[path = "../../src/nvidia/kernel/clock_store.rs"]
mod clock_store;
#[path = "../../src/nvidia/kernel/dma.rs"]
mod dma;
#[path = "../../src/nvidia/kernel/gpu.rs"]
mod gpu;
use clock_store::{Capacity, ClockStore, InitialRegion, Providers};
use core::{
    ffi::c_void,
    mem::MaybeUninit,
    num::{NonZeroU32, NonZeroU64},
    sync::atomic::{AtomicU32, Ordering},
};
use nv_rs_abi::NvStatus;
use nv_rs_core::gpu::{
    clock_factory::RegistryValue,
    clock_inputs::ObjectOwner,
    clock_level_memory::{Memory, Role},
    clock_registry::Arguments,
    gv100::power::FusePolicy,
};
unsafe extern "C" {
    fn fixture_pci_create() -> *mut c_void;
    fn fixture_pci_close(pci: *mut c_void) -> i32;
    fn fixture_module_pins() -> u32;
    fn fixture_clock_reads() -> u32;
    fn fixture_clock_allocations() -> usize;
    fn fixture_clock_process(allowed: bool);
    fn fixture_clock_fail_after(count: u32);
    fn fixture_clock_reset(strap: u32);
}
static LOCKED: AtomicU32 = AtomicU32::new(0);
static DESTROYED: AtomicU32 = AtomicU32::new(0);
static PROVIDERS_DROPPED: AtomicU32 = AtomicU32::new(0);
struct Owner {
    gpu: *mut MaybeUninit<gpu::KernelGpu>,
    pci: *mut c_void,
}
unsafe extern "C" fn destroy(raw: *mut c_void) {
    unsafe {
        let owner = Box::from_raw(raw.cast::<Owner>());
        assert_eq!(LOCKED.load(Ordering::SeqCst), 0);
        assert_eq!(fixture_pci_close(owner.pci), 0);
        drop(Box::from_raw(owner.gpu));
        DESTROYED.fetch_add(1, Ordering::SeqCst);
    }
}
unsafe extern "C" fn retry(_: *mut c_void) {
    panic!("unexpected retry")
}
unsafe extern "C" fn lock(_: *mut c_void) -> i32 {
    assert_eq!(LOCKED.swap(1, Ordering::SeqCst), 0);
    0
}
unsafe extern "C" fn unlock(_: *mut c_void) {
    assert_eq!(LOCKED.swap(0, Ordering::SeqCst), 1);
}
unsafe fn prepare() -> (*mut gpu::KernelGpu, gpu::GpuLease, *mut c_void) {
    unsafe {
        let pci = fixture_pci_create();
        let storage = Box::into_raw(Box::new(MaybeUninit::<gpu::KernelGpu>::uninit()));
        let owner = Box::into_raw(Box::new(Owner { gpu: storage, pci }));
        let info = gpu::ProbeInfo {
            vendor: 0x10de,
            device: 0x1db5,
            subvendor: 0x10de,
            subdevice: 0,
            boot0: 0x140000a1,
            boot1: 0,
            boot42: 0x14000000,
        };
        assert_eq!(
            gpu::nv_rs_gpu_prepare_owned(
                pci,
                &info,
                storage.cast(),
                owner.cast(),
                Some(destroy),
                Some(retry),
                Some(lock),
                Some(unlock)
            ),
            0
        );
        (
            storage.cast(),
            gpu::GpuLease::acquire_pinned(storage.cast()).unwrap(),
            pci,
        )
    }
}
const GPU: u64 = 0x24000000;
const CLOCK: u64 = GPU + 0x10000;
const MEMORY: u64 = GPU + 0x20000;
const DISPLAY: u64 = GPU + 0x30000;
const POOL: u64 = GPU + 0x40000;
const TABLE: u64 = GPU + 0x80000;
const RESOURCE: u64 = GPU + 0x90000;
const FUSE: u64 = GPU + 0xa0000;
const BUS: u64 = GPU + 0xb0000;
struct Facts {
    pci: *mut c_void,
    seed: u32,
    mask: u32,
    registry_failure: bool,
    query_failure: bool,
    missing: bool,
}
impl Facts {
    fn check(&self) {
        assert_eq!(LOCKED.load(Ordering::SeqCst), 1);
        assert!(unsafe { fixture_module_pins() } > 0);
    }
}
unsafe impl Providers for Facts {
    fn owner_key(&self) -> NonZeroU32 {
        NonZeroU32::new(1).unwrap()
    }
    fn matches_gpu(&self, gpu: &gpu::GpuLease) -> bool {
        gpu.matches_pci(self.pci)
    }
    fn fuse_query_118(
        &mut self,
        _memory: &mut Memory<'_, '_>,
        _registers: &mut gpu::LockedGpuRegisters,
        _gpu: u64,
        fuse: ObjectOwner,
        method: u64,
        key: u32,
    ) -> Result<FusePolicy, NvStatus> {
        self.check();
        assert_eq!(
            (fuse.identity.get(), method, key),
            (FUSE, 0x06700760, 0xff000035)
        );
        if self.missing {
            return Err(NvStatus::NOT_SUPPORTED);
        }
        Ok(if self.query_failure {
            FusePolicy::ProviderFailure(NvStatus(0x51))
        } else {
            FusePolicy::Value(0)
        })
    }
    fn memory_engine_mask_8c0(
        &mut self,
        _memory: &mut Memory<'_, '_>,
        _registers: &mut gpu::LockedGpuRegisters,
        _gpu: u64,
        memory: ObjectOwner,
        method: u64,
    ) -> Result<u64, NvStatus> {
        self.check();
        assert_eq!((memory.identity.get(), method), (MEMORY, 0x06770000));
        Ok(1_u64 << (self.seed % 64))
    }
    fn rm_clk2_enable(
        &mut self,
        _memory: &mut Memory<'_, '_>,
        _gpu: u64,
    ) -> Result<RegistryValue, NvStatus> {
        self.check();
        Ok(if self.registry_failure {
            RegistryValue::ProviderFailure(NvStatus(0x51))
        } else {
            RegistryValue::Value(self.mask)
        })
    }
    fn log_047868(&mut self, _memory: &mut Memory<'_, '_>, _args: &[u64]) -> Result<(), NvStatus> {
        self.check();
        Ok(())
    }
    fn log_047869(&mut self, _memory: &mut Memory<'_, '_>, _args: &[u64]) -> Result<(), NvStatus> {
        self.check();
        Ok(())
    }
    fn diagnostic_046745(
        &mut self,
        _memory: &mut Memory<'_, '_>,
        _site: u32,
    ) -> Result<(), NvStatus> {
        self.check();
        Ok(())
    }
    fn diagnostic_046747(
        &mut self,
        _memory: &mut Memory<'_, '_>,
        _status: NvStatus,
        _site: u32,
    ) -> Result<(), NvStatus> {
        self.check();
        Ok(())
    }
    fn clock_assert_020158(&mut self, _memory: &mut Memory<'_, '_>) -> Result<(), NvStatus> {
        self.check();
        Ok(())
    }
}
impl Drop for Facts {
    fn drop(&mut self) {
        assert_eq!(LOCKED.load(Ordering::SeqCst), 0);
        assert!(unsafe { fixture_module_pins() } > 0);
        PROVIDERS_DROPPED.fetch_add(1, Ordering::SeqCst);
    }
}
struct RegistryVector {
    word: u32,
    mask: u32,
    display: u32,
    protected: u64,
    seed: u32,
    pattern: u8,
    registry_failure: bool,
    query_failure: bool,
    hashes: [u64; 2],
}
include!("../../src/nvidia/src/gpu/clock_registry_original_vectors.rs");
fn args() -> Arguments {
    Arguments {
        gpu: NonZeroU64::new(GPU).unwrap(),
        clock: NonZeroU64::new(CLOCK).unwrap(),
        resource_walk_limit: NonZeroU32::new(4).unwrap(),
        callback_step_limit: NonZeroU32::new(100000).unwrap(),
    }
}
fn capacity() -> Capacity {
    Capacity {
        objects: NonZeroU32::new(1100).unwrap(),
        nodes: NonZeroU32::new(300).unwrap(),
        frames: NonZeroU32::new(64).unwrap(),
    }
}
fn inputs(vector: &RegistryVector) -> Vec<(u64, Role, bool, Vec<u8>)> {
    let mut all = vec![0_u8; 0xc0000];
    let mut put = |address: u64, width: usize, value: u64| {
        let offset = (address - GPU) as usize;
        all[offset..offset + width].copy_from_slice(&value.to_le_bytes()[..width]);
    };
    for (address, value) in [
        (GPU + 0x1ec0, MEMORY),
        (GPU + 0x1f70, if vector.display == 0 { 0 } else { DISPLAY }),
        (GPU + 0x1e78, FUSE),
        (GPU + 0x1f78, BUS),
        (CLOCK + 0x1300, 64000),
        (CLOCK + 0x140, 0x0637c590),
        (CLOCK + 0x218, 0x06346b00),
        (CLOCK + 0x1498, vector.protected),
        (CLOCK + 0x14a0, 0x12345678),
        (MEMORY + 0x8c0, 0x06770000),
        (CLOCK + 0x800, RESOURCE),
        (RESOURCE, 0x200),
        (RESOURCE + 8, POOL),
        (FUSE + 0x118, 0x06700760),
        (BUS + 0x664, 6),
    ] {
        put(address, 8, value);
    }
    put(MEMORY + 0x4384, 4, u64::from(vector.word));
    put(DISPLAY + 0x190a, 1, u64::from(vector.display == 2));
    for index in 0..18 {
        put(CLOCK + 0x810 + index * 8, 8, TABLE);
    }
    let begin = (POOL - GPU) as usize;
    all[begin..begin + 0x2a491].fill(vector.pattern);
    for level in 0..8 {
        all[begin + 0x5b58 + level * 0x5370..begin + 0x5b58 + level * 0x5370 + 37 * 8].fill(0);
    }
    let specs = [
        (GPU, 0x10000, Role::Gpu, false),
        (CLOCK, 0x10000, Role::ClockManager, true),
        (MEMORY, 0x10000, Role::MemorySystem, false),
        (DISPLAY, 0x10000, Role::Display, false),
        (POOL, 0x40000, Role::Pool, true),
        (TABLE, 0x10000, Role::Table, false),
        (RESOURCE, 0x10000, Role::Other, false),
        (FUSE, 0x10000, Role::Other, false),
        (BUS, 0x10000, Role::Other, true),
    ];
    specs
        .into_iter()
        .map(|(address, length, role, writable)| {
            let offset = (address - GPU) as usize;
            (
                address,
                role,
                writable,
                all[offset..offset + length].to_vec(),
            )
        })
        .collect()
}
#[allow(clippy::result_large_err)] // propagate actual partial-owner failure without allocating
unsafe fn adopt(
    lease: gpu::GpuLease,
    pci: *mut c_void,
    vector: &RegistryVector,
    missing: bool,
) -> Result<ClockStore<Facts>, clock_store::CreationFailure<Facts>> {
    unsafe {
        use nv_rs_core::gpu::clock_assemble as typed;
        let mut backing = inputs(vector);
        for (address, role, writable, bytes) in &mut backing {
            *role = match *address {
                GPU => Role::GpuClockFacts,
                CLOCK => Role::ClockManagerFacts,
                MEMORY => Role::MemorySystemClockFacts,
                DISPLAY => Role::DisplayClockFacts,
                FUSE => Role::FuseClockFacts,
                BUS => Role::BusClockFacts,
                _ => continue,
            };
            *writable = true;
            // No captured RM heap bytes: all required fields are encoded from the
            // typed independently supplied Rust facts below. Padding is unavailable.
            bytes.fill(0xa7);
        }
        let object = |address| ObjectOwner {
            gpu: NonZeroU32::new(1).unwrap(),
            identity: NonZeroU64::new(address).unwrap(),
        };
        let facts = typed::Inputs {
            gpu: typed::Gpu {
                object: object(GPU),
                memory: object(MEMORY),
                fuse: object(FUSE),
                bus: object(BUS),
                display: (vector.display != 0).then(|| object(DISPLAY)),
                notification_owner_2068: 0,
                skip_1078_921: false,
            },
            clock: typed::Clock {
                object: object(CLOCK),
                resource_head: NonZeroU64::new(RESOURCE).unwrap(),
                tables: [Some(object(TABLE)); 18],
                pll_settle_time: NonZeroU32::new(64000).unwrap(),
                protected_slots_1498: vector.protected,
                diagnostic_field_14a0: 0x12345678,
                mode_7e0: false,
                field_7d3: 0,
                flags_1070: 0,
            },
            memory: typed::MemorySystem {
                object: object(MEMORY),
                engine_mask_method: NonZeroU64::new(0x06770000).unwrap(),
                kind_4384: vector.word,
            },
            fuse: typed::Fuse {
                object: object(FUSE),
                query_118_method: NonZeroU64::new(0x06700760).unwrap(),
            },
            bus: typed::Bus {
                object: object(BUS),
                count_664: 6,
            },
            display: (vector.display != 0).then(|| typed::Display {
                object: object(DISPLAY),
                field_190a: vector.display == 2,
            }),
        };
        let regions: Vec<_> = backing
            .iter()
            .map(|(address, role, writable, bytes)| InitialRegion {
                address: NonZeroU64::new(*address).unwrap(),
                role: *role,
                writable: *writable,
                bytes,
            })
            .collect();
        ClockStore::adopt_typed(
            lease,
            Facts {
                pci,
                seed: vector.seed,
                mask: vector.mask,
                registry_failure: vector.registry_failure,
                query_failure: vector.query_failure,
                missing,
            },
            &regions,
            capacity(),
            args(),
            &facts,
        )
    }
}
#[test]
fn kernel_clock_owned_storage_real_gpu_leases_operation_guards_resume_failures_and_cleanup() {
    unsafe {
        let vector = &REGISTRY_VECTORS[18];
        fixture_clock_reset(vector.seed.wrapping_mul(0x9e3779b9));
        let (raw, lease, pci) = prepare();
        let mut store = adopt(lease, pci, vector, false).unwrap_or_else(|_| panic!("adopt"));
        assert_eq!(
            store.inspect(|memory| memory.load(GPU + 0x100, 32)),
            Err(clock_store::Error::Binding(NvStatus::NOT_SUPPORTED))
        );
        assert_eq!(
            store.inspect(|memory| memory.load(MEMORY + 0x200, 32)),
            Err(clock_store::Error::Binding(NvStatus::NOT_SUPPORTED))
        );
        assert_eq!(
            store.inspect(|memory| memory.load(FUSE + 0x100, 64)),
            Err(clock_store::Error::Binding(NvStatus::NOT_SUPPORTED))
        );
        assert!(fixture_clock_allocations() > 0);
        assert_eq!(fixture_module_pins(), 1);
        store.initialize().unwrap();
        let first = store
            .inspect(|memory| {
                let mut hash = 14695981039346656037_u64;
                for offset in 0..0x2a491 {
                    let byte = memory.load(POOL + offset, 8)?;
                    hash = (hash ^ byte).wrapping_mul(1099511628211);
                }
                Ok(hash)
            })
            .unwrap();
        assert_eq!(first, vector.hashes[0]);
        assert_eq!(fixture_clock_reads(), 1);
        assert_eq!(LOCKED.load(Ordering::SeqCst), 0);
        store.initialize().unwrap();
        store.reset().unwrap();
        assert_eq!(fixture_clock_reads(), 1);
        assert_eq!(store.failed(), None);
        assert!(!(*raw).hardware_ready());
        fixture_clock_process(false);
        assert_eq!(store.close(), Err(-11));
        assert_eq!(fixture_module_pins(), 1);
        fixture_clock_process(true);
        gpu::nv_rs_gpu_mark_removed(raw);
        gpu::nv_rs_gpu_release_driver(raw);
        let reads = fixture_clock_reads();
        assert_eq!(store.initialize(), Err(clock_store::Error::Transport(-19)));
        assert_eq!(fixture_clock_reads(), reads);
        assert_eq!(DESTROYED.load(Ordering::SeqCst), 0);
        store.close().unwrap();
        assert_eq!(fixture_clock_allocations(), 0);
        assert_eq!(fixture_module_pins(), 0);
        assert_eq!(DESTROYED.load(Ordering::SeqCst), 1);
        // All retained original parent cases also pass through typed encoding
        // and the production kernel owner. Input padding is A7 and unavailable.
        for vector in REGISTRY_VECTORS {
            fixture_clock_reset(vector.seed.wrapping_mul(0x9e3779b9));
            let (raw, lease, pci) = prepare();
            let mut store =
                adopt(lease, pci, vector, false).unwrap_or_else(|_| panic!("typed adopt"));
            store.initialize().unwrap();
            let hash = store
                .inspect(|memory| {
                    let mut hash = 14695981039346656037_u64;
                    for offset in 0..0x2a491 {
                        hash = (hash ^ memory.load(POOL + offset, 8)?).wrapping_mul(1099511628211);
                    }
                    Ok(hash)
                })
                .unwrap();
            assert_eq!(hash, vector.hashes[0]);
            store.reset().unwrap();
            assert_eq!(fixture_clock_reads(), 1);
            store.close().unwrap();
            gpu::nv_rs_gpu_mark_removed(raw);
            gpu::nv_rs_gpu_release_driver(raw);
            assert_eq!(fixture_clock_allocations(), 0);
            assert_eq!(fixture_module_pins(), 0);
        }
        // Every partial CPU allocation is still owned by the returned failure and
        // releases before the GPU/module pin; no callback/input borrow escapes.
        for allocation in 1..=18 {
            let (raw, lease, pci) = prepare();
            fixture_clock_fail_after(allocation);
            let failure = adopt(lease, pci, vector, false)
                .err()
                .expect("allocation failure");
            assert_eq!(failure.error, -12);
            drop(failure);
            fixture_clock_fail_after(0);
            assert_eq!(fixture_clock_allocations(), 0);
            assert_eq!(fixture_module_pins(), 0);
            gpu::nv_rs_gpu_mark_removed(raw);
            gpu::nv_rs_gpu_release_driver(raw);
        }
        let (raw, lease, pci) = prepare();
        fixture_clock_reset(0);
        let mut store = adopt(lease, pci, vector, true).unwrap_or_else(|_| panic!("adopt"));
        assert!(store.initialize().is_err());
        assert_eq!(
            store.inspect(|memory| memory.load(CLOCK + 0x8a0, 64)),
            Ok(0)
        );
        let reads = fixture_clock_reads();
        assert!(store.initialize().is_err());
        assert_eq!(fixture_clock_reads(), reads);
        store.close().unwrap();
        gpu::nv_rs_gpu_mark_removed(raw);
        gpu::nv_rs_gpu_release_driver(raw);
        assert_eq!(fixture_clock_allocations(), 0);
        assert_eq!(fixture_module_pins(), 0);
        assert_eq!(
            PROVIDERS_DROPPED.load(Ordering::SeqCst),
            20 + REGISTRY_VECTORS.len() as u32
        );
        assert_eq!(
            DESTROYED.load(Ordering::SeqCst),
            20 + REGISTRY_VECTORS.len() as u32
        );
    }
}
