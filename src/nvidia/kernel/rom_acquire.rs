//! Actual supplied-image source acquisition with retained GPU/CPU ownership.
use crate::{gpu::GpuLease, rom::OwnedCandidate, rom_cache::LinuxRomStorage};
use core::ffi::c_void;
use nv_rs_abi::NvStatus;
unsafe extern "C" {
    fn nv_rs_rom_acpi_read(
        pci: *mut c_void,
        offset: u32,
        bytes: u32,
        destination: *mut c_void,
        status: *mut u32,
    ) -> i32;
}
struct Acpi<'a> {
    gpu: &'a GpuLease,
    pci: *mut c_void,
}
impl nv_rs_core::gpu::rom_acpi::Read for Acpi<'_> {
    fn read(&mut self, offset: u32, destination: &mut [u8]) -> Result<NvStatus, NvStatus> {
        self.gpu.identity().map_err(|_| NvStatus(0xffff))?;
        let mut status = 0xffff;
        let error = unsafe {
            nv_rs_rom_acpi_read(
                self.pci,
                offset,
                destination.len().try_into().map_err(|_| NvStatus(0x1f))?,
                destination.as_mut_ptr().cast(),
                &mut status,
            )
        };
        if error != 0 {
            return Err(NvStatus(0xffff));
        }
        Ok(NvStatus(status))
    }
}
use nv_rs_core::gpu::{
    registers::RegisterIo, rom_acquire, rom_dcb_factory::Gv100PfFactory, rom_source, RuntimeVariant,
};
#[must_use = "retain the candidate and owning GPU while resolving the reported next source"]
pub struct Attempt {
    // Temporary storage must drop before its module-owning GPU token.
    core: rom_acquire::Attempt<LinuxRomStorage>,
    gpu: GpuLease,
    runtime: RuntimeVariant,
}
#[must_use = "a selected source still requires complete tail/cache/FW construction"]
pub struct Candidate {
    temporary: rom_acquire::Temporary<LinuxRomStorage>,
    gpu: GpuLease,
}
/// Existing supplied-source API name remains a compatible alias.
pub type SuppliedCandidate = Candidate;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unavailable(i32),
    Factory(NvStatus),
    Removed(i32),
    Stage(rom_acquire::Error),
}
pub struct Failure {
    pub error: Error,
    pub owner: Option<Attempt>,
}
impl Attempt {
    /// # Safety
    /// Sourcepolicy/PMU presence/existing-image facts, runtime and metadata are
    /// from this GPU's actual serialized owning source factory. Display's
    /// object/child/interface route is owned and synchronized through this call.
    /// The supplied bytes are the actual constructor input (not a later source
    /// substituted ahead of registry/platform priority). No winner is inferred
    /// from a raw snapshot. Full tail and consumers remain separate obligations.
    #[allow(clippy::too_many_arguments, clippy::result_large_err)]
    pub unsafe fn supplied<const N: usize, D: RegisterIo>(
        owner: &GpuLease,
        runtime: RuntimeVariant,
        policy: rom_acquire::Policy,
        state: &mut rom_acquire::State<N>,
        provided: Option<&[u8]>,
        display: Option<rom_source::Display<'_, D>>,
    ) -> Result<Self, Failure> {
        unsafe {
            let gpu = owner.try_clone().map_err(|error| Failure {
                error: Error::Unavailable(error),
                owner: None,
            })?;
            let mut boot = gpu.lock_register_io().map_err(|error| Failure {
                error: Error::Unavailable(error),
                owner: None,
            })?;
            let (architecture, implementation) = gpu.identity().map_err(|error| Failure {
                error: Error::Unavailable(error),
                owner: None,
            })?;
            let binding = rom_source::Selection::select(architecture, implementation, runtime)
                .map_err(|status| Failure {
                    error: Error::Factory(status),
                    owner: None,
                })?;
            let factory = Gv100PfFactory::select(architecture, implementation, runtime).map_err(
                |status| Failure {
                    error: Error::Factory(status),
                    owner: None,
                },
            )?;
            let core = rom_acquire::supplied(
                binding,
                factory,
                policy,
                state,
                provided,
                LinuxRomStorage,
                &mut boot,
                display,
            );
            let available = gpu.identity();
            drop(boot);
            let attempt = Self { core, gpu, runtime };
            if let Err(error) = available {
                return Err(Failure {
                    error: Error::Removed(error),
                    owner: Some(attempt),
                });
            }
            Ok(attempt)
        }
    }
    pub fn decision(&self) -> rom_acquire::Decision {
        self.core.decision()
    }
    pub fn observed(&self) -> rom_acquire::Observed {
        self.core.observed()
    }
    pub fn temporary_bytes(&self) -> Result<Option<&[u8]>, i32> {
        self.gpu.identity()?;
        Ok(self.core.temporary().and_then(|t| t.bytes()))
    }
    /// # Safety
    /// state is this attempt's actual retained constructor state; cache is the
    /// serialized live global image owner, retained through the entire copy.
    /// owner_key is this GPU's actual+d70 identifier, never an untrusted handle.
    pub unsafe fn resume_cache<const N: usize>(
        &mut self,
        state: &mut rom_acquire::State<N>,
        cache: &nv_rs_core::gpu::rom_cache::Cache<LinuxRomStorage>,
        owner_key: u64,
    ) -> Result<rom_acquire::Decision, Error> {
        unsafe {
            let _operation = self.gpu.lock_register_io().map_err(Error::Unavailable)?;
            let result = self
                .core
                .resume_cache(state, cache, owner_key)
                .map_err(Error::Stage)?;
            self.gpu.identity().map_err(Error::Removed)?;
            Ok(result)
        }
    }
    /// # Safety
    /// The actual same-GPU source factory owns GPIO20f0 selected006045/057325,
    /// VBIOS168=060195 and KernelBif1e90 selected005901/039154. gpu921 is the
    /// actual bypass byte; these facts cannot be inferred from boot identity.
    /// State is this attempt's retained constructor state. Physical byte tails
    /// and ranges beyond the recovered512KiB aperture remain unsupported.
    pub unsafe fn resume_prom<const N: usize>(
        &mut self,
        state: &mut rom_acquire::State<N>,
        gpu921: bool,
    ) -> Result<rom_acquire::Decision, Error> {
        unsafe {
            // Reject wrong source priority before taking an operation or reading.
            if self.core.decision() != rom_acquire::Decision::Need(rom_acquire::Next::Prom) {
                return Err(Error::Stage(rom_acquire::Error::InvalidContinuation));
            }
            let mut io = self.gpu.lock_register_io().map_err(Error::Unavailable)?;
            let (architecture, implementation) = self.gpu.identity().map_err(Error::Unavailable)?;
            let selection = nv_rs_core::gpu::rom::PromSelection::select(
                architecture,
                implementation,
                self.runtime,
            )
            .map_err(Error::Factory)?;
            let result = self
                .core
                .resume_prom(state, selection, gpu921, &mut io)
                .map_err(Error::Stage)?;
            self.gpu.identity().map_err(Error::Removed)?;
            Ok(result)
        }
    }
    /// # Safety
    /// State/timeout session and services belong to this GPU's actual source
    /// factory and GPU1e08 defaults; PCI is its owned Linux lease. ACPI handle
    /// follows the device lifetime under this operation guard. No registry key
    /// or boot identity supplies the unresolved source/runtime policy facts.
    pub unsafe fn resume_acpi<const N: usize, T: nv_rs_core::gpu::timeout::Io>(
        &mut self,
        pci: *mut c_void,
        state: &mut rom_acquire::State<N>,
        session: &mut nv_rs_core::gpu::timeout::Session,
        time: &mut T,
    ) -> Result<rom_acquire::Decision, Error> {
        unsafe {
            if !matches!(
                self.core.decision(),
                rom_acquire::Decision::Need(rom_acquire::Next::Acpi { .. })
            ) {
                return Err(Error::Stage(rom_acquire::Error::InvalidContinuation));
            }
            if !self.gpu.matches_pci(pci) {
                return Err(Error::Unavailable(-18));
            }
            let _operation = self.gpu.lock_register_io().map_err(Error::Unavailable)?;
            let mut reader = Acpi {
                gpu: &self.gpu,
                pci,
            };
            let result = self
                .core
                .resume_acpi(state, &mut reader, session, time)
                .map_err(Error::Stage)?;
            self.gpu.identity().map_err(Error::Removed)?;
            Ok(result)
        }
    }
    #[allow(clippy::result_large_err)] // caller must retain the entire failed source owner
    pub fn into_selected(self) -> Result<Candidate, Self> {
        let Self { core, gpu, runtime } = self;
        match core.into_selected() {
            Ok(selected) => Ok(Candidate {
                temporary: selected.into_temporary(),
                gpu,
            }),
            Err(core) => Err(Self { core, gpu, runtime }),
        }
    }
}
impl Candidate {
    pub fn bytes(&self) -> Result<&[u8], i32> {
        self.gpu.identity()?;
        self.temporary.bytes().ok_or(-5)
    }
    pub fn capacity(&self) -> usize {
        self.temporary.capacity()
    }
    pub const fn source_id(&self) -> u8 {
        self.temporary.source_id()
    }
}
unsafe impl OwnedCandidate for Candidate {
    fn clone_lifetime(&self) -> Result<GpuLease, i32> {
        self.gpu.try_clone()
    }
    fn bytes(&self) -> Result<&[u8], i32> {
        self.bytes()
    }
    fn with_tail_candidate<T>(
        &mut self,
        apply: impl FnOnce(&mut [u8], &mut usize) -> T,
    ) -> Result<T, i32> {
        self.gpu.identity()?;
        self.temporary.with_backing(apply).ok_or(-5)
    }
}

// Retained source storage/GPU ownership must not be discarded to shrink errors.
const _: () = assert!(core::mem::size_of::<Failure>() <= 256);
