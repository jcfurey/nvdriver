//! CPU-owned packed-firmware decode stage. Bytes remain untrusted until the
//! separate hardware authentication/bootstrap protocol has completed.
use core::{ffi::c_void, num::NonZeroUsize, ptr::NonNull};
use nv_rs_core::gpu::firmware_signature;
use nv_rs_core::gpu::firmware_unpack::{
    self, Decoded, Failure, Header, Kind, Limits, Role, Workspace,
};
unsafe extern "C" {
    fn nv_rs_clock_store_process_context() -> bool;
    fn nv_rs_clock_store_alloc(bytes: usize) -> *mut c_void;
    fn nv_rs_clock_store_free(buffer: *mut c_void) -> i32;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Context,
    Allocation,
    Bounds(Kind),
    Decode(Failure),
    Cleanup(i32),
    Signature(firmware_signature::Error),
    NotDecoded,
}
/// A failed creation retains any allocation whose release did not complete.
pub struct CreationFailure {
    pub error: Error,
    pub retained: Firmware,
}
pub struct Firmware {
    image: Option<NonNull<u8>>,
    workspace: Option<NonNull<Workspace>>,
    allocated: usize,
    decoded: usize,
    consumed: usize,
}
impl Firmware {
    const fn empty() -> Self {
        Self {
            image: None,
            workspace: None,
            allocated: 0,
            decoded: 0,
            consumed: 0,
        }
    }
    /// Storage must be the bounded payload selected by the actual GPU policy.
    /// This API neither selects that policy nor grants firmware authenticity.
    pub fn unpack(
        header: Header,
        role: Role,
        storage: &[u8],
        limits: Limits,
        max_allocation: NonZeroUsize,
    ) -> Result<Self, CreationFailure> {
        let mut owner = Self::empty();
        let result = owner.initialize(header, role, storage, limits, max_allocation);
        match result {
            Ok(()) => Ok(owner),
            Err(error) => {
                let _ = owner.close();
                Err(CreationFailure {
                    error,
                    retained: owner,
                })
            }
        }
    }
    fn initialize(
        &mut self,
        header: Header,
        role: Role,
        storage: &[u8],
        limits: Limits,
        max_allocation: NonZeroUsize,
    ) -> Result<(), Error> {
        if !unsafe { nv_rs_clock_store_process_context() } {
            return Err(Error::Context);
        }
        let bytes = header.allocation_size(role).map_err(Error::Bounds)?;
        if bytes > max_allocation.get()
            || bytes > isize::MAX as usize
            || header.decoded_size as usize > limits.max_output
        {
            return Err(Error::Bounds(Kind::OutputBounds));
        }
        self.image = NonNull::new(unsafe { nv_rs_clock_store_alloc(bytes) }.cast());
        if self.image.is_none() {
            return Err(Error::Allocation);
        }
        self.allocated = bytes;
        self.workspace = NonNull::new(
            unsafe { nv_rs_clock_store_alloc(core::mem::size_of::<Workspace>()) }.cast(),
        );
        let mut workspace = self.workspace.ok_or(Error::Allocation)?;
        if !(workspace.as_ptr() as usize).is_multiple_of(core::mem::align_of::<Workspace>()) {
            return Err(Error::Allocation);
        }
        // nv_rs_clock_store_alloc is our kvzalloc adapter. Workspace explicitly
        // permits an all-zero representation (integer/array fields only), so
        // its bytes are already initialized. Constructing a second large value
        // here introduces unsupported indirect memset calls under kernel flags.
        let output =
            unsafe { core::slice::from_raw_parts_mut(self.image.unwrap().as_ptr(), bytes) };
        let decoded: Decoded = firmware_unpack::unpack(
            header,
            storage,
            output,
            unsafe { workspace.as_mut() },
            limits,
        )
        .map_err(Error::Decode)?;
        self.decoded = decoded.bytes();
        self.consumed = decoded.input_consumed();
        // Scratch release is part of construction. Failure keeps the image and
        // scratch owned and never publishes decoded bytes through this API.
        let error = unsafe { nv_rs_clock_store_free(workspace.as_ptr().cast()) };
        if error != 0 {
            self.decoded = 0;
            return Err(Error::Cleanup(error));
        }
        self.workspace = None;
        Ok(())
    }
    pub fn bytes(&self) -> Option<&[u8]> {
        if self.decoded == 0 {
            return None;
        }
        Some(unsafe { core::slice::from_raw_parts(self.image?.as_ptr(), self.decoded) })
    }
    /// Actual fuse/version facts must be supplied by the boot owner. This
    /// mutation still confers no authentication or hardware readiness.
    pub fn apply_signature(
        &mut self,
        production: &[u8],
        debug: &[u8],
        policy: firmware_signature::Policy,
    ) -> Result<firmware_signature::Applied, Error> {
        if self.decoded == 0 || self.workspace.is_some() {
            return Err(Error::NotDecoded);
        }
        let image = unsafe {
            core::slice::from_raw_parts_mut(
                self.image.ok_or(Error::NotDecoded)?.as_ptr(),
                self.decoded,
            )
        };
        firmware_signature::apply(image, production, debug, policy).map_err(Error::Signature)
    }
    /// Original HS-image packaging requires real framebuffer memory. No SYS
    /// DMA fallback is supplied. Failed backing/mapping ownership is retained.
    pub fn package<B: nv_rs_core::gpu::acr_image::VramIo>(
        &self,
        io: &mut B,
    ) -> Result<nv_rs_core::gpu::acr_image::Image<B>, nv_rs_core::gpu::acr_image::Failure<B>> {
        let bytes = self.bytes().unwrap_or(&[]);
        let padded = if let Some(pointer) = self.image {
            unsafe { core::slice::from_raw_parts(pointer.as_ptr(), self.allocated) }
        } else {
            &[]
        };
        nv_rs_core::gpu::acr_image::Image::prepare(io, bytes.len() as u32, padded)
    }
    pub fn allocation_bytes(&self) -> usize {
        self.allocated
    }
    pub fn input_consumed(&self) -> usize {
        self.consumed
    }
    pub fn close(&mut self) -> Result<(), Error> {
        if !unsafe { nv_rs_clock_store_process_context() } {
            return Err(Error::Context);
        }
        self.decoded = 0;
        self.consumed = 0;
        if let Some(pointer) = self.workspace {
            let error = unsafe { nv_rs_clock_store_free(pointer.as_ptr().cast()) };
            if error != 0 {
                return Err(Error::Cleanup(error));
            }
            self.workspace = None;
        }
        if let Some(pointer) = self.image {
            let error = unsafe { nv_rs_clock_store_free(pointer.as_ptr().cast()) };
            if error != 0 {
                return Err(Error::Cleanup(error));
            }
            self.image = None;
            self.allocated = 0;
        }
        Ok(())
    }
}
impl Drop for Firmware {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
