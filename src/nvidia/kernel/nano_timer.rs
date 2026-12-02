//! Owned Linux relative hrtimer or explicit closed580 jiffy timer with stable callback storage and retained GPU.
//! RM callback dispatch, event lists and StateLoad are separate required work.
use crate::gpu::GpuLease;
use core::{
    ffi::c_void,
    mem,
    ptr::{self, NonNull},
};

unsafe extern "C" {
    fn nv_rs_nano_payload_alloc(bytes: usize) -> *mut c_void;
    fn nv_rs_nano_payload_free(payload: *mut c_void);
    fn nv_rs_nano_create(
        callback: unsafe extern "C" fn(*mut c_void),
        payload: *mut c_void,
        out: *mut *mut c_void,
    ) -> i32;
    fn nv_rs_nano_create_jiffy(
        callback: unsafe extern "C" fn(*mut c_void),
        payload: *mut c_void,
        out: *mut *mut c_void,
    ) -> i32;
    fn nv_rs_nano_start(timer: *mut c_void, ns: u64) -> i32;
    fn nv_rs_nano_cancel(timer: *mut c_void, was_active: *mut u32) -> i32;
    fn nv_rs_nano_destroy(timer: *mut c_void) -> i32;
}
/// # Safety
/// fire executes in Linux hrtimer context: no sleeping, unwinding, callback
/// destruction or synchronous cancellation of itself. All accessed resources
/// must be owned for this registration's lifetime, including failed-close leaks.
/// Actual RM/GPU lookup, removal admission and IRQ-safe serialization must be
/// performed by the callback implementation. This trait supplies no default.
/// Deferred work must obtain its own data/GPU/module references: cancellation
/// joins this timer callback only, not work which it has queued elsewhere.
pub unsafe trait Callback: Sync + 'static {
    fn fire(&self);
}
struct Payload<C: Callback> {
    callback: C,
    gpu: GpuLease,
}
/// Ownership is returned even if allocation/registration could not complete.
pub struct CreateFailure<C> {
    pub error: i32,
    pub callback: C,
    pub gpu: GpuLease,
}
#[must_use = "synchronously close the timer before releasing its GPU/event owner"]
pub struct NanoTimer<C: Callback> {
    timer: Option<NonNull<c_void>>,
    payload: Option<NonNull<Payload<C>>>,
}
unsafe extern "C" fn fire<C: Callback>(raw: *mut c_void) {
    unsafe {
        // Only the Sync callback field is borrowed across CPUs. The task-local
        // GpuLease field is never accessed by this interrupt trampoline.
        let callback = ptr::addr_of!((*raw.cast::<Payload<C>>()).callback);
        (&*callback).fire();
    }
}
impl<C: Callback> NanoTimer<C> {
    /// # Safety
    /// Caller owns the actual GPU/timer event and process-context serialization.
    /// Callback lifetime/removal admission and actual RM dispatch satisfy Callback.
    /// This registration must be synchronously stopped before the enclosing GPU
    /// teardown removes its event references. All close/drop paths execute in
    /// active module context; on invalid-context Drop, the complete owner leaks.
    #[allow(clippy::result_large_err)] // returning ownership needs no allocation
    pub unsafe fn create(gpu: GpuLease, callback: C) -> Result<Self, CreateFailure<C>> {
        unsafe { Self::create_with(gpu, callback, nv_rs_nano_create) }
    }
    /// Closed580 uses timer_list: ns/1000 truncated to u32, then jiffies.
    /// # Safety
    /// All create callback/lifetime/context conditions apply. The selected OS
    /// profile, not GPU architecture or a guessed timer resolution, chooses this.
    #[allow(clippy::result_large_err)]
    pub unsafe fn create_jiffy(gpu: GpuLease, callback: C) -> Result<Self, CreateFailure<C>> {
        unsafe { Self::create_with(gpu, callback, nv_rs_nano_create_jiffy) }
    }
    #[allow(clippy::result_large_err)]
    unsafe fn create_with(
        gpu: GpuLease,
        callback: C,
        create: unsafe extern "C" fn(
            unsafe extern "C" fn(*mut c_void),
            *mut c_void,
            *mut *mut c_void,
        ) -> i32,
    ) -> Result<Self, CreateFailure<C>> {
        unsafe {
            if let Err(error) = gpu.identity() {
                return Err(CreateFailure {
                    error,
                    callback,
                    gpu,
                });
            }
            let raw = nv_rs_nano_payload_alloc(mem::size_of::<Payload<C>>());
            let Some(payload) = NonNull::new(raw.cast::<Payload<C>>()) else {
                return Err(CreateFailure {
                    error: -12,
                    callback,
                    gpu,
                });
            };
            // kmalloc's minimum alignment need not cover arbitrary generic C.
            if !(raw as usize).is_multiple_of(mem::align_of::<Payload<C>>()) {
                nv_rs_nano_payload_free(raw);
                return Err(CreateFailure {
                    error: -22,
                    callback,
                    gpu,
                });
            }
            ptr::write(payload.as_ptr(), Payload { callback, gpu });
            let mut timer = ptr::null_mut();
            let error = create(fire::<C>, raw, &mut timer);
            if error != 0 || timer.is_null() {
                let Payload { callback, gpu } = ptr::read(payload.as_ptr());
                nv_rs_nano_payload_free(raw);
                return Err(CreateFailure {
                    error: if error == 0 { -5 } else { error },
                    callback,
                    gpu,
                });
            }
            // Actual C success guarantees a non-NULL registration.
            Ok(Self {
                timer: NonNull::new(timer),
                payload: Some(payload),
            })
        }
    }
    pub fn callback(&self) -> Result<&C, i32> {
        let payload = self.payload.ok_or(-19)?;
        Ok(unsafe { &(*payload.as_ptr()).callback })
    }
    /// Raw Linux relative duration. The RM event wrapper's minimum1ns policy
    /// belongs to that wrapper, not this OS primitive. Restart replaces expiry.
    pub fn start_relative(&self, ns: u64) -> Result<(), i32> {
        let payload = self.payload.ok_or(-19)?;
        unsafe {
            (*payload.as_ptr()).gpu.identity()?;
        }
        let code = unsafe { nv_rs_nano_start(self.timer.ok_or(-19)?.as_ptr(), ns) };
        if code == 0 {
            Ok(())
        } else {
            Err(code)
        }
    }
    /// Join any executing callback. The returned boolean reports whether an
    /// armed timer was canceled, not whether earlier callbacks have executed.
    pub fn cancel(&mut self) -> Result<bool, i32> {
        let mut active = 0;
        let code = unsafe { nv_rs_nano_cancel(self.timer.ok_or(-19)?.as_ptr(), &mut active) };
        if code == 0 {
            Ok(active != 0)
        } else {
            Err(code)
        }
    }
    /// Failure retains registration, callback storage and GPU/module pin.
    pub fn close(&mut self) -> Result<(), i32> {
        let timer = self.timer.ok_or(-19)?;
        let code = unsafe { nv_rs_nano_destroy(timer.as_ptr()) };
        if code != 0 {
            return Err(code);
        }
        self.timer = None;
        let payload = self.payload.take().ok_or(-5)?;
        unsafe {
            // Destructor and C free finish before releasing the GPU/module pin.
            ptr::drop_in_place(ptr::addr_of_mut!((*payload.as_ptr()).callback));
            let gpu = ptr::read(ptr::addr_of!((*payload.as_ptr()).gpu));
            nv_rs_nano_payload_free(payload.as_ptr().cast());
            drop(gpu);
        }
        Ok(())
    }
}
impl<C: Callback> Drop for NanoTimer<C> {
    fn drop(&mut self) {
        if self.timer.is_some() {
            // NonNull fields have no automatic destructor: failure deliberately
            // retains both allocations and the GPU/module lease, never a borrow.
            let _ = self.close();
        }
    }
}
