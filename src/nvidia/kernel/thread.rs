//! Linux current-context snapshot for original RM lookup. CPU is captured while
//! preemption is disabled. This does not acquire a task or own an RM node.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Context {
    pub thread_id: u64,
    pub cpu: u32,
    pub in_interrupt: u32,
}
unsafe extern "C" {
    fn nv_rs_thread_current(context: *mut Context) -> i32;
}
pub fn current() -> Result<Context, i32> {
    let mut result = Context::default();
    match unsafe { nv_rs_thread_current(&mut result) } {
        0 => Ok(result),
        errno => Err(errno),
    }
}
const _: () = assert!(core::mem::size_of::<Context>() == 16);
