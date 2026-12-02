//! Exact Linux580 OS_TIMER services. This does not provide RM thread deadlines
//! or GPU timer access, and therefore does not itself implement timeout::Io.
unsafe extern "C" {
    fn nv_rs_clock_monotonic_ns() -> u64;
    fn nv_rs_clock_tick_resolution_ns() -> u64;
    fn nv_rs_clock_system_time(seconds: *mut u32, microseconds: *mut u32);
}
pub struct LinuxClock;
impl LinuxClock {
    pub fn system_time(&mut self) -> nv_rs_core::gpu::timer::init::SystemTime {
        let mut result = nv_rs_core::gpu::timer::init::SystemTime {
            seconds: 0,
            microseconds: 0,
        };
        unsafe { nv_rs_clock_system_time(&mut result.seconds, &mut result.microseconds) };
        result
    }
    pub fn monotonic_ns(&mut self) -> u64 {
        unsafe { nv_rs_clock_monotonic_ns() }
    }
    pub fn tick_resolution_ns(&mut self) -> u64 {
        unsafe { nv_rs_clock_tick_resolution_ns() }
    }
}
