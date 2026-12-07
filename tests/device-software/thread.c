#define nv_rs_gpu_module_get thread_only_module_get
#define nv_rs_gpu_module_put thread_only_module_put
#define nv_rs_is_runtime_kthread thread_only_is_runtime_kthread
#include "../thread-state/ffi.c"
