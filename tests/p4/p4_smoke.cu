// Pascal (sm_61) CUDA smoke test for the Tesla P4 under nvdriver.
// Static cudart -> talks to whatever libcuda.so.1 the guest finds on host /usr.
// Prints machine-greppable lines so the serial log is the evidence.
#include <cuda_runtime.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

#define CK(x) do { cudaError_t e = (x); if (e != cudaSuccess) { \
    printf("SMOKE: FAIL %s -> %s (%d) at line %d\n", #x, cudaGetErrorString(e), (int)e, __LINE__); \
    return 1; } } while (0)

__global__ void vadd(const float *a, const float *b, float *c, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) c[i] = a[i] + b[i];
}

__global__ void sgemm(const float *A, const float *B, float *C, int n) {
    int row = blockIdx.y * blockDim.y + threadIdx.y;
    int col = blockIdx.x * blockDim.x + threadIdx.x;
    if (row < n && col < n) {
        float acc = 0.f;
        for (int k = 0; k < n; ++k) acc += A[row * n + k] * B[k * n + col];
        C[row * n + col] = acc;
    }
}

int main(void) {
    int nDev = 0;
    CK(cudaGetDeviceCount(&nDev));
    printf("SMOKE: devices=%d\n", nDev);
    if (nDev < 1) return 1;

    cudaDeviceProp p;
    CK(cudaGetDeviceProperties(&p, 0));
    printf("SMOKE: gpu=\"%s\" cc=%d.%d smem_per_block=%zu memclock=%.0f MHz buswidth=%d\n",
           p.name, p.major, p.minor, p.sharedMemPerBlock,
           (double)p.memoryClockRate / 1000.0, p.memoryBusWidth);
    printf("SMOKE: totalGlobalMem=%zu MiB\n", p.totalGlobalMem >> 20);

    int drv = 0, rt = 0;
    CK(cudaDriverGetVersion(&drv));
    CK(cudaRuntimeGetVersion(&rt));
    printf("SMOKE: driver_api=%d runtime=%d\n", drv, rt);

    const int n = 1 << 20;
    size_t bytes = n * sizeof(float);
    float *h_a = (float *)malloc(bytes), *h_b = (float *)malloc(bytes), *h_c = (float *)malloc(bytes);
    for (int i = 0; i < n; ++i) { h_a[i] = (float)(i % 97); h_b[i] = (float)(i % 31); }

    float *d_a, *d_b, *d_c;
    CK(cudaMalloc(&d_a, bytes)); CK(cudaMalloc(&d_b, bytes)); CK(cudaMalloc(&d_c, bytes));
    CK(cudaMemcpy(d_a, h_a, bytes, cudaMemcpyHostToDevice));
    CK(cudaMemcpy(d_b, h_b, bytes, cudaMemcpyHostToDevice));

    cudaEvent_t t0, t1;
    CK(cudaEventCreate(&t0)); CK(cudaEventCreate(&t1));
    CK(cudaEventRecord(t0));
    vadd<<<(n + 255) / 256, 256>>>(d_a, d_b, d_c, n);
    CK(cudaEventRecord(t1));
    CK(cudaGetLastError());
    CK(cudaEventSynchronize(t1));
    float ms = 0; CK(cudaEventElapsedTime(&ms, t0, t1));
    CK(cudaMemcpy(h_c, d_c, bytes, cudaMemcpyDeviceToHost));

    int bad = 0;
    for (int i = 0; i < n; ++i) if (!(fabsf(h_c[i] - (h_a[i] + h_b[i])) <= 1e-3f)) ++bad;
    printf("SMOKE: vadd n=%d mismatches=%d time=%.3f ms (%.1f GB/s)\n",
           n, bad, ms, (3.0 * bytes) / (ms * 1e6));
    if (bad) return 1;

    const int g = 256;
    size_t gm = (size_t)g * g * sizeof(float);
    float *h_A = (float *)malloc(gm), *h_B = (float *)malloc(gm), *h_C = (float *)calloc(g * g, sizeof(float));
    for (int i = 0; i < g * g; ++i) { h_A[i] = 1.0f; h_B[i] = 1.0f; }
    float *d_A, *d_B, *d_C;
    CK(cudaMalloc(&d_A, gm)); CK(cudaMalloc(&d_B, gm)); CK(cudaMalloc(&d_C, gm));
    CK(cudaMemcpy(d_A, h_A, gm, cudaMemcpyHostToDevice));
    CK(cudaMemcpy(d_B, h_B, gm, cudaMemcpyHostToDevice));
    dim3 blk(16, 16), grd((g + 15) / 16, (g + 15) / 16);
    CK(cudaEventRecord(t0));
    sgemm<<<grd, blk>>>(d_A, d_B, d_C, g);
    CK(cudaEventRecord(t1));
    CK(cudaGetLastError());
    CK(cudaEventSynchronize(t1));
    CK(cudaEventElapsedTime(&ms, t0, t1));
    CK(cudaMemcpy(h_C, d_C, gm, cudaMemcpyDeviceToHost));
    double gflops = (2.0 * g * g * g) / (ms * 1e6);
    printf("SMOKE: sgemm %dx%d time=%.3f ms %.2f GFLOPS expect=%.0f got=%.0f\n",
           g, g, ms, gflops, (double)g, (double)h_C[0]);
    if (!(gflops >= 1e-9)) return 1;
    for (int i = 0; i < g * g; ++i) {
        if (!(fabs((double)h_C[i] - (double)g) <= 0.5)) {
            printf("SMOKE: FAIL sgemm result at index %d (got=%g expect=%g)\n",
                   i, (double)h_C[i], (double)g);
            return 1;
        }
    }

    CK(cudaFree(d_a)); CK(cudaFree(d_b)); CK(cudaFree(d_c));
    CK(cudaFree(d_A)); CK(cudaFree(d_B)); CK(cudaFree(d_C));
    printf("SMOKE: PASS\n");
    return 0;
}
