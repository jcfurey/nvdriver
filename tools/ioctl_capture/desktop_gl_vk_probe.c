/* SPDX-License-Identifier: MIT */
/*
 * Self-contained desktop GBM + EGL + GLES2/GL + Vulkan offscreen 3D probe.
 * Uses dlopen() so it builds with zero -dev packages and runs on stock NVIDIA
 * 580.178.04 as well as nvdriver (for ioctl capture and parity comparison).
 *
 * Build:
 *   gcc -O2 -Wall -Wextra -o target/desktop-gl-vk-probe tools/ioctl_capture/desktop_gl_vk_probe.c -ldl
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ---- Minimal GBM ABI ---- */
#define GBM_FORMAT_XRGB8888 0x34325258U
#define GBM_FORMAT_ARGB8888 0x34325241U
#define GBM_BO_USE_SCANOUT   (1U << 0)
#define GBM_BO_USE_RENDERING (1U << 2)
#define GBM_BO_USE_LINEAR    (1U << 4)

typedef void *(*gbm_create_device_fn)(int fd);
typedef void (*gbm_device_destroy_fn)(void *gbm);
typedef const char *(*gbm_device_get_backend_name_fn)(void *gbm);
typedef void *(*gbm_bo_create_fn)(void *gbm, uint32_t w, uint32_t h, uint32_t fmt, uint32_t flags);
typedef void (*gbm_bo_destroy_fn)(void *bo);
typedef int (*gbm_bo_get_fd_fn)(void *bo);
typedef uint32_t (*gbm_bo_get_stride_fn)(void *bo);
typedef uint64_t (*gbm_bo_get_modifier_fn)(void *bo);

/* ---- Minimal EGL ABI ---- */
typedef int32_t EGLint;
typedef unsigned int EGLBoolean;
typedef unsigned int EGLenum;
typedef void *EGLDisplay;
typedef void *EGLConfig;
typedef void *EGLContext;
typedef void *EGLSurface;
typedef void *EGLSync;
typedef intptr_t EGLAttrib;

#define EGL_FALSE 0
#define EGL_TRUE  1
#define EGL_NO_DISPLAY ((EGLDisplay)0)
#define EGL_NO_CONTEXT ((EGLContext)0)
#define EGL_NO_SURFACE ((EGLSurface)0)
#define EGL_NO_SYNC    ((EGLSync)0)
#define EGL_NONE       0x3038
#define EGL_SURFACE_TYPE 0x3033
#define EGL_PBUFFER_BIT  0x0001
#define EGL_RENDERABLE_TYPE 0x3040
#define EGL_OPENGL_ES2_BIT  0x0004
#define EGL_RED_SIZE   0x3024
#define EGL_GREEN_SIZE 0x3023
#define EGL_BLUE_SIZE  0x3022
#define EGL_ALPHA_SIZE 0x3021
#define EGL_WIDTH      0x3057
#define EGL_HEIGHT     0x3056
#define EGL_CONTEXT_CLIENT_VERSION 0x3098
#define EGL_OPENGL_ES_API 0x30A0
#define EGL_VENDOR     0x3053
#define EGL_VERSION    0x3054
#define EGL_PLATFORM_GBM_KHR 0x31D7
#define EGL_SYNC_NATIVE_FENCE_ANDROID 0x3144

typedef EGLDisplay (*eglGetPlatformDisplay_fn)(EGLenum platform, void *native_display, const EGLAttrib *attrib_list);
typedef EGLBoolean (*eglInitialize_fn)(EGLDisplay dpy, EGLint *major, EGLint *minor);
typedef EGLBoolean (*eglTerminate_fn)(EGLDisplay dpy);
typedef const char *(*eglQueryString_fn)(EGLDisplay dpy, EGLint name);
typedef EGLBoolean (*eglBindAPI_fn)(EGLenum api);
typedef EGLBoolean (*eglChooseConfig_fn)(EGLDisplay dpy, const EGLint *attrib_list, EGLConfig *configs, EGLint config_size, EGLint *num_config);
typedef EGLSurface (*eglCreatePbufferSurface_fn)(EGLDisplay dpy, EGLConfig config, const EGLint *attrib_list);
typedef EGLContext (*eglCreateContext_fn)(EGLDisplay dpy, EGLConfig config, EGLContext share_context, const EGLint *attrib_list);
typedef EGLBoolean (*eglMakeCurrent_fn)(EGLDisplay dpy, EGLSurface draw, EGLSurface read, EGLContext ctx);
typedef EGLBoolean (*eglDestroyContext_fn)(EGLDisplay dpy, EGLContext ctx);
typedef EGLBoolean (*eglDestroySurface_fn)(EGLDisplay dpy, EGLSurface surf);
typedef void *(*eglGetProcAddress_fn)(const char *procname);
typedef EGLSync (*eglCreateSync_fn)(EGLDisplay dpy, EGLenum type, const EGLAttrib *attrib_list);
typedef EGLBoolean (*eglDestroySync_fn)(EGLDisplay dpy, EGLSync sync);
typedef int (*eglDupNativeFenceFDANDROID_fn)(EGLDisplay dpy, EGLSync sync);

/* ---- Minimal GLES2 ABI ---- */
#define GL_COLOR_BUFFER_BIT 0x00004000
#define GL_RGBA             0x1908
#define GL_UNSIGNED_BYTE    0x1401
#define GL_RENDERER         0x1F01
#define GL_VERSION          0x1F02

typedef void (*glClearColor_fn)(float r, float g, float b, float a);
typedef void (*glClear_fn)(unsigned int mask);
typedef void (*glFinish_fn)(void);
typedef void (*glReadPixels_fn)(int x, int y, int w, int h, unsigned int fmt, unsigned int type, void *data);
typedef const unsigned char *(*glGetString_fn)(unsigned int name);

static int test_gbm_egl_gles(const char *drm_path)
{
    void *libgbm = dlopen("libgbm.so.1", RTLD_NOW | RTLD_LOCAL);
    void *libegl = dlopen("libEGL.so.1", RTLD_NOW | RTLD_LOCAL);
    void *libgles = dlopen("libGLESv2.so.2", RTLD_NOW | RTLD_LOCAL);
    if (!libgbm || !libegl || !libgles) {
        fprintf(stderr, "dlopen failed: gbm=%p egl=%p gles=%p\n", libgbm, libegl, libgles);
        return 1;
    }

    gbm_create_device_fn p_gbm_create_device = dlsym(libgbm, "gbm_create_device");
    gbm_device_destroy_fn p_gbm_device_destroy = dlsym(libgbm, "gbm_device_destroy");
    gbm_device_get_backend_name_fn p_gbm_backend = dlsym(libgbm, "gbm_device_get_backend_name");
    gbm_bo_create_fn p_gbm_bo_create = dlsym(libgbm, "gbm_bo_create");
    gbm_bo_destroy_fn p_gbm_bo_destroy = dlsym(libgbm, "gbm_bo_destroy");
    gbm_bo_get_fd_fn p_gbm_bo_get_fd = dlsym(libgbm, "gbm_bo_get_fd");
    gbm_bo_get_stride_fn p_gbm_bo_get_stride = dlsym(libgbm, "gbm_bo_get_stride");
    gbm_bo_get_modifier_fn p_gbm_bo_get_modifier = dlsym(libgbm, "gbm_bo_get_modifier");

    eglGetPlatformDisplay_fn p_eglGetPlatformDisplay = dlsym(libegl, "eglGetPlatformDisplay");
    eglInitialize_fn p_eglInitialize = dlsym(libegl, "eglInitialize");
    eglTerminate_fn p_eglTerminate = dlsym(libegl, "eglTerminate");
    eglQueryString_fn p_eglQueryString = dlsym(libegl, "eglQueryString");
    eglBindAPI_fn p_eglBindAPI = dlsym(libegl, "eglBindAPI");
    eglChooseConfig_fn p_eglChooseConfig = dlsym(libegl, "eglChooseConfig");
    eglCreatePbufferSurface_fn p_eglCreatePbufferSurface = dlsym(libegl, "eglCreatePbufferSurface");
    eglCreateContext_fn p_eglCreateContext = dlsym(libegl, "eglCreateContext");
    eglMakeCurrent_fn p_eglMakeCurrent = dlsym(libegl, "eglMakeCurrent");
    eglDestroyContext_fn p_eglDestroyContext = dlsym(libegl, "eglDestroyContext");
    eglDestroySurface_fn p_eglDestroySurface = dlsym(libegl, "eglDestroySurface");
    eglGetProcAddress_fn p_eglGetProcAddress = dlsym(libegl, "eglGetProcAddress");
    eglCreateSync_fn p_eglCreateSync = dlsym(libegl, "eglCreateSync");
    eglDestroySync_fn p_eglDestroySync = dlsym(libegl, "eglDestroySync");

    glClearColor_fn p_glClearColor = dlsym(libgles, "glClearColor");
    glClear_fn p_glClear = dlsym(libgles, "glClear");
    glFinish_fn p_glFinish = dlsym(libgles, "glFinish");
    glReadPixels_fn p_glReadPixels = dlsym(libgles, "glReadPixels");
    glGetString_fn p_glGetString = dlsym(libgles, "glGetString");

    int fd = open(drm_path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        perror("open drm");
        return 2;
    }

    void *gbm = p_gbm_create_device(fd);
    if (!gbm) {
        fprintf(stderr, "gbm_create_device(%s) failed\n", drm_path);
        close(fd);
        return 3;
    }
    const char *backend = p_gbm_backend ? p_gbm_backend(gbm) : "unknown";
    printf("gbm_backend=%s\n", backend ? backend : "null");

    void *bo = p_gbm_bo_create(gbm, 256, 256, GBM_FORMAT_XRGB8888,
                               GBM_BO_USE_SCANOUT | GBM_BO_USE_RENDERING);
    int bo_fd = -1;
    uint32_t stride = 0;
    uint64_t modifier = 0;
    if (bo) {
        stride = p_gbm_bo_get_stride(bo);
        modifier = p_gbm_bo_get_modifier ? p_gbm_bo_get_modifier(bo) : 0;
        bo_fd = p_gbm_bo_get_fd(bo);
        printf("gbm_bo_ok=1 stride=%u modifier=0x%llx dmabuf_fd=%d\n",
               stride, (unsigned long long)modifier, bo_fd);
    } else {
        printf("gbm_bo_ok=0\n");
    }

    EGLDisplay dpy = p_eglGetPlatformDisplay(EGL_PLATFORM_GBM_KHR, gbm, NULL);
    EGLint maj = 0, min = 0;
    if (dpy == EGL_NO_DISPLAY || !p_eglInitialize(dpy, &maj, &min)) {
        fprintf(stderr, "eglInitialize failed\n");
        if (bo_fd >= 0) close(bo_fd);
        if (bo) p_gbm_bo_destroy(bo);
        p_gbm_device_destroy(gbm);
        close(fd);
        return 4;
    }
    printf("egl_version=%d.%d egl_vendor=%s\n", maj, min,
           p_eglQueryString(dpy, EGL_VENDOR));

    p_eglBindAPI(EGL_OPENGL_ES_API);
    const EGLint cfg_attrs[] = {
        EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
        EGL_RED_SIZE, 8,
        EGL_GREEN_SIZE, 8,
        EGL_BLUE_SIZE, 8,
        EGL_ALPHA_SIZE, 8,
        EGL_NONE,
    };
    EGLConfig cfg = NULL;
    EGLint ncfg = 0;
    if (!p_eglChooseConfig(dpy, cfg_attrs, &cfg, 1, &ncfg) || ncfg < 1) {
        fprintf(stderr, "eglChooseConfig failed\n");
        return 5;
    }
    const EGLint pb_attrs[] = { EGL_WIDTH, 64, EGL_HEIGHT, 64, EGL_NONE };
    EGLSurface surf = p_eglCreatePbufferSurface(dpy, cfg, pb_attrs);
    const EGLint ctx_attrs[] = { EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE };
    EGLContext ctx = p_eglCreateContext(dpy, cfg, EGL_NO_CONTEXT, ctx_attrs);
    if (surf == EGL_NO_SURFACE || ctx == EGL_NO_CONTEXT ||
        !p_eglMakeCurrent(dpy, surf, surf, ctx)) {
        fprintf(stderr, "eglMakeCurrent failed\n");
        return 6;
    }

    printf("gl_renderer=%s\ngl_version=%s\n",
           (const char *)p_glGetString(GL_RENDERER),
           (const char *)p_glGetString(GL_VERSION));

    p_glClearColor(0.25f, 0.50f, 0.75f, 1.0f);
    p_glClear(GL_COLOR_BUFFER_BIT);

    int fence_fd = -1;
    if (p_eglCreateSync && p_eglGetProcAddress) {
        eglDupNativeFenceFDANDROID_fn p_dup_fence =
            (eglDupNativeFenceFDANDROID_fn)p_eglGetProcAddress("eglDupNativeFenceFDANDROID");
        if (p_dup_fence) {
            EGLSync sync = p_eglCreateSync(dpy, EGL_SYNC_NATIVE_FENCE_ANDROID, NULL);
            if (sync != EGL_NO_SYNC) {
                p_glFinish();
                fence_fd = p_dup_fence(dpy, sync);
                printf("egl_native_fence_fd=%d\n", fence_fd);
                if (fence_fd >= 0) close(fence_fd);
                p_eglDestroySync(dpy, sync);
            }
        }
    }

    p_glFinish();
    uint8_t px[4] = {0, 0, 0, 0};
    p_glReadPixels(32, 32, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    printf("gl_pixel=%u,%u,%u,%u\n", px[0], px[1], px[2], px[3]);

    p_eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    p_eglDestroyContext(dpy, ctx);
    p_eglDestroySurface(dpy, surf);
    p_eglTerminate(dpy);
    if (bo_fd >= 0) close(bo_fd);
    if (bo) p_gbm_bo_destroy(bo);
    p_gbm_device_destroy(gbm);
    close(fd);
    return (px[0] >= 60 && px[0] <= 68 && px[1] >= 124 && px[1] <= 132 &&
            px[2] >= 188 && px[2] <= 196) ? 0 : 7;
}

int main(int argc, char **argv)
{
    const char *drm_path = (argc > 1) ? argv[1] : "/dev/dri/renderD128";
    return test_gbm_egl_gles(drm_path);
}
