#include "common.h"

#include <dlfcn.h>
#include <errno.h>
#include <stdatomic.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

char g_real_exe[PATH_MAX] = {0};
size_t g_real_exe_len = 0;
int g_real_exe_ready = 0;

int g_wrap_children = 1;
char g_ld_preload[PATH_MAX] = {0};
char g_realexe_lib32[PATH_MAX] = {0};
char g_realexe_lib64[PATH_MAX] = {0};

fn_readlink_t real_readlink = NULL;
fn_readlinkat_t real_readlinkat = NULL;
fn_realpath_t real_realpath = NULL;
fn_getauxval_t real_getauxval = NULL;

fn_open_t real_open = NULL;
fn_openat_t real_openat = NULL;
fn_fopen_t real_fopen = NULL;
fn_stat_t real_stat = NULL;
fn_lstat_t real_lstat = NULL;
fn_fstatat_t real_fstatat = NULL;
fn_access_t real_access = NULL;
fn_faccessat_t real_faccessat = NULL;

fn_execve_t real_execve = NULL;
fn_execv_t real_execv = NULL;
fn_execvp_t real_execvp = NULL;
fn_execvpe_t real_execvpe = NULL;

#if REALEXE_HAS_POSIX_SPAWN
fn_posix_spawn_t real_posix_spawn = NULL;
fn_posix_spawn_t real_posix_spawnp = NULL;
#endif

#if !defined(__LP64__)
fn_open64_t real_open64 = NULL;
fn_openat64_t real_openat64 = NULL;
fn_stat64_t real_stat64 = NULL;
fn_lstat64_t real_lstat64 = NULL;
fn_fstatat64_t real_fstatat64 = NULL;
#endif

static pthread_once_t g_init_once = PTHREAD_ONCE_INIT;
static atomic_int g_init_owner = ATOMIC_VAR_INIT(0);
static atomic_int g_init_complete = ATOMIC_VAR_INIT(0);

int realexe_is_linker_name(const char *path) {
    if (!path || !*path) return 0;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;

    return strcmp(base, "linker") == 0 ||
           strcmp(base, "linker64") == 0 ||
           strcmp(base, "linker_asan") == 0 ||
           strcmp(base, "linker_asan64") == 0;
}

static void copy_env_str(const char *name, char *dst, size_t dst_size) {
    const char *val = getenv(name);
    if (val && val[0] != '\0') {
        strncpy(dst, val, dst_size - 1);
        dst[dst_size - 1] = '\0';
    }
}

static void resolve_real_exe(void) {
    /* ۱. اولویت با متغیر محیطی دستی */
    const char *env_path = getenv("REALEXE_PATH");
    if (env_path && env_path[0] != '\0') {
        if (real_realpath && real_realpath(env_path, g_real_exe) != NULL) {
            g_real_exe_len = strlen(g_real_exe);
            g_real_exe_ready = 1;
            return;
        }
        strncpy(g_real_exe, env_path, sizeof(g_real_exe) - 1);
        g_real_exe[sizeof(g_real_exe) - 1] = '\0';
        g_real_exe_len = strlen(g_real_exe);
        g_real_exe_ready = 1;
        return;
    }

    /* ۲. تشخیص خودکار از /proc/self/cmdline */
    if (real_openat) {
        int fd = real_openat(AT_FDCWD, "/proc/self/cmdline", O_RDONLY | O_CLOEXEC, 0);
        if (fd >= 0) {
            char cmdline[8192];
            ssize_t n = read(fd, cmdline, sizeof(cmdline) - 1);
            close(fd);

            if (n > 0) {
                cmdline[n] = '\0';
                const char *arg0 = cmdline;
                size_t arg0_len = strlen(arg0);

                if (realexe_is_linker_name(arg0) && (ssize_t)(arg0_len + 1) < n) {
                    /* آرگومان‌های بعدی را بعد از نام لینکر بررسی می‌کنیم */
                    size_t offset = arg0_len + 1;
                    while (offset < (size_t)n) {
                        const char *arg = cmdline + offset;
                        if (arg[0] == '\0') break;

                        /* رد کردن گزینه‌های احتمالی لینکر مثل --list */
                        if (arg[0] != '-') {
                            if (real_realpath && real_realpath(arg, g_real_exe) != NULL) {
                                g_real_exe_len = strlen(g_real_exe);
                                g_real_exe_ready = 1;
                                return;
                            }
                            strncpy(g_real_exe, arg, sizeof(g_real_exe) - 1);
                            g_real_exe[sizeof(g_real_exe) - 1] = '\0';
                            g_real_exe_len = strlen(g_real_exe);
                            g_real_exe_ready = 1;
                            return;
                        }
                        offset += strlen(arg) + 1;
                    }
                }
            }
        }
    }

    /* ۳. حالت پشتیبان (اگر باینری مستقیم اجرا شده باشد) */
    if (real_readlink) {
        ssize_t len = real_readlink("/proc/self/exe", g_real_exe, sizeof(g_real_exe) - 1);
        if (len > 0) {
            g_real_exe[len] = '\0';
            g_real_exe_len = (size_t)len;
            g_real_exe_ready = 1;
        }
    }
}

static void realexe_do_init(void) {
    atomic_store_explicit(&g_init_owner, (int)gettid(), memory_order_relaxed);

    real_readlink = (fn_readlink_t)dlsym(RTLD_NEXT, "readlink");
    real_readlinkat = (fn_readlinkat_t)dlsym(RTLD_NEXT, "readlinkat");
    real_realpath = (fn_realpath_t)dlsym(RTLD_NEXT, "realpath");
    real_getauxval = (fn_getauxval_t)dlsym(RTLD_NEXT, "getauxval");

    real_open = (fn_open_t)dlsym(RTLD_NEXT, "open");
    real_openat = (fn_openat_t)dlsym(RTLD_NEXT, "openat");
    real_fopen = (fn_fopen_t)dlsym(RTLD_NEXT, "fopen");
    real_stat = (fn_stat_t)dlsym(RTLD_NEXT, "stat");
    real_lstat = (fn_lstat_t)dlsym(RTLD_NEXT, "lstat");
    real_fstatat = (fn_fstatat_t)dlsym(RTLD_NEXT, "fstatat");
    real_access = (fn_access_t)dlsym(RTLD_NEXT, "access");
    real_faccessat = (fn_faccessat_t)dlsym(RTLD_NEXT, "faccessat");

    real_execve = (fn_execve_t)dlsym(RTLD_NEXT, "execve");
    real_execv = (fn_execv_t)dlsym(RTLD_NEXT, "execv");
    real_execvp = (fn_execvp_t)dlsym(RTLD_NEXT, "execvp");
    real_execvpe = (fn_execvpe_t)dlsym(RTLD_NEXT, "execvpe");

#if REALEXE_HAS_POSIX_SPAWN
    real_posix_spawn = (fn_posix_spawn_t)dlsym(RTLD_NEXT, "posix_spawn");
    real_posix_spawnp = (fn_posix_spawn_t)dlsym(RTLD_NEXT, "posix_spawnp");
#endif

#if !defined(__LP64__)
    real_open64 = (fn_open64_t)dlsym(RTLD_NEXT, "open64");
    real_openat64 = (fn_openat64_t)dlsym(RTLD_NEXT, "openat64");
    real_stat64 = (fn_stat64_t)dlsym(RTLD_NEXT, "stat64");
    real_lstat64 = (fn_lstat64_t)dlsym(RTLD_NEXT, "lstat64");
    real_fstatat64 = (fn_fstatat64_t)dlsym(RTLD_NEXT, "fstatat64");
#endif

    const char *wrap = getenv("REALEXE_WRAP_CHILDREN");
    if (wrap && strcmp(wrap, "0") == 0) {
        g_wrap_children = 0;
    }
    copy_env_str("LD_PRELOAD", g_ld_preload, sizeof(g_ld_preload));
    copy_env_str("REALEXE_LIB32", g_realexe_lib32, sizeof(g_realexe_lib32));
    copy_env_str("REALEXE_LIB64", g_realexe_lib64, sizeof(g_realexe_lib64));

    resolve_real_exe();
    atomic_store_explicit(&g_init_complete, 1, memory_order_release);
    atomic_store_explicit(&g_init_owner, 0, memory_order_relaxed);
}

void realexe_ensure_init(void) {
    if (atomic_load_explicit(&g_init_complete, memory_order_acquire)) {
        return;
    }

    int saved_errno = errno;
    /* Calls made by the initializing thread use the original functions.
       Other threads wait until executable identity has been published. */
    if (atomic_load_explicit(&g_init_owner, memory_order_relaxed) != (int)gettid()) {
        pthread_once(&g_init_once, realexe_do_init);
    }
    errno = saved_errno;
}

__attribute__((constructor))
static void realexe_ctor(void) {
    realexe_ensure_init();
}

static int is_exact_proc_exe_path(const char *p) {
    if (!p || p[0] != '/') return 0;

    /* حذف اسلش‌های تکراری ابتدای مسیر مثل //proc/self/exe */
    while (p[0] == '/' && p[1] == '/') {
        p++;
    }

    if (strncmp(p, "/proc/", 6) != 0) {
        return 0;
    }

    const char *rest = p + 6;
    if (strcmp(rest, "self/exe") == 0 || strcmp(rest, "thread-self/exe") == 0) {
        return 1;
    }

    char pid_exe[32];
    snprintf(pid_exe, sizeof(pid_exe), "%d/exe", (int)getpid());
    return strcmp(rest, pid_exe) == 0;
}

int realexe_is_proc_exe(int dirfd, const char *pathname) {
    if (!g_real_exe_ready || !pathname) return 0;

    /* مسیر مطلق */
    if (pathname[0] == '/') {
        return is_exact_proc_exe_path(pathname);
    }

    /* مسیر نسبی با dirfd در توابع *at */
    if (dirfd != AT_FDCWD && real_readlink) {
        int check_exe = (strcmp(pathname, "exe") == 0);
        int check_self_exe = (!check_exe &&
            (strcmp(pathname, "self/exe") == 0 || strcmp(pathname, "thread-self/exe") == 0));

        if (!check_exe && !check_self_exe) {
            return 0;
        }

        char fd_link[64];
        char dir_path[PATH_MAX];
        snprintf(fd_link, sizeof(fd_link), "/proc/self/fd/%d", dirfd);

        ssize_t n = real_readlink(fd_link, dir_path, sizeof(dir_path) - 1);
        if (n <= 0) return 0;
        dir_path[n] = '\0';

        if (check_self_exe) {
            return strcmp(dir_path, "/proc") == 0;
        }

        if (strcmp(dir_path, "/proc/self") == 0 || strcmp(dir_path, "/proc/thread-self") == 0) {
            return 1;
        }

        char pid_dir[32];
        snprintf(pid_dir, sizeof(pid_dir), "/proc/%d", (int)getpid());
        return strcmp(dir_path, pid_dir) == 0;
    }

    return 0;
}
