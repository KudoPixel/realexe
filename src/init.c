#include "common.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#ifdef REALEXE_DIAGNOSTICS
#include <errno.h>
#include <sys/syscall.h>
#endif

char g_real_exe[PATH_MAX] = {0};
size_t g_real_exe_len = 0;
int g_real_exe_ready = 0;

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

#if !defined(__LP64__)
fn_open64_t real_open64 = NULL;
fn_openat64_t real_openat64 = NULL;
fn_stat64_t real_stat64 = NULL;
fn_lstat64_t real_lstat64 = NULL;
fn_fstatat64_t real_fstatat64 = NULL;
#endif

static pthread_once_t g_init_once = PTHREAD_ONCE_INIT;

#ifdef REALEXE_DIAGNOSTICS
static int trace_owner;
static int trace_done;

static void trace(const char *message) {
    int saved = errno;
    (void)syscall(SYS_write, STDERR_FILENO, message, strlen(message));
    errno = saved;
}

void realexe_trace_hook(const char *name) {
    int saved = errno;
    int owner = __atomic_load_n(&trace_owner, __ATOMIC_RELAXED);
    if (owner && !__atomic_load_n(&trace_done, __ATOMIC_ACQUIRE)) {
        if (owner == (int)syscall(SYS_gettid))
            trace("[realexe] same-thread init reentry: ");
        else
            trace("[realexe] concurrent init entry: ");
        trace(name);
        trace("\n");
    }
    errno = saved;
}
#define TRACE(s) trace("[realexe] " s "\n")
#define TRACE_BEGIN() __atomic_store_n(&trace_owner, (int)syscall(SYS_gettid), __ATOMIC_RELAXED)
#define TRACE_END() __atomic_store_n(&trace_done, 1, __ATOMIC_RELEASE)
#define TRACE_PENDING() (!__atomic_load_n(&trace_done, __ATOMIC_ACQUIRE))
#else
#define TRACE(s) ((void)0)
#define TRACE_BEGIN() ((void)0)
#define TRACE_END() ((void)0)
#define TRACE_PENDING() 0
#endif

static int is_android_linker_name(const char *arg0) {
    if (!arg0 || !*arg0) return 0;
    const char *base = strrchr(arg0, '/');
    base = base ? base + 1 : arg0;

    return strcmp(base, "linker") == 0 ||
           strcmp(base, "linker64") == 0 ||
           strcmp(base, "linker_asan") == 0 ||
           strcmp(base, "linker_asan64") == 0;
}

static void resolve_real_exe(void) {
    /* ۱. اولویت با متغیر محیطی دستی */
    const char *env_path = getenv("REALEXE_PATH");
    if (env_path && env_path[0] != '\0') {
        TRACE("realpath target begin");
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
        TRACE("open cmdline begin");
        int fd = real_openat(AT_FDCWD, "/proc/self/cmdline", O_RDONLY | O_CLOEXEC, 0);
        TRACE("open cmdline end");
        if (fd >= 0) {
            char cmdline[8192];
            ssize_t n = read(fd, cmdline, sizeof(cmdline) - 1);
            close(fd);

            if (n > 0) {
                cmdline[n] = '\0';
                const char *arg0 = cmdline;
                size_t arg0_len = strlen(arg0);

                if (is_android_linker_name(arg0) && (ssize_t)(arg0_len + 1) < n) {
                    /* آرگومان‌های بعدی را بعد از نام لینکر بررسی می‌کنیم */
                    size_t offset = arg0_len + 1;
                    while (offset < (size_t)n) {
                        const char *arg = cmdline + offset;
                        if (arg[0] == '\0') break;

                        /* رد کردن گزینه‌های احتمالی لینکر مثل --list */
                        if (arg[0] != '-') {
                            TRACE("realpath target begin");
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
        TRACE("readlink fallback begin");
        ssize_t len = real_readlink("/proc/self/exe", g_real_exe, sizeof(g_real_exe) - 1);
        TRACE("readlink fallback end");
        if (len > 0) {
            g_real_exe[len] = '\0';
            g_real_exe_len = (size_t)len;
            g_real_exe_ready = 1;
        }
    }
}

static void realexe_do_init(void) {
    TRACE_BEGIN();
    TRACE("initialization begin");
    TRACE("dlsym readlink begin");
    real_readlink = (fn_readlink_t)dlsym(RTLD_NEXT, "readlink");
    TRACE("dlsym readlink end");
    TRACE("dlsym readlinkat begin");
    real_readlinkat = (fn_readlinkat_t)dlsym(RTLD_NEXT, "readlinkat");
    TRACE("dlsym readlinkat end");
    TRACE("dlsym realpath begin");
    real_realpath = (fn_realpath_t)dlsym(RTLD_NEXT, "realpath");
    TRACE("dlsym realpath end");
    TRACE("dlsym getauxval begin");
    real_getauxval = (fn_getauxval_t)dlsym(RTLD_NEXT, "getauxval");
    TRACE("dlsym getauxval end");

    TRACE("dlsym open begin");
    real_open = (fn_open_t)dlsym(RTLD_NEXT, "open");
    TRACE("dlsym open end");
    TRACE("dlsym openat begin");
    real_openat = (fn_openat_t)dlsym(RTLD_NEXT, "openat");
    TRACE("dlsym openat end");
    TRACE("dlsym fopen begin");
    real_fopen = (fn_fopen_t)dlsym(RTLD_NEXT, "fopen");
    TRACE("dlsym fopen end");
    TRACE("dlsym stat begin");
    real_stat = (fn_stat_t)dlsym(RTLD_NEXT, "stat");
    TRACE("dlsym stat end");
    TRACE("dlsym lstat begin");
    real_lstat = (fn_lstat_t)dlsym(RTLD_NEXT, "lstat");
    TRACE("dlsym lstat end");
    TRACE("dlsym fstatat begin");
    real_fstatat = (fn_fstatat_t)dlsym(RTLD_NEXT, "fstatat");
    TRACE("dlsym fstatat end");
    TRACE("dlsym access begin");
    real_access = (fn_access_t)dlsym(RTLD_NEXT, "access");
    TRACE("dlsym access end");
    TRACE("dlsym faccessat begin");
    real_faccessat = (fn_faccessat_t)dlsym(RTLD_NEXT, "faccessat");
    TRACE("dlsym faccessat end");

#if !defined(__LP64__)
    TRACE("dlsym open64 begin");
    real_open64 = (fn_open64_t)dlsym(RTLD_NEXT, "open64");
    TRACE("dlsym open64 end");
    TRACE("dlsym openat64 begin");
    real_openat64 = (fn_openat64_t)dlsym(RTLD_NEXT, "openat64");
    TRACE("dlsym openat64 end");
    TRACE("dlsym stat64 begin");
    real_stat64 = (fn_stat64_t)dlsym(RTLD_NEXT, "stat64");
    TRACE("dlsym stat64 end");
    TRACE("dlsym lstat64 begin");
    real_lstat64 = (fn_lstat64_t)dlsym(RTLD_NEXT, "lstat64");
    TRACE("dlsym lstat64 end");
    TRACE("dlsym fstatat64 begin");
    real_fstatat64 = (fn_fstatat64_t)dlsym(RTLD_NEXT, "fstatat64");
    TRACE("dlsym fstatat64 end");
#endif

    TRACE("resolve_real_exe begin");
    resolve_real_exe();
    TRACE("resolve_real_exe end");
    TRACE_END();
    TRACE("initialization end");
}

void realexe_ensure_init(void) {
    if (TRACE_PENDING()) TRACE("pthread_once enter");
    pthread_once(&g_init_once, realexe_do_init);
    if (TRACE_PENDING()) TRACE("pthread_once returned before trace completion");
}

__attribute__((constructor))
static void realexe_ctor(void) {
    TRACE("constructor begin");
    realexe_ensure_init();
    TRACE("constructor end");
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
