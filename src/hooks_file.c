#include "common.h"

#include <stdarg.h>

static int needs_mode_arg(int flags) {
    if (flags & O_CREAT) return 1;
#ifdef O_TMPFILE
    if ((flags & O_TMPFILE) == O_TMPFILE) return 1;
#endif
    return 0;
}

REALEXE_EXPORT
int open(const char *pathname, int flags, ...) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    const char *target = realexe_is_proc_exe(AT_FDCWD, pathname) ? g_real_exe : pathname;

    if (needs_mode_arg(flags)) {
        va_list ap;
        va_start(ap, flags);
        mode_t mode = (mode_t)va_arg(ap, int);
        va_end(ap);
        return real_open(target, flags, mode);
    }
    return real_open(target, flags);
}

REALEXE_EXPORT
int openat(int dirfd, const char *pathname, int flags, ...) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    int matched = realexe_is_proc_exe(dirfd, pathname);
    const char *target = matched ? g_real_exe : pathname;
    int target_fd = matched ? AT_FDCWD : dirfd;

    if (needs_mode_arg(flags)) {
        va_list ap;
        va_start(ap, flags);
        mode_t mode = (mode_t)va_arg(ap, int);
        va_end(ap);
        return real_openat(target_fd, target, flags, mode);
    }
    return real_openat(target_fd, target, flags);
}

REALEXE_EXPORT
FILE *fopen(const char *pathname, const char *mode) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    const char *target = realexe_is_proc_exe(AT_FDCWD, pathname) ? g_real_exe : pathname;
    return real_fopen(target, mode);
}

REALEXE_EXPORT
int stat(const char *pathname, struct stat *statbuf) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    const char *target = realexe_is_proc_exe(AT_FDCWD, pathname) ? g_real_exe : pathname;
    return real_stat(target, statbuf);
}

REALEXE_EXPORT
int lstat(const char *pathname, struct stat *statbuf) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    const char *target = realexe_is_proc_exe(AT_FDCWD, pathname) ? g_real_exe : pathname;
    return real_lstat(target, statbuf);
}

REALEXE_EXPORT
int fstatat(int dirfd, const char *pathname, struct stat *statbuf, int flags) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    int matched = realexe_is_proc_exe(dirfd, pathname);
    const char *target = matched ? g_real_exe : pathname;
    int target_fd = matched ? AT_FDCWD : dirfd;

    return real_fstatat(target_fd, target, statbuf, flags);
}

REALEXE_EXPORT
int access(const char *pathname, int mode) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    const char *target = realexe_is_proc_exe(AT_FDCWD, pathname) ? g_real_exe : pathname;
    return real_access(target, mode);
}

REALEXE_EXPORT
int faccessat(int dirfd, const char *pathname, int mode, int flags) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    int matched = realexe_is_proc_exe(dirfd, pathname);
    const char *target = matched ? g_real_exe : pathname;
    int target_fd = matched ? AT_FDCWD : dirfd;

    return real_faccessat(target_fd, target, mode, flags);
}

#if !defined(__LP64__)
REALEXE_EXPORT
int open64(const char *pathname, int flags, ...) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    const char *target = realexe_is_proc_exe(AT_FDCWD, pathname) ? g_real_exe : pathname;

    if (needs_mode_arg(flags)) {
        va_list ap;
        va_start(ap, flags);
        mode_t mode = (mode_t)va_arg(ap, int);
        va_end(ap);
        return real_open64(target, flags, mode);
    }
    return real_open64(target, flags);
}

REALEXE_EXPORT
int openat64(int dirfd, const char *pathname, int flags, ...) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    int matched = realexe_is_proc_exe(dirfd, pathname);
    const char *target = matched ? g_real_exe : pathname;
    int target_fd = matched ? AT_FDCWD : dirfd;

    if (needs_mode_arg(flags)) {
        va_list ap;
        va_start(ap, flags);
        mode_t mode = (mode_t)va_arg(ap, int);
        va_end(ap);
        return real_openat64(target_fd, target, flags, mode);
    }
    return real_openat64(target_fd, target, flags);
}

REALEXE_EXPORT
int stat64(const char *pathname, struct stat64 *statbuf) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    const char *target = realexe_is_proc_exe(AT_FDCWD, pathname) ? g_real_exe : pathname;
    return real_stat64(target, statbuf);
}

REALEXE_EXPORT
int lstat64(const char *pathname, struct stat64 *statbuf) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    const char *target = realexe_is_proc_exe(AT_FDCWD, pathname) ? g_real_exe : pathname;
    return real_lstat64(target, statbuf);
}

REALEXE_EXPORT
int fstatat64(int dirfd, const char *pathname, struct stat64 *statbuf, int flags) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    int matched = realexe_is_proc_exe(dirfd, pathname);
    const char *target = matched ? g_real_exe : pathname;
    int target_fd = matched ? AT_FDCWD : dirfd;

    return real_fstatat64(target_fd, target, statbuf, flags);
}
#endif
