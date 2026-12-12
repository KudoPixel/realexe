#ifndef REALEXE_COMMON_H
#define REALEXE_COMMON_H

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define REALEXE_HIDDEN __attribute__((visibility("hidden")))
#define REALEXE_EXPORT __attribute__((visibility("default")))

/* مسیر واقعی باینری هدف */
REALEXE_HIDDEN extern char g_real_exe[PATH_MAX];
REALEXE_HIDDEN extern size_t g_real_exe_len;
REALEXE_HIDDEN extern int g_real_exe_ready;

/* اطمینان از مقداردهی اولیه (Thread-Safe و Lazy) */
REALEXE_HIDDEN void realexe_ensure_init(void);

#define REALEXE_REQUIRE_SYMBOL(symbol, failure) do { \
    realexe_ensure_init(); \
    if (!(symbol)) { \
        errno = ENOSYS; \
        return (failure); \
    } \
} while (0)

/* بررسی اینکه آیا مسیر داده‌شده اشاره به فایل اجرایی خود پروسه دارد یا خیر */
REALEXE_HIDDEN int realexe_is_proc_exe(int dirfd, const char *pathname);

/* اشاره‌گر به توابع اصلی libc برای جلوگیری از حلقه بی‌نهایت */
typedef ssize_t (*fn_readlink_t)(const char *pathname, char *buf, size_t bufsiz);
typedef ssize_t (*fn_readlinkat_t)(int dirfd, const char *pathname, char *buf, size_t bufsiz);
typedef char *(*fn_realpath_t)(const char *path, char *resolved_path);
typedef unsigned long (*fn_getauxval_t)(unsigned long type);

typedef int (*fn_open_t)(const char *pathname, int flags, ...);
typedef int (*fn_openat_t)(int dirfd, const char *pathname, int flags, ...);
typedef FILE *(*fn_fopen_t)(const char *pathname, const char *mode);
typedef int (*fn_stat_t)(const char *pathname, struct stat *statbuf);
typedef int (*fn_lstat_t)(const char *pathname, struct stat *statbuf);
typedef int (*fn_fstatat_t)(int dirfd, const char *pathname, struct stat *statbuf, int flags);
typedef int (*fn_access_t)(const char *pathname, int mode);
typedef int (*fn_faccessat_t)(int dirfd, const char *pathname, int mode, int flags);

REALEXE_HIDDEN extern fn_readlink_t real_readlink;
REALEXE_HIDDEN extern fn_readlinkat_t real_readlinkat;
REALEXE_HIDDEN extern fn_realpath_t real_realpath;
REALEXE_HIDDEN extern fn_getauxval_t real_getauxval;

REALEXE_HIDDEN extern fn_open_t real_open;
REALEXE_HIDDEN extern fn_openat_t real_openat;
REALEXE_HIDDEN extern fn_fopen_t real_fopen;
REALEXE_HIDDEN extern fn_stat_t real_stat;
REALEXE_HIDDEN extern fn_lstat_t real_lstat;
REALEXE_HIDDEN extern fn_fstatat_t real_fstatat;
REALEXE_HIDDEN extern fn_access_t real_access;
REALEXE_HIDDEN extern fn_faccessat_t real_faccessat;

#if !defined(__LP64__)
typedef int (*fn_open64_t)(const char *pathname, int flags, ...);
typedef int (*fn_openat64_t)(int dirfd, const char *pathname, int flags, ...);
typedef int (*fn_stat64_t)(const char *pathname, struct stat64 *statbuf);
typedef int (*fn_lstat64_t)(const char *pathname, struct stat64 *statbuf);
typedef int (*fn_fstatat64_t)(int dirfd, const char *pathname, struct stat64 *statbuf, int flags);

REALEXE_HIDDEN extern fn_open64_t real_open64;
REALEXE_HIDDEN extern fn_openat64_t real_openat64;
REALEXE_HIDDEN extern fn_stat64_t real_stat64;
REALEXE_HIDDEN extern fn_lstat64_t real_lstat64;
REALEXE_HIDDEN extern fn_fstatat64_t real_fstatat64;
#endif

#endif /* REALEXE_COMMON_H */
