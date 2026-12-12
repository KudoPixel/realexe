#include "common.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

static ssize_t copy_real_exe_to_buf(char *buf, size_t bufsiz) {
    if (!buf && bufsiz > 0) {
        errno = EFAULT;
        return -1;
    }
    size_t copy_len = g_real_exe_len < bufsiz ? g_real_exe_len : bufsiz;
    if (copy_len > 0) {
        memcpy(buf, g_real_exe, copy_len);
    }
    return (ssize_t)copy_len;
}

REALEXE_EXPORT
ssize_t readlink(const char *pathname, char *buf, size_t bufsiz) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    if (realexe_is_proc_exe(AT_FDCWD, pathname)) {
        return copy_real_exe_to_buf(buf, bufsiz);
    }
    return real_readlink(pathname, buf, bufsiz);
}

REALEXE_EXPORT
ssize_t readlinkat(int dirfd, const char *pathname, char *buf, size_t bufsiz) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    if (realexe_is_proc_exe(dirfd, pathname)) {
        return copy_real_exe_to_buf(buf, bufsiz);
    }
    return real_readlinkat(dirfd, pathname, buf, bufsiz);
}

REALEXE_EXPORT
ssize_t __readlink_chk(const char *pathname, char *buf, size_t len, size_t buflen) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    if (len > buflen) {
        abort();
    }
    if (realexe_is_proc_exe(AT_FDCWD, pathname)) {
        return copy_real_exe_to_buf(buf, len);
    }
    return real_readlink(pathname, buf, len);
}

REALEXE_EXPORT
ssize_t __readlinkat_chk(int dirfd, const char *pathname, char *buf, size_t len, size_t buflen) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    if (len > buflen) {
        abort();
    }
    if (realexe_is_proc_exe(dirfd, pathname)) {
        return copy_real_exe_to_buf(buf, len);
    }
    return real_readlinkat(dirfd, pathname, buf, len);
}

REALEXE_EXPORT
char *realpath(const char *path, char *resolved_path) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    if (realexe_is_proc_exe(AT_FDCWD, path)) {
        if (resolved_path) {
            memcpy(resolved_path, g_real_exe, g_real_exe_len + 1);
            return resolved_path;
        }
        return strdup(g_real_exe);
    }
    return real_realpath(path, resolved_path);
}

REALEXE_EXPORT
unsigned long getauxval(unsigned long type) {
    REALEXE_TRACE_HOOK();
    realexe_ensure_init();

    if (type == AT_EXECFN && g_real_exe_ready) {
        return (unsigned long)(uintptr_t)g_real_exe;
    }
    return real_getauxval(type);
}
