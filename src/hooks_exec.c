#include "common.h"

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>

extern char **environ;

#define MAX_WRAP_ARGS 512
#define MAX_WRAP_ENVS 512

static const char *find_env_value(char *const envp[], const char *key) {
    if (!envp) return NULL;
    size_t klen = strlen(key);
    for (size_t i = 0; envp[i] != NULL; i++) {
        if (strncmp(envp[i], key, klen) == 0 && envp[i][klen] == '=') {
            return envp[i] + klen + 1;
        }
    }
    return NULL;
}

static int make_absolute_path(const char *path, char *out, size_t out_size) {
    if (!path || path[0] == '\0') return 0;

    if (path[0] == '/') {
        size_t len = strlen(path);
        if (len >= out_size) return 0;
        memcpy(out, path, len + 1);
        return 1;
    }

    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd))) {
        return 0;
    }

    size_t cwd_len = strlen(cwd);
    size_t path_len = strlen(path);
    int need_slash = (cwd_len > 0 && cwd[cwd_len - 1] != '/') ? 1 : 0;

    if (cwd_len + (size_t)need_slash + path_len >= out_size) {
        return 0;
    }

    memcpy(out, cwd, cwd_len);
    if (need_slash) {
        out[cwd_len] = '/';
    }
    memcpy(out + cwd_len + need_slash, path, path_len + 1);
    return 1;
}

static int resolve_exec_path(const char *file, int search_path, char *const envp[],
                             char *out, size_t out_size) {
    if (!file || file[0] == '\0') return 0;

    if (!search_path || strchr(file, '/') != NULL) {
        return make_absolute_path(file, out, out_size);
    }

    const char *path_env = find_env_value(envp, "PATH");
    if (!path_env) path_env = find_env_value(environ, "PATH");
    if (!path_env) path_env = "/system/bin:/vendor/bin";

    size_t file_len = strlen(file);
    const char *p = path_env;

    while (*p != '\0') {
        const char *colon = strchr(p, ':');
        size_t dir_len = colon ? (size_t)(colon - p) : strlen(p);

        char candidate[PATH_MAX];
        if (dir_len == 0) {
            if (file_len + 2 < sizeof(candidate)) {
                candidate[0] = '.';
                candidate[1] = '/';
                memcpy(candidate + 2, file, file_len + 1);
            } else {
                candidate[0] = '\0';
            }
        } else if (dir_len + 1 + file_len < sizeof(candidate)) {
            memcpy(candidate, p, dir_len);
            candidate[dir_len] = '/';
            memcpy(candidate + dir_len + 1, file, file_len + 1);
        } else {
            candidate[0] = '\0';
        }

        if (candidate[0] != '\0' && real_access && real_stat) {
            struct stat st;
            if (real_access(candidate, X_OK) == 0 &&
                real_stat(candidate, &st) == 0 &&
                S_ISREG(st.st_mode)) {
                return make_absolute_path(candidate, out, out_size);
            }
        }

        if (!colon) break;
        p = colon + 1;
    }

    return 0;
}

/* بازگشت: 0 = قابل بسته‌بندی با لینکر نیست، 1 = ELF 32-bit، 2 = ELF 64-bit */
static int inspect_target_elf(const char *abs_path) {
    if (!abs_path || realexe_is_linker_name(abs_path) || !real_openat) {
        return 0;
    }

    int fd = real_openat(AT_FDCWD, abs_path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return 0;

    unsigned char ehdr[20];
    ssize_t n = read(fd, ehdr, sizeof(ehdr));
    close(fd);

    if (n < (ssize_t)sizeof(ehdr)) {
        return 0;
    }

    /* بررسی Magic Number فایل ELF */
    if (ehdr[0] != 0x7f || ehdr[1] != 'E' || ehdr[2] != 'L' || ehdr[3] != 'F') {
        return 0;
    }

    /* نوع ELF باید ET_DYN (3) یعنی PIE Executable باشد */
    uint16_t e_type = (uint16_t)ehdr[16] | ((uint16_t)ehdr[17] << 8);
    if (e_type != 3) {
        return 0;
    }

    /* کلاس معماری: 1 = 32-bit، 2 = 64-bit */
    if (ehdr[4] == 1) return 1;
    if (ehdr[4] == 2) return 2;

    return 0;
}

static size_t build_child_envp(char *const src_envp[], int elf_class,
                               char **out_envp, size_t max_envs,
                               char *ld_buf, size_t ld_buf_size) {
    char *const *in = src_envp ? src_envp : environ;
    size_t out_idx = 0;
    int has_ld_preload = 0;

    const char *override_lib = NULL;
    if (elf_class == 1 && g_realexe_lib32[0] != '\0') {
        override_lib = g_realexe_lib32;
    } else if (elf_class == 2 && g_realexe_lib64[0] != '\0') {
        override_lib = g_realexe_lib64;
    }

    if (in) {
        for (size_t i = 0; in[i] != NULL && out_idx + 2 < max_envs; i++) {
            /* حذف REALEXE_PATH والد تا فرزند آدرس خودش را پیدا کند */
            if (strncmp(in[i], "REALEXE_PATH=", 13) == 0) {
                continue;
            }
            if (strncmp(in[i], "LD_PRELOAD=", 11) == 0) {
                has_ld_preload = 1;
                if (override_lib) {
                    snprintf(ld_buf, ld_buf_size, "LD_PRELOAD=%s", override_lib);
                    out_envp[out_idx++] = ld_buf;
                    continue;
                }
            }
            out_envp[out_idx++] = in[i];
        }
    }

    if (!has_ld_preload && out_idx + 1 < max_envs) {
        const char *lib = override_lib ? override_lib : (g_ld_preload[0] ? g_ld_preload : NULL);
        if (lib) {
            snprintf(ld_buf, ld_buf_size, "LD_PRELOAD=%s", lib);
            out_envp[out_idx++] = ld_buf;
        }
    }

    out_envp[out_idx] = NULL;
    return out_idx;
}

static int prepare_linker_invocation(const char *file, int search_path,
                                     char *const orig_argv[], char *const orig_envp[],
                                     const char **out_linker, char *abs_path_buf,
                                     char **new_argv, char **new_envp, char *ld_buf) {
    if (!g_wrap_children || !orig_argv) return 0;

    if (!resolve_exec_path(file, search_path, orig_envp, abs_path_buf, PATH_MAX)) {
        return 0;
    }

    int elf_class = inspect_target_elf(abs_path_buf);
    if (elf_class == 0) {
        return 0;
    }

    *out_linker = (elf_class == 2) ? "/system/bin/linker64" : "/system/bin/linker";

    size_t argc = 0;
    while (orig_argv[argc] != NULL) {
        argc++;
        if (argc >= MAX_WRAP_ARGS - 2) {
            return 0;
        }
    }

    new_argv[0] = (char *)(*out_linker);
    new_argv[1] = abs_path_buf;
    for (size_t i = 1; i <= argc; i++) {
        new_argv[i + 1] = orig_argv[i];
    }

    build_child_envp(orig_envp, elf_class, new_envp, MAX_WRAP_ENVS, ld_buf, PATH_MAX + 16);
    return 1;
}

REALEXE_EXPORT
int execve(const char *pathname, char *const argv[], char *const envp[]) {
    REALEXE_REQUIRE_SYMBOL(real_execve, -1);

    const char *linker_path = NULL;
    char abs_path[PATH_MAX];
    char *new_argv[MAX_WRAP_ARGS];
    char *new_envp[MAX_WRAP_ENVS];
    char ld_buf[PATH_MAX + 16];

    if (prepare_linker_invocation(pathname, 0, argv, envp, &linker_path,
                                  abs_path, new_argv, new_envp, ld_buf)) {
        return real_execve(linker_path, new_argv, new_envp);
    }

    return real_execve(pathname, argv, envp);
}

REALEXE_EXPORT
int execv(const char *pathname, char *const argv[]) {
    return execve(pathname, argv, environ);
}

REALEXE_EXPORT
int execvp(const char *file, char *const argv[]) {
    REALEXE_REQUIRE_SYMBOL(real_execvp, -1);
    REALEXE_REQUIRE_SYMBOL(real_execve, -1);

    const char *linker_path = NULL;
    char abs_path[PATH_MAX];
    char *new_argv[MAX_WRAP_ARGS];
    char *new_envp[MAX_WRAP_ENVS];
    char ld_buf[PATH_MAX + 16];

    if (prepare_linker_invocation(file, 1, argv, environ, &linker_path,
                                  abs_path, new_argv, new_envp, ld_buf)) {
        return real_execve(linker_path, new_argv, new_envp);
    }

    return real_execvp(file, argv);
}

REALEXE_EXPORT
int execvpe(const char *file, char *const argv[], char *const envp[]) {
    REALEXE_REQUIRE_SYMBOL(real_execvpe, -1);
    REALEXE_REQUIRE_SYMBOL(real_execve, -1);

    const char *linker_path = NULL;
    char abs_path[PATH_MAX];
    char *new_argv[MAX_WRAP_ARGS];
    char *new_envp[MAX_WRAP_ENVS];
    char ld_buf[PATH_MAX + 16];

    if (prepare_linker_invocation(file, 1, argv, envp, &linker_path,
                                  abs_path, new_argv, new_envp, ld_buf)) {
        return real_execve(linker_path, new_argv, new_envp);
    }

    return real_execvpe(file, argv, envp);
}

static int collect_varargs_and_exec(const char *file, const char *arg0, va_list ap,
                                    int search_path, int has_envp) {
    char *argv[MAX_WRAP_ARGS];
    size_t i = 0;

    argv[i++] = (char *)arg0;
    if (arg0 != NULL) {
        while (i < MAX_WRAP_ARGS - 1) {
            char *next = va_arg(ap, char *);
            argv[i++] = next;
            if (next == NULL) break;
        }
        argv[MAX_WRAP_ARGS - 1] = NULL;
    }

    if (has_envp) {
        char *const *envp = va_arg(ap, char *const *);
        return execve(file, argv, envp);
    }
    return search_path ? execvp(file, argv) : execv(file, argv);
}

REALEXE_EXPORT
int execl(const char *pathname, const char *arg, ...) {
    va_list ap;
    va_start(ap, arg);
    int ret = collect_varargs_and_exec(pathname, arg, ap, 0, 0);
    va_end(ap);
    return ret;
}

REALEXE_EXPORT
int execlp(const char *file, const char *arg, ...) {
    va_list ap;
    va_start(ap, arg);
    int ret = collect_varargs_and_exec(file, arg, ap, 1, 0);
    va_end(ap);
    return ret;
}

REALEXE_EXPORT
int execle(const char *pathname, const char *arg, ...) {
    va_list ap;
    va_start(ap, arg);
    int ret = collect_varargs_and_exec(pathname, arg, ap, 0, 1);
    va_end(ap);
    return ret;
}

#if REALEXE_HAS_POSIX_SPAWN
REALEXE_EXPORT
int posix_spawn(pid_t *pid, const char *path,
                const posix_spawn_file_actions_t *file_actions,
                const posix_spawnattr_t *attrp,
                char *const argv[], char *const envp[]) {
    realexe_ensure_init();
    if (!real_posix_spawn) return ENOSYS;

    const char *linker_path = NULL;
    char abs_path[PATH_MAX];
    char *new_argv[MAX_WRAP_ARGS];
    char *new_envp[MAX_WRAP_ENVS];
    char ld_buf[PATH_MAX + 16];

    if (real_posix_spawn &&
        prepare_linker_invocation(path, 0, argv, envp, &linker_path,
                                  abs_path, new_argv, new_envp, ld_buf)) {
        return real_posix_spawn(pid, linker_path, file_actions, attrp, new_argv, new_envp);
    }

    return real_posix_spawn(pid, path, file_actions, attrp, argv, envp);
}

REALEXE_EXPORT
int posix_spawnp(pid_t *pid, const char *file,
                 const posix_spawn_file_actions_t *file_actions,
                 const posix_spawnattr_t *attrp,
                 char *const argv[], char *const envp[]) {
    realexe_ensure_init();
    if (!real_posix_spawnp) return ENOSYS;

    const char *linker_path = NULL;
    char abs_path[PATH_MAX];
    char *new_argv[MAX_WRAP_ARGS];
    char *new_envp[MAX_WRAP_ENVS];
    char ld_buf[PATH_MAX + 16];

    if (real_posix_spawn &&
        prepare_linker_invocation(file, 1, argv, envp, &linker_path,
                                  abs_path, new_argv, new_envp, ld_buf)) {
        return real_posix_spawn(pid, linker_path, file_actions, attrp, new_argv, new_envp);
    }

    return real_posix_spawnp(pid, file, file_actions, attrp, argv, envp);
}
#endif
