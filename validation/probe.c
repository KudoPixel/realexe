#include <unistd.h>

int main(void) {
    static const char message[] = "probe: main reached\n";
    char path[4096];
    (void)write(STDOUT_FILENO, message, sizeof(message) - 1);
    ssize_t n = readlink("/proc/self/exe", path, sizeof(path));
    if (n < 0) return 1;
    if (write(STDOUT_FILENO, path, (size_t)n) != n) return 2;
    (void)write(STDOUT_FILENO, "\n", 1);
    return 0;
}
