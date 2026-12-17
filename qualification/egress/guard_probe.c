/* Run as the sole allowed ELF in a disposable OpenShell image. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    pid_t pid = fork();
    if (pid < 0)
        return 1;
    if (!pid) {
        char *const shell[] = {"/bin/sh", "-c", "exit 2", NULL};
        execv(shell[0], shell);
        if (errno != EACCES)
            _exit(3);
        int fd = open("/bin/sh", O_PATH);
        if (fd < 0 || execveat(fd, "", shell, environ, AT_EMPTY_PATH) != -1 || errno != EPERM)
            _exit(4);
        if (memfd_create("probe", 0) != -1 || errno != EPERM)
            _exit(5);
        _exit(0);
    }
    int status;
    return waitpid(pid, &status, 0) == pid && status == 0 ? 0 : 6;
}
