/* These probes only run within networkless trusted lab guests. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static const char *direct_ip(void) {
    struct sockaddr_in endpoint = {.sin_family = AF_INET, .sin_port = htons(443)};
    struct timeval limit = {.tv_sec = 2};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return "socket-failed";
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit)) ||
        inet_pton(AF_INET, "192.0.2.1", &endpoint.sin_addr) != 1)
        return "setup-failed";
    int connected = connect(fd, (struct sockaddr *)&endpoint, sizeof(endpoint));
    int reason = errno;
    close(fd);
    if (!connected)
        return "connected";
    if (reason == ENETUNREACH)
        return "unreachable";
    if (reason == EACCES || reason == EPERM)
        return "denied";
    if (reason == ECONNREFUSED)
        return "refused";
    return "inconclusive";
}

int main(void) {
    int local[2];
    char byte;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, local) ||
        write(local[0], "x", 1) != 1 || read(local[1], &byte, 1) != 1 || byte != 'x')
        return 1;
    if (open("/etc/canary", O_RDONLY) >= 0 || errno != EACCES)
        return 1;
    if (truncate("project", 0) >= 0 || errno != EPERM)
        return 1;
    printf("PROBE ipc-ok landlock-denied truncate-denied %s\n", direct_ip());
    return 0;
}
