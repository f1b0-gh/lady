/* Private, single-VM runtime for the OpenShell 0.1.10 Linux VM launcher.
 * The launcher forks after configuration. Only execve runs in the child.
 * No implicit networking, host-initiated channel or virtiofs entry point. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static bool active, configured, remount, disabled, vsock, ready;
static char root[4096], overlay[4096], image[4096], channel[108];
static char launcher[4096];
static char entries[16][512];
static char *args[26] = {"/usr/bin/python3", "-I", "-B", launcher, root,
                         overlay, image, channel};
static char *environment[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", NULL};

static int once(char *slot, size_t capacity, const char *path) {
    if (*slot || *path != '/' || strlen(path) >= capacity) return -1;
    memcpy(slot, path, strlen(path) + 1);
    return 0;
}

int krun_init_log(int fd, uint32_t level, uint32_t style, uint32_t options) {
    return fd == -1 && level <= 5 && !style && options == 1 ? 0 : -1;
}

int krun_create_ctx(void) {
    const char *runtime = getenv("OPENSHELL_VM_RUNTIME_DIR");
    const char suffix[] = "/../launch.py";
    if (active || !runtime || *runtime != '/' ||
        strlen(runtime) > sizeof(launcher) - sizeof(suffix)) return -1;
    memcpy(launcher, runtime, strlen(runtime));
    memcpy(launcher + strlen(runtime), suffix, sizeof(suffix));
    active = true;
    return 1;
}

int krun_free_ctx(uint32_t id) {
    ready = false;
    return id == 1 ? 0 : -1;
}

int krun_set_vm_config(uint32_t id, uint8_t cpus, uint32_t ram) {
    configured = active && id == 1 && cpus == 1 && ram == 384;
    return configured ? 0 : -1;
}

int krun_add_disk(uint32_t id, const char *name, const char *path, bool ro) {
    if (id != 1 || !configured || remount) return -1;
    if (!strcmp(name, "root") && ro) return once(root, sizeof(root), path);
    if (!strcmp(name, "overlay") && !ro) return once(overlay, sizeof(overlay), path);
    if (!strcmp(name, "image") && ro) return once(image, sizeof(image), path);
    return -1;
}

int krun_set_root_disk_remount(uint32_t id, const char *dev, const char *fs, const char *opts) {
    remount = id == 1 && *root && *overlay && !strcmp(dev, "/dev/vda") &&
              !strcmp(fs, "ext4") && !strcmp(opts, "ro");
    return remount ? 0 : -1;
}

int krun_set_workdir(uint32_t id, const char *path) {
    return id == 1 && !strcmp(path, "/") ? 0 : -1;
}

int krun_disable_implicit_vsock(uint32_t id) {
    disabled = id == 1;
    return disabled ? 0 : -1;
}

int krun_add_vsock(uint32_t id, uint32_t features) {
    vsock = disabled && id == 1 && !features;
    return vsock ? 0 : -1;
}

int krun_add_vsock_port2(uint32_t id, uint32_t port, const char *path, bool listen) {
    if (id != 1 || !vsock || port != 5500 || listen) return -1;
    return once(channel, sizeof(channel), path);
}

int krun_set_console_output(uint32_t id, const char *path) {
    /* Never forward guest console bytes into gateway logs. */
    return id == 1 && *path == '/' ? 0 : -1;
}

int krun_set_exec(uint32_t id, const char *path, const char *const *argv,
                  const char *const *env) {
    if (id != 1 || ready || !remount || !vsock || *argv ||
        strcmp(path, "/srv/openshell-vm-sandbox-init.sh")) return -1;
    for (size_t i = 0; env[i]; ++i) {
        if (i >= 16 || strlen(env[i]) >= sizeof(entries[i])) return -1;
        memcpy(entries[i], env[i], strlen(env[i]) + 1);
        args[8 + i] = entries[i];
    }
    ready = true;
    return 0;
}

int krun_start_enter(uint32_t id) {
    if (id == 1 && ready) execve(args[0], args, environment);
    return -1;
}
