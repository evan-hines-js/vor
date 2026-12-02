/* The stick's first stage, built into the kernel image with the root
 * filesystem's verity root hash. It finds the stick's own three partitions
 * by their GPT names, all on one disk, opens the root through dm-verity,
 * mounts it read-only and the data partition under it, and hands over to
 * the root's /init. It refuses to start when it finds the partitions on
 * more than one disk. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/dm-ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define ROOT_NAME "vor-root"
#define VERITY_NAME "vor-verity"
#define DATA_NAME "vor-data"
#define WAIT_TENTHS 300

struct partition {
    char name[64];  /* the kernel's name, such as sda2 */
    char disk[64];  /* the disk it is on, such as sda */
    unsigned major, minor;
};

static void halt(const char *why) {
    printf("vor-stick: %s: %s\n", why, strerror(errno));
    sync();
    reboot(RB_POWER_OFF);
    for (;;) pause();
}

/* The partition whose GPT name is `wanted`; 0 when none is present yet,
 * -1 when partitions of that name sit on more than one disk. */
static int find(const char *wanted, struct partition *found) {
    DIR *blocks = opendir("/sys/class/block");
    if (!blocks) return 0;
    int count = 0;
    struct dirent *entry;
    while ((entry = readdir(blocks))) {
        if (entry->d_name[0] == '.') continue;
        char path[PATH_MAX], line[256];
        snprintf(path, sizeof path, "/sys/class/block/%s/uevent", entry->d_name);
        FILE *uevent = fopen(path, "r");
        if (!uevent) continue;
        int match = 0;
        unsigned major = 0, minor = 0;
        while (fgets(line, sizeof line, uevent)) {
            line[strcspn(line, "\n")] = 0;
            if (strncmp(line, "PARTNAME=", 9) == 0 && strcmp(line + 9, wanted) == 0) match = 1;
            sscanf(line, "MAJOR=%u", &major);
            sscanf(line, "MINOR=%u", &minor);
        }
        fclose(uevent);
        if (!match) continue;
        snprintf(path, sizeof path, "/sys/class/block/%s", entry->d_name);
        char real[PATH_MAX];
        if (!realpath(path, real)) continue;
        char *last = strrchr(real, '/');
        if (!last) continue;
        *last = 0;
        const char *disk = strrchr(real, '/');
        count++;
        snprintf(found->name, sizeof found->name, "%s", entry->d_name);
        snprintf(found->disk, sizeof found->disk, "%s", disk ? disk + 1 : real);
        found->major = major;
        found->minor = minor;
    }
    closedir(blocks);
    return count > 1 ? -1 : count;
}

static void dm_header(struct dm_ioctl *io, size_t size, const char *name) {
    memset(io, 0, size);
    io->version[0] = DM_VERSION_MAJOR;
    io->version[1] = 0;
    io->version[2] = 0;
    io->data_size = size;
    io->data_start = sizeof *io;
    snprintf(io->name, sizeof io->name, "%s", name);
}

/* Open `root` as /dev/dm-0 through dm-verity, checked against ROOT_HASH. */
static void open_verity(const struct partition *root, const struct partition *verity) {
    int control = open("/dev/mapper/control", O_RDWR);
    if (control < 0) halt("device mapper");
    static char buffer[16384] __attribute__((aligned(8)));
    struct dm_ioctl *io = (struct dm_ioctl *)buffer;

    dm_header(io, sizeof buffer, "vor-root");
    if (ioctl(control, DM_DEV_CREATE, io) < 0) halt("create the verified root");

    char params[512];
    snprintf(params, sizeof params, "1 %u:%u %u:%u 4096 4096 %s 0 sha256 %s %s",
             root->major, root->minor, verity->major, verity->minor,
             DATA_BLOCKS, ROOT_HASH, SALT);
    dm_header(io, sizeof buffer, "vor-root");
    io->flags = DM_READONLY_FLAG;
    io->target_count = 1;
    struct dm_target_spec *target = (struct dm_target_spec *)(buffer + sizeof *io);
    target->sector_start = 0;
    target->length = strtoull(DATA_BLOCKS, NULL, 10) * 8;
    snprintf(target->target_type, sizeof target->target_type, "verity");
    char *text = (char *)(target + 1);
    snprintf(text, sizeof buffer - (size_t)(text - buffer), "%s", params);
    target->next = 0;
    if (ioctl(control, DM_TABLE_LOAD, io) < 0) halt("load the verity table");

    dm_header(io, sizeof buffer, "vor-root");
    if (ioctl(control, DM_DEV_SUSPEND, io) < 0) halt("start the verified root");
    close(control);
}

int main(void) {
    mkdir("/dev", 0755);
    if (mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, "mode=0755") != 0) halt("/dev");
    int console = open("/dev/console", O_RDWR);
    if (console >= 0) {
        dup2(console, STDOUT_FILENO);
        dup2(console, STDERR_FILENO);
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    mkdir("/sys", 0755);
    if (mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0) halt("/sys");

    struct partition root, verity, data;
    int found = 0;
    for (int tenth = 0; tenth < WAIT_TENTHS; tenth++) {
        int r = find(ROOT_NAME, &root), v = find(VERITY_NAME, &verity), d = find(DATA_NAME, &data);
        if (r < 0 || v < 0 || d < 0) {
            errno = EEXIST;
            halt("found Vor stick partitions on more than one disk; plug in one Vor stick only");
        }
        if (r && v && d) { found = 1; break; }
        usleep(100000);
    }
    if (!found) {
        errno = ENOENT;
        halt("could not find this stick's partitions");
    }
    if (strcmp(root.disk, verity.disk) != 0 || strcmp(root.disk, data.disk) != 0) {
        errno = EXDEV;
        halt("this stick's partitions are not on one disk");
    }
    printf("vor-stick: stick found on %s\n", root.disk);

    open_verity(&root, &verity);
    mkdir("/root", 0755);
    for (int tenth = 0; access("/dev/dm-0", F_OK) != 0 && tenth < 50; tenth++) usleep(100000);
    if (mount("/dev/dm-0", "/root", "squashfs", MS_RDONLY | MS_NODEV | MS_NOSUID, NULL) != 0)
        halt("mount the verified root");

    char device[64];
    snprintf(device, sizeof device, "/dev/%s", data.name);
    if (mount(device, "/root/home/vor", "ext4", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0)
        halt("mount the data partition");
    printf("vor-stick: root verified, data mounted\n");

    umount2("/sys", MNT_DETACH);
    umount2("/dev", MNT_DETACH);
    if (chdir("/root") != 0) halt("enter the root");
    if (mount(".", "/", NULL, MS_MOVE, NULL) != 0) halt("move the root");
    if (chroot(".") != 0 || chdir("/") != 0) halt("switch to the root");
    char *const argv[] = {"/init", NULL};
    execv("/init", argv);
    halt("start the root's init");
    return 1;
}
