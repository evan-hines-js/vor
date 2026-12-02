/* The root's /init, started by stage 1 with the verified root mounted and
 * the data partition at /home/vor. It mounts what userspace needs, reports
 * which socket families the kernel offers, starts udev and the seat
 * daemon as root, then runs the compositor with Vor as its one client as
 * the user vor, and powers off when Vor ends. Every program path is fixed
 * at build time. */
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define VOR_UID 1000
#define VOR_GID 1000

static void say(const char *what) { printf("vor-stick: %s\n", what); }

static void halt(void) {
    say("powering off");
    sync();
    reboot(RB_POWER_OFF);
    for (;;) pause();
}

static void fail(const char *what) {
    printf("vor-stick: %s failed: %s\n", what, strerror(errno));
    halt();
}

static void need_mount(const char *type, const char *target, unsigned long flags, const char *data) {
    if (mount(type, target, type, flags, data) != 0) fail(target);
}

static void report(const char *name, int family) {
    int fd = socket(family, SOCK_STREAM, 0);
    if (fd < 0) {
        printf("vor-stick: socket(%s) refused: %s\n", name, strerror(errno));
    } else {
        printf("vor-stick: socket(%s) OPENED\n", name);
        close(fd);
    }
}

/* Start `argv` with `envp`, as the user vor when `as_vor`. */
static pid_t start(char *const argv[], char *const envp[], int as_vor) {
    pid_t pid = fork();
    if (pid < 0) fail("fork");
    if (pid == 0) {
        if (as_vor) {
            gid_t groups[] = {VOR_GID};
            if (setgroups(1, groups) != 0 || setgid(VOR_GID) != 0 || setuid(VOR_UID) != 0) {
                printf("vor-stick: dropping to vor failed: %s\n", strerror(errno));
                _exit(126);
            }
        }
        execve(argv[0], argv, envp);
        printf("vor-stick: exec %s failed: %s\n", argv[0], strerror(errno));
        _exit(127);
    }
    return pid;
}

static int run(char *const argv[], char *const envp[], int as_vor) {
    int status = 0;
    pid_t pid = start(argv, envp, as_vor);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return status;
}

int main(void) {
    const unsigned long quiet = MS_NOSUID | MS_NODEV | MS_NOEXEC;
    need_mount("devtmpfs", "/dev", MS_NOSUID | MS_NOEXEC, "mode=0755");
    int console = open("/dev/console", O_RDWR);
    if (console >= 0) {
        dup2(console, STDIN_FILENO);
        dup2(console, STDOUT_FILENO);
        dup2(console, STDERR_FILENO);
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    say("init running");
    mkdir("/dev/shm", 01777);
    need_mount("tmpfs", "/dev/shm", quiet, "mode=1777");
    need_mount("proc", "/proc", quiet, "hidepid=2");
    need_mount("sysfs", "/sys", quiet, NULL);
    need_mount("tmpfs", "/run", quiet, "mode=0755");
    need_mount("tmpfs", "/tmp", quiet, "mode=1777");
    report("AF_INET", AF_INET);
    report("AF_INET6", AF_INET6);
    report("AF_UNIX", AF_UNIX);

    char *const plain[] = {NULL};
    char *const udevd[] = {UDEVD, "--daemon", NULL};
    if (run(udevd, plain, 0) != 0) fail("udevd");
    char *const trigger[] = {UDEVADM, "trigger", "--action=add", NULL};
    run(trigger, plain, 0);
    char *const settle[] = {UDEVADM, "settle", NULL};
    run(settle, plain, 0);
    say("devices settled");

    /* The seat daemon hands the screen and input devices to vor's
     * compositor; its socket is open to the vor group alone. */
    char *const seat_env[] = {"SEATD_VTBOUND=0", NULL};
    char *const seatd[] = {SEATD, "-g", "vor", NULL};
    start(seatd, seat_env, 0);
    for (int tries = 0; tries < 100 && access("/run/seatd.sock", F_OK) != 0; tries++) usleep(50000);
    say("seat up");

    mkdir("/run/vor", 0700);
    if (chown("/run/vor", VOR_UID, VOR_GID) != 0) fail("/run/vor");
    char *const session[] = {
        "HOME=/home/vor",
        "XDG_RUNTIME_DIR=/run/vor",
        "FONTCONFIG_FILE=" FONTS_CONF,
        "WLR_RENDERER=pixman",
        "LIBSEAT_BACKEND=seatd",
        "GDK_BACKEND=wayland",
        "NO_AT_BRIDGE=1",
        "GTK_A11Y=none",
        "LIBGL_ALWAYS_SOFTWARE=1",
        "WEBKIT_DISABLE_DMABUF_RENDERER=1",
        "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1",
        NULL,
    };
    char *const compositor[] = {CAGE, "--", VOR, NULL};
    say("starting Vor");
    int status = run(compositor, session, 1);
    printf("vor-stick: Vor ended with status %d\n", status);
    halt();
    return 1;
}
