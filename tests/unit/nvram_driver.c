/* Exercise the guest API on ordinary files without mounting a tmpfs. With "ops"
   as the first argument: a command line tool for the tests that need the real
   mount and several processes. */
#define _GNU_SOURCE
#include <assert.h>
#include <signal.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#ifndef MOUNT_POINT
#define MOUNT_POINT "nvram/"
#endif
#define OVERRIDE_POINT "overrides/"
#ifdef NO_FTOK
/* a guest libc without ftok: the weak symbol of nvram.c stays undefined */
#define ftok ftok_missing_in_libc
#endif
#include "../../sources/libnvram/nvram.c"

#ifdef BROKEN_TABLE
/* a firmware symbol of that name which has another layout */
const char *router_defaults[] = { "from_table", "yes", (const char *)8, "", NULL, NULL };
#endif

static int lock_id(void) {
    return ftok ? semget(ftok(MOUNT_POINT, IPC_KEY), 1, 0) : -1;
}

/* A stderr that looks at the lock and at the signal mask whenever the library
   prints. Which of the two values means "held" is settled at the end. */
static int lock_seen[2], blocked_seen;

static ssize_t look_at_lock(void *cookie, const char *data, size_t size) {
    sigset_t blocked;
    int id = lock_id(), value = id < 0 ? -1 : semctl(id, 0, GETVAL);
    if (value == 0 || value == 1) lock_seen[value]++;
    sigprocmask(SIG_BLOCK, NULL, &blocked);
    blocked_seen += sigismember(&blocked, SIGTERM);
    return (ssize_t)size;
}

static void use_nvram(int sig) {
    char buf[16];
    nvram_get_buf("lan_if", buf, sizeof(buf));
}

/* One process triggers the initialization while another one sets the value
   that comes last in the defaults. Counts the rounds in which that value got lost, and the
   rounds that did not end with exactly one mount. */
static void race(int rounds) {
    int lost = 0, mounts = 0;
    for (int i = 0; i < rounds; i++) {
        int go[2], status;
        char byte;
        while (umount2(MOUNT_POINT, 0) == 0) continue;
        assert(pipe(go) == 0);
        for (int child = 0; child < 2; child++) {
            if (fork() == 0) {
                close(go[1]);
                if (read(go[0], &byte, 1) == 0 && child) {
                    usleep(100 * (i % 40));
                    nvram_set("lan9_ifnames", "mine");
                } else use_nvram(0);
                _exit(0);
            }
        }
        close(go[0]);
        close(go[1]);
        while (wait(&status) > 0) assert(status == 0);
        FILE *f = fopen(MOUNT_POINT "lan9_ifnames", "r");
        char value[32] = "";
        if (f) {
            if (!fgets(value, sizeof(value), f)) value[0] = 0;
            fclose(f);
        }
        lost += strcmp(value, "mine") != 0;
        int count = 0;
        while (umount2(MOUNT_POINT, 0) == 0) count++;
        mounts += count != 1;
    }
    printf("lost=%d mounts=%d\n", lost, mounts);
}

/* One operation per argument, op[=key[=value]], and one line of output each. */
static int ops(int argc, char **argv) {
    for (int i = 0; i < argc; i++) {
        char *op = argv[i], *key = strchr(op, '='), *val = NULL, buf[600];
        if (key) {
            *key++ = '\0';
            if ((val = strchr(key, '='))) *val++ = '\0';
        }
        if (!strcmp(op, "plain")) printf("%d\n", init = 1);     /* no mount, no defaults */
        else if (!strcmp(op, "init")) printf("%d\n", nvram_init());
        else if (!strcmp(op, "load")) printf("%d\n", nvram_load());
        else if (!strcmp(op, "acos")) printf("%d\n", acosNvramConfig_init(NULL));
        else if (!strcmp(op, "envram")) printf("%d\n", envram_load());
        else if (!strcmp(op, "clear")) printf("%d\n", nvram_clear());
        else if (!strcmp(op, "reset")) printf("%d\n", nvram_reset());
        else if (!strcmp(op, "commit")) printf("%d\n", nvram_commit());
        else if (!strcmp(op, "set")) printf("%d\n", nvram_set(key, val));
        else if (!strcmp(op, "setf")) printf("%d\n", nvram_setf(key, "%s", val));
        else if (!strcmp(op, "unset")) printf("%d\n", nvram_unset(key));
        else if (!strcmp(op, "match")) printf("%d\n", nvram_match(key, val));
        else if (!strcmp(op, "setint")) printf("%d\n", nvram_set_int(key, atoi(val)));
        else if (!strcmp(op, "getint")) printf("%d\n", nvram_get_int(key));
        else if (!strcmp(op, "listadd")) printf("%d\n", nvram_list_add(key, val));
        else if (!strcmp(op, "listdel")) printf("%d\n", nvram_list_del(key, val));
        else if (!strcmp(op, "get")) {
            char *got = nvram_get(key);
            puts(got ? got : "(null)");
            free(got);
        } else if (!strcmp(op, "buf")) {
            strcpy(buf, "untouched");
            int ret = nvram_get_buf(key, buf, sizeof(buf));
            printf("%d %s\n", ret, buf);
        } else if (!strcmp(op, "apmibset")) {
            int32_t number = atoi(val);
            printf("%d\n", apmib_set(atoi(key), &number));
        } else if (!strcmp(op, "apmibget")) {
            int32_t number = -99;
            int ret = apmib_get(atoi(key), &number);
            printf("%d %d\n", ret, number);
        } else if (!strcmp(op, "count")) {
            char all[8192];
            int entries = 0, ret = nvram_getall(all, sizeof(all));
            for (char *p = all; *p; p += strlen(p) + 1) entries++;
            printf("%d %d\n", ret, entries);
        } else if (!strcmp(op, "race")) race(atoi(key));
        else if (!strcmp(op, "watch")) {
            stderr = fopencookie(NULL, "w", (cookie_io_functions_t){ .write = look_at_lock });
            assert(stderr);
            setvbuf(stderr, NULL, _IONBF, 0);
            puts("watching");
        } else if (!strcmp(op, "watched")) {
            int idle = semctl(lock_id(), 0, GETVAL);
            assert(idle == 0 || idle == 1);
            printf("printed=%d held=%d blocked=%d\n", lock_seen[idle] > 0, lock_seen[!idle], blocked_seen);
        } else if (!strcmp(op, "signals")) {
            /* a handler that uses NVRAM interrupts NVRAM functions */
            struct sigaction action = { .sa_handler = use_nvram };
            struct itimerval often = { { 0, 500 }, { 0, 500 } }, off = { { 0, 0 }, { 0, 0 } };
            assert(sigaction(SIGALRM, &action, NULL) == 0);
            assert(setitimer(ITIMER_REAL, &often, NULL) == 0);
            for (int n = 0; n < 4000; n++) assert(nvram_set("counter", "1") == E_SUCCESS);
            assert(setitimer(ITIMER_REAL, &off, NULL) == 0);
            puts("survived");
        } else assert(!"unknown operation");
        fflush(stdout);
    }
    return 0;
}

int main(int argc, char **argv) {
    char buf[600];
    char value[301];
    if (argc > 1 && !strcmp(argv[1], "ops")) return ops(argc - 2, argv + 2);
    init = 1;
    assert(mkdir(MOUNT_POINT, 0700) == 0);
    assert(nvram_set_default_image() == E_SUCCESS); /* optional directory */
    assert(mkdir(OVERRIDE_POINT, 0700) == 0);
    assert(nvram_set_default_image() == E_SUCCESS);
    FILE *override = fopen(OVERRIDE_POINT "key", "wb");
    assert(override && fputs("value", override) >= 0 && fclose(override) == 0);
    assert(mkdir(MOUNT_POINT "key", 0700) == 0);
    assert(nvram_set_default_image() == E_FAILURE);
    assert(rmdir(MOUNT_POINT "key") == 0);
    assert(nvram_set_default_image() == E_SUCCESS && nvram_match("key", "value"));
    assert(symlink("key", OVERRIDE_POINT "alias") == 0);
    assert(nvram_set_default_image() == E_FAILURE);
    assert(access(MOUNT_POINT "alias", F_OK) != 0);
    assert(unlink(OVERRIDE_POINT "alias") == 0);
    assert(unlink(MOUNT_POINT "key") == 0);
    assert(symlink("../overrides/key", MOUNT_POINT "key") == 0);
    assert(nvram_set_default_image() == E_FAILURE);
    assert(unlink(MOUNT_POINT "key") == 0);
    assert(nvram_set_default_image() == E_SUCCESS && nvram_match("key", "value"));
    assert(nvram_set("key", "") == E_SUCCESS);
    /* the list ends with an empty entry, which needs room as well */
    assert(nvram_getall(buf, 5) == E_FAILURE);
    assert(nvram_getall(buf, 6) == E_SUCCESS && !memcmp(buf, "key=\0", 6));
    memset(value, 'x', sizeof(value) - 1);
    value[sizeof(value) - 1] = 0;
    assert(nvram_set("key", value) == E_SUCCESS);
    memset(buf, '!', sizeof(buf));
    assert(nvram_getall(buf, 4) == E_FAILURE && buf[4] == '!');
    assert(nvram_getall(buf, 305) == E_FAILURE && buf[305] == '!');
    assert(!buf[304] && !buf[303]);     /* still a list */
    assert(nvram_getall(buf, 306) == E_SUCCESS && !strcmp(buf + 4, value));
    assert(nvram_get_buf("key", buf, 0) == E_FAILURE);
    assert(nvram_match("key", NULL) == E_FAILURE);
    assert(nvram_unset("key") == E_SUCCESS);

    assert(nvram_list_add("list", "first") && nvram_list_add("list", "middle"));
    assert(nvram_list_add("list", "last") && nvram_list_add("list", "middle"));
    assert(!strcmp(nvram_list_exist("list", "middle", LIST_MAGIC), "middle"));
    assert(nvram_list_del("list", "middle"));
    assert(nvram_get_buf("list", buf, sizeof(buf)) && !strcmp(buf, "first\xff" "last"));
    assert(nvram_list_del("list", "last") && nvram_list_del("list", "first"));
    assert(nvram_get_buf("list", buf, sizeof(buf)) && !*buf);

    FILE *defaults = fopen("defaults", "wb");
    const char records[] = "abc=part=two\0plain=123\0unfinished=skip";
    assert(defaults && fwrite(records, 1, sizeof(records)-1, defaults) == sizeof(records)-1);
    assert(fclose(defaults) == 0);
    for (int i = 0; i < 32; i++) assert(parse_nvram_from_file("defaults"));
    assert(nvram_match("abc", "part=two") && nvram_match("plain", "123"));
    if (argc == 2) {
        char *end = NULL;
        long seconds = strtol(argv[1], &end, 10);
        assert(*argv[1] && !*end && seconds > 0 && seconds <= 7 * 86400);
        struct timespec start, now;
        unsigned long cycles = 0;
        assert(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
        do {
            assert(parse_nvram_from_file("defaults"));
            assert(nvram_match("plain", "123") && nvram_getall(buf, sizeof(buf)));
            cycles++;
            usleep(10000);
            assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
        } while (now.tv_sec - start.tv_sec < seconds ||
                 (now.tv_sec - start.tv_sec == seconds && now.tv_nsec < start.tv_nsec));
        printf("%lu NVRAM cycles\n", cycles);
    }
    int parsed = 0;
    assert(envram_getf("plain", "%d", &parsed) == 0 && parsed == 123);
    assert(envram_getf("abc", "%d", &parsed) != 0);
    assert(envram_unset_func("plain") == 0);
    assert(envram_getf("plain", "%d", &parsed) != 0);
    assert(!nvram_get_buf("unfinished", buf, sizeof(buf)));
    assert(!nvram_set("group/key", value));
    assert(nvram_clear());
    /* Span multiple getdents64 batches and check every returned key once. */
    char keys[4096];
    unsigned char seen[256] = {0};
    for (int i = 0; i < 256; i++) {
        char key[16];
        snprintf(key, sizeof(key), "entry%03d", i);
        assert(nvram_set(key, "x") == E_SUCCESS);
    }
    assert(nvram_getall(keys, sizeof(keys)) == E_SUCCESS);
    int count = 0;
    for (char *p = keys; *p; p += strlen(p) + 1) {
        int i;
        assert(strlen(p) == 10 && !strcmp(p + 8, "=x"));
        assert(sscanf(p, "entry%3d", &i) == 1 && i >= 0 && i < 256 && !seen[i]++);
        count++;
    }
    assert(count == 256 && nvram_clear() == E_SUCCESS);
    assert(nvram_getall(keys, sizeof(keys)) == E_SUCCESS && !keys[0]);
    /* The longest key name still fits the bounded path buffer; one more does not. */
    char longkey[NAME_MAX + 2];
    memset(longkey, 'k', NAME_MAX + 1);
    longkey[NAME_MAX + 1] = 0;
    assert(!nvram_set(longkey, "v"));
    longkey[NAME_MAX] = 0;
    assert(nvram_set(longkey, "v") == E_SUCCESS);
    assert(nvram_getall(keys, sizeof(keys)) == E_SUCCESS && strlen(keys) == NAME_MAX + 2);
    assert(nvram_clear() == E_SUCCESS);
    assert(nvram_getall(keys, sizeof(keys)) == E_SUCCESS && !keys[0]);
    int id = lock_id();
#ifdef NO_FTOK
    assert(!ftok && id == -1);
#else
    assert(id >= 0 && semctl(id, 0, IPC_RMID) == 0);
#endif
    return 0;
}
