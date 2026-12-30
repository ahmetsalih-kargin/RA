#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mount.h>
#include <sys/sem.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include "alias.h"
#include "nvram.h"
#include "config.h"

/* Generate variable declarations for external NVRAM data. */
#define NATIVE(a, b)
#define PATH(a)
#define FIRMAE_PATH(a)
#define FIRMAE_PATH2(a)
#define TABLE(a) \
    extern const char *a[] __attribute__((weak));

    NVRAM_DEFAULTS_PATH
#undef TABLE
#undef FIRMAE_PATH2
#undef FIRMAE_PATH
#undef PATH
#undef NATIVE

/* The number and the names of the same sources, in the same order, for
   print_defaults(). One string: an array of pointers would need relocations. */
#define NATIVE(a, b) + 1
#define PATH(a) + 1
#define FIRMAE_PATH(a) + 1
#define FIRMAE_PATH2(a) + 1
#define TABLE(a) + 1
enum { DEFAULT_SOURCES = 0 NVRAM_DEFAULTS_PATH };
#undef TABLE
#undef FIRMAE_PATH2
#undef FIRMAE_PATH
#undef PATH
#undef NATIVE
#define NATIVE(a, b) #b "\0"
#define PATH(a) a "\0"
#define FIRMAE_PATH(a) a "\0"
#define FIRMAE_PATH2(a) a "\0"
#define TABLE(a) #a "\0"
static const char default_sources[] = NVRAM_DEFAULTS_PATH;
#undef TABLE
#undef FIRMAE_PATH2
#undef FIRMAE_PATH
#undef PATH
#undef NATIVE

// https://lkml.org/lkml/2007/3/9/10
#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]) + sizeof(typeof(int[1 - 2 * !!__builtin_types_compatible_p(typeof(arr), typeof(&arr[0]))])) * 0)

/* A key path is MOUNT_POINT plus one entry name (at most NAME_MAX bytes) and
   the terminating NUL, so it never needs a full PATH_MAX buffer on the stack. */
#define KEY_PATH_SIZE (sizeof(MOUNT_POINT) + NAME_MAX)

/* This entry of the store, which is not a key, exists as soon as a process has
   begun to load the defaults. It is empty until that process is done. */
#define LOADED_NAME ".libnvram-loaded"

/* Bytes in the kernel's signal set, which the libc's sigset_t only contains. */
#if defined(__mips__)
#define KERNEL_SIGSET_SIZE 16
#else
#define KERNEL_SIGSET_SIZE 8
#endif

/* No PRINT_MSG while the lock is held: stderr may be a pipe nobody reads or a
   slow console, and every other NVRAM user would wait for it as well. */
#define PRINT_MSG(fmt, ...) do { if (DEBUG) { fprintf(stderr, "%s: "fmt, __FUNCTION__, __VA_ARGS__); } } while (0)

/* Weak symbol definitions for library functions that may not be present */
__typeof__(ftok) __attribute__((weak)) ftok;

/* Global variables */
static int init = 0;
static char temp[BUFFER_SIZE];
static int is_load_env = 0;
static int firmae_nvram = 0;

/* A held lock: its semaphore (-1: none, unlocked) and the caller's signal mask. */
struct sem_guard {
    int id, key;
    unsigned long signals[KERNEL_SIGSET_SIZE / sizeof(unsigned long)];
};

/* What load_defaults() did, to be printed once the lock is released. */
struct defaults_report {
    int builtin;                                    /* result of the built-in table */
    int files;                                      /* number of nvram_files that were read */
    signed char source[DEFAULT_SOURCES];            /* result, or -1: not present */
};

static int key_path(char path[KEY_PATH_SIZE], const char *key);
static FILE *open_key(const char *path, int writing);
static void print_defaults(const struct defaults_report *report);
static int each_record_from(const char *file, int (*set)(const char *, const char *));
static int each_line_from(const char *file, void (*fp)(const char *, const char *, void *), void *data);

static void firmae_load_env()
{
    char* env = getenv("FIRMAE_NVRAM");
    if (env && env[0] == 't')
        firmae_nvram = 1;
    is_load_env = 1;
}

/* Hold back all signal handlers. A fault then ends the process, which releases
   the lock; its handler might never return to the locked section. Raw calls,
   because sigset_t differs between guest libcs. */
static void block_signals(unsigned long *saved) {
    unsigned long mask[KERNEL_SIGSET_SIZE / sizeof(unsigned long)];
    for (size_t i = 0; i < ARRAY_SIZE(mask); i++) mask[i] = ~0UL;
    syscall(SYS_rt_sigprocmask, SIG_BLOCK, mask, saved, sizeof(mask));
}

static void restore_signals(const unsigned long *saved) {
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, saved, NULL, KERNEL_SIGSET_SIZE);
}

static int sem_key(void) {
    // Generate key for semaphore based on the mount point
    return ftok ? ftok(MOUNT_POINT, IPC_KEY) : -1;
}

static int sem_get(int *key) {
    int semid;

    if ((*key = sem_key()) == -1) {
        PRINT_MSG("%s\n", "Unable to get semaphore key! Utilize altenative key.. by SR");
        return -1;
    }

    PRINT_MSG("Key: %x\n", *key);

    /* A new semaphore is 0, which is the unlocked state. It needs no set-up
       that another process could overtake. */
    if ((semid = semget(*key, 1, IPC_CREAT | 0666)) < 0)
        PRINT_MSG("%s\n", "Unable to get semaphore!");
    return semid;
}

static void sem_acquire(struct sem_guard *guard) {
    struct sembuf take[] = {
        { .sem_num = 0, .sem_op = 0, .sem_flg = IPC_NOWAIT },
        { .sem_num = 0, .sem_op = 1, .sem_flg = IPC_NOWAIT | SEM_UNDO },
    };
    struct sembuf until_free = { .sem_num = 0, .sem_op = 0, .sem_flg = 0 };
    int error;

    if ((guard->id = sem_get(&guard->key)) < 0) return;

    /* A signal handler that uses NVRAM while its own process holds the lock
       would wait forever, and everyone else with it. So signals are blocked
       before the lock is taken, but not while waiting for it. */
    do {
        block_signals(guard->signals);
        if (semop(guard->id, take, 2) == 0) return;
        error = errno;
        restore_signals(guard->signals);
        if (error == EAGAIN) error = semop(guard->id, &until_free, 1) == 0 ? 0 : errno;
    } while (!error || error == EINTR);

    guard->id = -1;
    PRINT_MSG("%s\n", "Unable to lock semaphore!");
}

static int store_loaded(void) {
    return !access(MOUNT_POINT LOADED_NAME, F_OK);
}

/* Expects the lock to be held: an empty mark then means that the process that
   was loading the defaults has died. */
static int store_complete(void) {
    FILE *f = open_key(MOUNT_POINT LOADED_NAME, 0);
    int complete = f && fgetc(f) != EOF;
    if (f) fclose(f);
    return complete;
}

static int mark_store(int complete) {
    FILE *f = open_key(MOUNT_POINT LOADED_NAME, 1);
    if (!f) return 0;
    int written = !complete || fwrite("1", 1, 1, f) == 1;
    return fclose(f) == 0 && written;
}

static void sem_lock(struct sem_guard *guard) {
    // If not initialized, check for existing store before triggering NVRAM init
    if (!init) {
        if (store_loaded()) {
            init = 1;
            PRINT_MSG("%s\n", "Already initialized!");
        } else {
            PRINT_MSG("%s\n", "Triggering NVRAM initialization!");
            nvram_init();
        }
    }
    sem_acquire(guard);
}

static void sem_unlock(struct sem_guard *guard) {
    struct sembuf give = { .sem_num = 0, .sem_op = -1, .sem_flg = IPC_NOWAIT | SEM_UNDO };
    int failed;
    if (guard->id < 0) return;
    while ((failed = semop(guard->id, &give, 1)) == -1 && errno == EINTR) continue;
    restore_signals(guard->signals);
    if (failed) PRINT_MSG("%s\n", "Unable to unlock semaphore!");
}

/* Compare the devices of the mount point and the directory above it: /proc may
   not be mounted yet. The kernel's own structure starts with st_dev on all our
   targets, unlike that of the guest libcs. */
static int store_mounted(void) {
#ifdef SYS_stat64
    enum { STAT = SYS_stat64 };
#else
    enum { STAT = SYS_stat };
#endif
    unsigned long store[32], above[32];
    return syscall(STAT, MOUNT_POINT, store) == 0 &&
           syscall(STAT, MOUNT_POINT "..", above) == 0 && store[0] != above[0];
}

int nvram_init(void) {
    struct sem_guard guard;
    struct defaults_report report;
    int mounted = 0;

    PRINT_MSG("%s\n", "Initializing NVRAM...");

    if (init) {
        PRINT_MSG("%s\n", "Early termination!");
        return E_SUCCESS;
    }
    if (!is_load_env) firmae_load_env();

    /* Other processes may be here as well, so look at the store only with the
       lock held. The key of the semaphore comes from the directory that
       MOUNT_POINT names: mounting the store changes it. */
    for (;;) {
        sem_acquire(&guard);
        if (store_complete()) {
            sem_unlock(&guard);
            init = 1;
            PRINT_MSG("%s\n", "Already initialized!");
            return E_SUCCESS;
        }
        if (!mounted && !store_mounted()) {
            FILE *f = NULL;
            mounted = mount("tmpfs", MOUNT_POINT, "tmpfs", MS_NOEXEC | MS_NOSUID | MS_NODEV | MS_SYNCHRONOUS, "") == 0;
            // Checked by certain Ralink routers
            if (mounted && (f = fopen("/var/run/nvramd.pid", "w+"))) fclose(f);
            sem_unlock(&guard);
            if (!mounted) {
                PRINT_MSG("Unable to mount tmpfs on mount point %s!\n", MOUNT_POINT);
                return E_FAILURE;
            }
            if (!f) PRINT_MSG("Unable to touch Ralink PID file: %s!\n", "/var/run/nvramd.pid");
            continue;
        }
        if (guard.id < 0 || guard.key == sem_key()) break;
        /* mounted by someone else while we waited for the old semaphore */
        sem_unlock(&guard);
    }

    /* Nobody else gets the lock before the defaults are complete. The mark comes
       first: if they crash this process (a symbol that is not the expected
       table), sem_lock() does not send the next one into the same. An explicit
       call then loads them again, but only once, and without the tables. */
    int again = store_loaded();
    int marked = mark_store(again);
    int ret = E_SUCCESS;
    if (marked || !again) {
        ret = load_defaults(&report, !again);
        if (!again) marked = mark_store(1);
    }
    init = 1;
    sem_unlock(&guard);

    if (marked || !again) print_defaults(&report);
    if (!marked) PRINT_MSG("%s\n", "Unable to mark the store as initialized!");
    return ret;
}

int nvram_reset(void) {
    PRINT_MSG("%s\n", "Reseting NVRAM...");

    if (nvram_clear() != E_SUCCESS) {
        PRINT_MSG("%s\n", "Unable to clear NVRAM!");
        return E_FAILURE;
    }

    return nvram_set_default();
}

/* The 32-bit guest libc may use either 32- or 64-bit ino_t for readdir().
   Linux getdents64 supplies a single record layout on all our targets. */
struct key_dir {
    int fd;
    size_t pos, used;
    _Alignas(uint64_t) char records[1024];
};

struct key_dirent64 {
    uint64_t ino;
    int64_t offset;
    unsigned short length;
    unsigned char type;
    char name[];
};

static const char *next_key(struct key_dir *dir) {
    for (;;) {
        if (dir->pos == dir->used) {
            long n;
            do {
                n = syscall(SYS_getdents64, dir->fd, dir->records, sizeof(dir->records));
            } while (n < 0 && errno == EINTR);
            if (n <= 0) {
                if (n == 0) errno = 0;
                return NULL;
            }
            dir->pos = 0;
            dir->used = (size_t)n;
        }
        const struct key_dirent64 *entry = (const void *)(dir->records + dir->pos);
        dir->pos += entry->length;
        if (strcmp(entry->name, ".") && strcmp(entry->name, "..") &&
            strcmp(entry->name, LOADED_NAME)) return entry->name;
    }
}

int nvram_clear(void) {
    char path[KEY_PATH_SIZE] = MOUNT_POINT;
    struct sem_guard guard;
    const char *name;
    int ret = E_SUCCESS, removed = 0, kept = 0;

    PRINT_MSG("%s\n", "Clearing NVRAM...");

    sem_lock(&guard);

    struct key_dir dir = { .fd = open(MOUNT_POINT, O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if (dir.fd < 0) {
        sem_unlock(&guard);
        PRINT_MSG("Unable to open directory %s!\n", MOUNT_POINT);
        return E_FAILURE;
    }

    while ((name = next_key(&dir))) {
        if (key_path(path, name) && (unlink(path) == 0 || errno == ENOENT)) removed++;
        else kept++;
    }

    if (errno || kept) ret = E_FAILURE;
    close(dir.fd);
    sem_unlock(&guard);

    PRINT_MSG("%d keys removed, %d could not be removed\n", removed, kept);
    return ret;
}

int nvram_close(void) {
    PRINT_MSG("%s\n", "Closing NVRAM...");
    return E_SUCCESS;
}

/* Find a complete entry without modifying the stored list. */
static char *list_entry(char *list, const char *val) {
    size_t len = strlen(val);
    for (char *p = list; *p;) {
        char *sep = strchr(p, (unsigned char)LIST_SEP[0]);
        size_t n = sep ? (size_t)(sep - p) : strlen(p);
        if (n == len && !memcmp(p, val, n)) return p;
        if (!sep) break;
        p = sep + 1;
    }
    return NULL;
}

/* One byte more than a list may have: a longer value, which nvram_get_buf() has
   cut, fills it. Writing such a list back would lose its end. */
#define LIST_BUFFER_SIZE (BUFFER_SIZE + 1)

int nvram_list_add(const char *key, const char *val) {
    char list[LIST_BUFFER_SIZE];
    if (!key || !val || strchr(val, (unsigned char)LIST_SEP[0])) return E_FAILURE;
    if (nvram_get_buf(key, list, sizeof(list)) != E_SUCCESS) list[0] = '\0';
    if (list_entry(list, val)) return E_SUCCESS;
    size_t used = strlen(list);
    size_t prefix = used + (used != 0);
    if (prefix >= BUFFER_SIZE || strlen(val) >= BUFFER_SIZE - prefix) return E_FAILURE;
    if (used) list[used] = LIST_SEP[0];
    strcpy(list + prefix, val);
    return nvram_set(key, list);
}

char *nvram_list_exist(const char *key, const char *val, int magic) {
    if (!val || nvram_get_buf(key, temp, sizeof(temp)) != E_SUCCESS) return NULL;
    char *entry = list_entry(temp, val);
    if (entry && (unsigned)magic == LIST_MAGIC) {
        entry[strlen(val)] = '\0';
        return entry;
    }
    return entry ? (char *)E_SUCCESS : NULL;
}

int nvram_list_del(const char *key, const char *val) {
    char list[LIST_BUFFER_SIZE];
    if (!key || !val) return E_FAILURE;
    if (nvram_get_buf(key, list, sizeof(list)) != E_SUCCESS) return E_SUCCESS;
    if (strlen(list) >= BUFFER_SIZE) return E_FAILURE;
    char *entry = list_entry(list, val);
    if (!entry) return E_SUCCESS;
    char *end = entry + strlen(val);
    if (*end) memmove(entry, end + 1, strlen(end + 1) + 1);
    else if (entry == list) *entry = '\0';
    else entry[-1] = '\0';
    return nvram_set(key, list);
}

char *nvram_get(const char *key) {
// Some routers pass the key as the second argument, instead of the first.
// We attempt to fix this directly in assembly for MIPS if the key is NULL.
#if defined(mips)
    if (!key) {
        asm ("move %0, $a1" :"=r"(key));
    }
#endif

    char value[BUFFER_SIZE];
    return (nvram_get_buf(key, value, sizeof(value)) == E_SUCCESS) ? strndup(value, sizeof(value)) : NULL;
}

char *nvram_safe_get(const char *key) {
    char* ret = nvram_get(key);
    return ret ? ret : strdup("");
}

char *nvram_default_get(const char *key, const char *val) {
    char *ret = nvram_get(key);

    PRINT_MSG("%s = %s || %s\n", key, ret, val);

    if (ret) {
        return ret;
    }

    if (val && nvram_set(key, val)) {
        return nvram_get(key);
    }

    return NULL;
}

/* Each key names one entry immediately underneath MOUNT_POINT. */
static int key_path(char path[KEY_PATH_SIZE], const char *key) {
    if (!key || !*key || strchr(key, '/') || !strcmp(key, ".") || !strcmp(key, "..") ||
        !strcmp(key, LOADED_NAME))
        return 0;
    size_t n = strlen(key);
    if (n > NAME_MAX) return 0;
    memcpy(path, MOUNT_POINT, sizeof(MOUNT_POINT) - 1);
    memcpy(path + sizeof(MOUNT_POINT) - 1, key, n + 1);
    return 1;
}

static FILE *open_key(const char *path, int writing) {
    int flags = writing ? O_WRONLY | O_CREAT : O_RDONLY;
    int fd = open(path, flags | O_NOFOLLOW | O_NONBLOCK, 0666);
    if (fd < 0) return NULL;
    /* The store is a nodev tmpfs. O_NOFOLLOW rejects links; a pipe cannot
       seek. Avoid struct stat here: its layout varies between guest libcs. */
    FILE *f = NULL;
    /* Guest libcs use different widths for off_t under the same symbol
       names. The Linux calls below only take a zero native-word offset. */
    if (syscall(SYS_lseek, fd, 0L, SEEK_CUR) >= 0 &&
        (!writing || syscall(SYS_ftruncate, fd, 0L) == 0))
        f = fdopen(fd, writing ? "wb" : "rb");
    if (!f) close(fd);
    return f;
}

/* Copy a value, cut to sz - 1 bytes. Returns -1 if the key is not set. */
static int read_key(const char *path, char *buf, size_t sz) {
    struct sem_guard guard;
    size_t used = 0;
    int ch, ret = -1;

    sem_lock(&guard);
    FILE *f = open_key(path, 0);
    if (f) {
        while (used < sz - 1 && (ch = fgetc(f)) != EOF) buf[used++] = (char)ch;
        ret = ferror(f) ? E_FAILURE : E_SUCCESS;
        buf[ret == E_SUCCESS ? used : 0] = '\0';
        fclose(f);
    }
    sem_unlock(&guard);
    return ret;
}

int nvram_get_buf(const char *key, char *buf, size_t sz) {
    char path[KEY_PATH_SIZE] = MOUNT_POINT;
    int result = -1;
    if (!is_load_env) firmae_load_env();

    if (!buf || !sz) {
        PRINT_MSG("NULL output buffer, key: %s!\n", key);
        return E_FAILURE;
    }

    if (!key) {
        if (firmae_nvram) buf[0] = '\0';
        return firmae_nvram ? E_SUCCESS : E_FAILURE;
    }

    PRINT_MSG("%s\n", key);

    if (key_path(path, key)) result = read_key(path, buf, sz);

    /* A name that cannot be stored, such as pci/1/1/macaddr, reads like any
       other missing key: firmware uses the result without looking at it. The
       empty name always read as empty, it opened the directory itself. */
    if (result < 0) {
        PRINT_MSG("Unable to open key: %s! Set default value to \"\"\n", key);
        //If key value is not found, make the default value to ""
        if (*key && (!firmae_nvram || !strcmp(key, "noinitrc")))
            return E_FAILURE;
        buf[0] = '\0';
        return E_SUCCESS;
    }

    /* not from key, which may be the caller's output buffer */
    key = path + sizeof(MOUNT_POINT) - 1;
    PRINT_MSG("\n\n[NVRAM] %zu %s\n\n", strlen(key), key);
    PRINT_MSG("= \"%s\"\n", buf);
    return result;
}

/* Integers are stored as decimal text, like the vendors' libraries do, so that
   the string functions and the text of the defaults mean the same number. */
static int read_int(const char *key, int *val) {
    char path[KEY_PATH_SIZE], text[32];
    if (!key_path(path, key) || read_key(path, text, sizeof(text)) != E_SUCCESS) return 0;

    /* as atoi(), which is not among the libc functions used so far */
    const char *p = text;
    unsigned int number = 0;
    while (*p == ' ' || (*p >= '\t' && *p <= '\r')) p++;
    int negative = *p == '-';
    if (*p == '-' || *p == '+') p++;
    while (*p >= '0' && *p <= '9') number = number * 10 + (unsigned int)(*p++ - '0');
    *val = (int)(negative ? 0 - number : number);
    return 1;
}

int nvram_get_int(const char *key) {
    int ret;

    if (!key) {
        PRINT_MSG("%s\n", "NULL key!");
        return E_FAILURE;
    }

    PRINT_MSG("%s\n", key);

    if (!read_int(key, &ret)) {
        PRINT_MSG("Unable to read key: %s!\n", key);
        return E_FAILURE;
    }

    PRINT_MSG("= %d\n", ret);

    return ret;
}

int nvram_getall(char *buf, size_t len) {
    char path[KEY_PATH_SIZE] = MOUNT_POINT;
    struct sem_guard guard;
    const char *name;
    size_t pos = 0;
    FILE *f;

    if (!buf || !len) {
        PRINT_MSG("%s\n", "NULL buffer or zero length!");
        return E_FAILURE;
    }

    sem_lock(&guard);

    struct key_dir dir = { .fd = open(MOUNT_POINT, O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if (dir.fd < 0) {
        sem_unlock(&guard);
        PRINT_MSG("Unable to open directory %s!\n", MOUNT_POINT);
        return E_FAILURE;
    }

    int result = E_SUCCESS;
    for (;;) {
        name = next_key(&dir);
        if (!name) {
            if (errno) result = E_FAILURE;
            break;
        }
        /* room for '=', the end of this entry and the end of the list */
        size_t key_len = strlen(name);
        if (len - pos < key_len + 3 || !key_path(path, name) ||
            !(f = open_key(path, 0))) {
            result = E_FAILURE;
            break;
        }
        memcpy(buf + pos, name, key_len);
        pos += key_len;
        buf[pos++] = '=';
        pos += fread(buf + pos, 1, len - pos - 2, f);
        if (fgetc(f) != EOF || ferror(f)) result = E_FAILURE;
        fclose(f);
        buf[pos++] = '\0';
        if (result == E_FAILURE) break;
    }
    buf[pos] = '\0';
    close(dir.fd);
    sem_unlock(&guard);
    return result;
}

/* The *_locked functions expect the lock to be held, and print nothing. */
static int nvram_set_locked(const char *key, const char *val) {
    char path[KEY_PATH_SIZE];
    FILE *f;
    if (!key || !val || !key_path(path, key) || !(f = open_key(path, 1))) return E_FAILURE;
    size_t len = strlen(val);
    int written = fwrite(val, 1, len, f) == len;
    return fclose(f) == 0 && written ? E_SUCCESS : E_FAILURE;
}

static int nvram_set_int_locked(const char *key, const int val) {
    char text[16];
    snprintf(text, sizeof(text), "%d", val);
    return nvram_set_locked(key, text);
}

int nvram_set(const char *key, const char *val) {
    struct sem_guard guard;

    if (!key || !val) {
        PRINT_MSG("%s\n", "NULL key or value!");
        return E_FAILURE;
    }

    PRINT_MSG("%s = \"%s\"\n", key, val);

    sem_lock(&guard);
    int ret = nvram_set_locked(key, val);
    sem_unlock(&guard);
    if (ret != E_SUCCESS) PRINT_MSG("Unable to write value: %s to key: %s!\n", val, key);
    return ret;
}

int nvram_set_int(const char *key, const int val) {
    struct sem_guard guard;

    if (!key) {
        PRINT_MSG("%s\n", "NULL key!");
        return E_FAILURE;
    }

    PRINT_MSG("%s = %d\n", key, val);

    sem_lock(&guard);
    int ret = nvram_set_int_locked(key, val);
    sem_unlock(&guard);
    if (ret != E_SUCCESS) PRINT_MSG("Unable to write value: %d to key: %s!\n", val, key);
    return ret;
}

int nvram_set_default(void) {
    struct sem_guard guard;
    struct defaults_report report;
    if (!is_load_env) firmae_load_env();

    sem_lock(&guard);
    int ret = load_defaults(&report, 1);
    sem_unlock(&guard);

    print_defaults(&report);
    return ret;
}

/* Expects the lock to be held, so nothing in here may print or take the lock.
   That includes the command of a NATIVE() source. */
static int load_defaults(struct defaults_report *report, int tables) {
    signed char *source = report->source;

    report->builtin = nvram_set_default_builtin();
    report->files = 0;

#define NATIVE(a, b) \
    *source++ = !system(a);

#define TABLE(a) \
    *source++ = tables && a ? nvram_set_default_table(a) : -1;

#define PATH(a) \
    *source++ = !access(a, R_OK) ? each_line_from(a, (void (*)(const char *, const char *, void *)) nvram_set_locked, NULL) : -1;
#define FIRMAE_PATH(a) \
    *source++ = firmae_nvram && !access(a, R_OK) ? each_line_from(a, (void (*)(const char *, const char *, void *)) nvram_set_locked, NULL) : -1;
#define FIRMAE_PATH2(a) \
    *source++ = firmae_nvram && !access(a, R_OK) ? each_record_from(a, nvram_set_locked) : -1;

    NVRAM_DEFAULTS_PATH
#undef FIRMAE_PATH2
#undef FIRMAE_PATH
#undef PATH
#undef NATIVE
#undef TABLE

    // /usr/etc/default in DGN3500-V1.1.00.30_NA.zip
    FILE *file;
    if (firmae_nvram &&
        !access("/firmadyne/nvram_files", R_OK) &&
        (file = fopen("/firmadyne/nvram_files", "r")))
    {
        char line[256];
        char *nvram_file;
        char *file_type;
        while (fgets(line, sizeof line, file) != NULL)
        {
            line[strcspn(line, "\r\n")] = '\0';
            nvram_file = strtok(line, " ");
            file_type = strtok(NULL, " ");
            file_type = strtok(NULL, " ");

            if (!nvram_file || !file_type || access(nvram_file, R_OK) == -1)
                continue;

            if (strstr(file_type, "ELF") == NULL && each_record_from(nvram_file, nvram_set_locked) == E_SUCCESS)
                report->files++;
        }
        fclose(file);
    }

    return nvram_set_default_image();
}

static void print_defaults(const struct defaults_report *report) {
    const char *name = default_sources;
    PRINT_MSG("Loading built-in default values = %d!\n", report->builtin);
    for (int i = 0; i < DEFAULT_SOURCES; i++, name += strlen(name) + 1) {
        if (report->source[i] >= 0)
            PRINT_MSG("Loading from default configuration source: %s = %d!\n", name, report->source[i]);
    }
    if (report->files)
        PRINT_MSG("Loaded %d files of /firmadyne/nvram_files!\n", report->files);
}

static int nvram_set_default_builtin(void) {
    int ret = E_SUCCESS;
    char nvramKeyBuffer[100]="";
    int index=0;

#define ENTRY(a, b, c) \
    if (b##_locked(a, c) != E_SUCCESS) \
        ret = E_FAILURE;

#define FIRMAE_ENTRY(a, b, c) \
    if (firmae_nvram && b##_locked(a, c) != E_SUCCESS) \
        ret = E_FAILURE;

#define FIRMAE_FOR_ENTRY(a, b, c, d, e) \
    index = d; \
    if (firmae_nvram) { \
        while (index != e) { \
            snprintf(nvramKeyBuffer, 0x1E, a, index++); \
            if (b##_locked(nvramKeyBuffer, c) != E_SUCCESS) \
                ret = E_FAILURE; \
        } \
    }

    NVRAM_DEFAULTS
#undef FIRMAE_FOR_ENTRY
#undef FIRMAE_ENTRY
#undef ENTRY

    return ret;
}

/* Copy one override without a shell or wildcard expansion. Do not follow
   links, truncate before the first read, or hide delayed write errors. */
static int copy_override(int dirfd, const char *name) {
    char path[KEY_PATH_SIZE], buf[1024];
    if (!key_path(path, name)) return E_FAILURE;
    /* Older guest libcs may not export openat. Use the same Linux syscall
       interface as the directory iterator above. */
    int src = syscall(SYS_openat, dirfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0);
    if (src < 0) return E_FAILURE;
    int ret = E_FAILURE;
    FILE *dest = NULL;
    if (syscall(SYS_lseek, src, 0L, SEEK_CUR) < 0) goto done;
    for (;;) {
        ssize_t n = read(src, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (!dest && !(dest = open_key(path, 1))) break;
        if (!n) {
            ret = E_SUCCESS;
            break;
        }
        if (fwrite(buf, 1, (size_t)n, dest) != (size_t)n) break;
    }
done:
    if (close(src) != 0) ret = E_FAILURE;
    if (dest && fclose(dest) != 0) ret = E_FAILURE;
    return ret;
}

static int nvram_set_default_image(void) {
    int ret = E_SUCCESS;
    struct key_dir dir = { .fd = open(OVERRIDE_POINT, O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if (dir.fd < 0) {
        /* Firmware images need not provide an override directory. */
        if (errno != ENOENT) ret = E_FAILURE;
    } else {
        const char *name;
        while ((name = next_key(&dir))) {
            if (*name == '.') continue;  /* skip hidden files as before */
            if (!copy_override(dir.fd, name)) ret = E_FAILURE;
        }
        if (errno) ret = E_FAILURE;
        if (close(dir.fd) != 0) ret = E_FAILURE;
    }
    return ret;
}

static int nvram_set_default_table(const char *tbl[]) {
    size_t i = 0;

    while (tbl[i]) {
        nvram_set_locked(tbl[i], tbl[i + 1]);
        i += (tbl[i + 2] != 0 && tbl[i + 2] != (char *) 1) ? 2 : 3;
    }

    return E_SUCCESS;
}

int nvram_unset(const char *key) {
    char path[KEY_PATH_SIZE] = MOUNT_POINT;

    if (!key) {
        PRINT_MSG("%s\n", "NULL key!");
        return E_FAILURE;
    }

    PRINT_MSG("%s\n", key);

    /* a name with a slash is never set, which is what the caller wants */
    if (!key_path(path, key)) return strchr(key, '/') ? E_SUCCESS : E_FAILURE;

    struct sem_guard guard;
    sem_lock(&guard);
    int failed = unlink(path) == -1 && errno != ENOENT;
    sem_unlock(&guard);
    if (failed) {
        PRINT_MSG("Unable to unlink %s!\n", path);
        return E_FAILURE;
    }
    return E_SUCCESS;
}

int nvram_match(const char *key, const char *val) {
    char value[BUFFER_SIZE];

    if (!key) {
        PRINT_MSG("%s\n", "NULL key!");
        return E_FAILURE;
    }

    if (nvram_get_buf(key, value, sizeof(value)) != E_SUCCESS) {
        return !val ? E_SUCCESS : E_FAILURE;
    }

    PRINT_MSG("%s (%s) ?= \"%s\"\n", key, value, val);

    if (!val || strncmp(value, val, sizeof(value))) {
        PRINT_MSG("%s\n", "false");
        return E_FAILURE;
    }

    PRINT_MSG("%s\n", "true");
    return E_SUCCESS;
}

int nvram_invmatch(const char *key, const char *val) {
    if (!key) {
        PRINT_MSG("%s\n", "NULL key!");
        return E_FAILURE;
    }

    PRINT_MSG("%s ~?= \"%s\"\n", key, val);
    return !nvram_match(key, val);
}

int nvram_commit(void) {
    struct sem_guard guard;
    sem_lock(&guard);
    sem_unlock(&guard);
    /* every value is already in the store, so nobody has to wait for the disk */
    sync();

    return E_SUCCESS;
}

int parse_nvram_from_file(const char *file)
{
    return each_record_from(file, nvram_set);
}

static int each_record_from(const char *file, int (*set)(const char *, const char *))
{
    FILE *f = fopen(file, "rb");
    if (!f) return E_FAILURE;

    /* NUL-delimited key=value records. Skip oversized or incomplete records
       as a unit so a suffix can never become a different setting. */
    char record[2048];
    size_t used = 0;
    int ch, result = E_SUCCESS;
    while ((ch = fgetc(f)) != EOF) {
        if (ch != 0) {
            if (used < sizeof(record)) record[used++] = (char)ch;
            continue;
        }
        if (used && used < sizeof(record)) {
            record[used] = '\0';
            char *value = strchr(record, '=');
            if (value && value != record) {
                *value++ = '\0';
                if (set(record, value) != E_SUCCESS) result = E_FAILURE;
            }
        }
        used = 0;
    }
    if (ferror(f)) result = E_FAILURE;
    fclose(f);
    return result;
}

#ifdef FIRMAE_KERNEL
//DIR-615I2, DIR-615I3, DIR-825C1 patch
int VCTGetPortAutoNegSetting(char *a1, int a2){
    PRINT_MSG("%s\n", "Dealing wth ioctl ...");
    return 0;
}

// netgear 'Rxxxx' series patch to prevent infinite loop in httpd
int agApi_fwGetFirstTriggerConf(char *a1)
{
    PRINT_MSG("%s\n", "agApi_fwGetFirstTriggerConf called!");
    return 1;
}

// netgear 'Rxxxx' series patch to prevent infinite loop in httpd
int agApi_fwGetNextTriggerConf(char *a1)
{
    PRINT_MSG("%s\n", "agApi_fwGetNextTriggerConf called!");
    return 1;
}
#endif

// Hack to use static variables in shared library
#include "alias.c"
