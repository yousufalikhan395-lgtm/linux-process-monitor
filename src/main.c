/*
 * procmon - Linux process monitor & alert system (C11)
 *
 * Samples /proc every interval, computes per-process CPU usage from the delta
 * of utime+stime and resident memory from RSS, then raises alerts when
 * configurable CPU% / memory thresholds are exceeded for a sustained number
 * of consecutive samples.
 *
 * No dependencies beyond libc and the Linux /proc filesystem.
 * Build: make      Run: ./procmon --help
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <getopt.h>
#include <math.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#define NEVER (-1e300)

static volatile sig_atomic_t g_stop = 0;
static void handle_signal(int sig) { (void)sig; g_stop = 1; }

static long g_hz = 100;
static double g_page_mb = 0.0;  /* page size in MB */

typedef struct {
    int pid;
    unsigned long long start;
    unsigned long utime;
    unsigned long stime;
    double rss_mb;
    char state;
    char comm[64];
} Sample;

typedef struct {
    Sample *v;
    size_t n, cap;
} SampleVec;

typedef struct {
    int pid;
    unsigned long long start;
    unsigned long utime;
    unsigned long stime;
} Prev;

typedef struct {
    Prev *v;
    size_t n, cap;
} PrevVec;

typedef struct {
    int pid;
    unsigned long long start;
    int count;
    double last_alert;
} Alert;

typedef struct {
    Alert *v;
    size_t n, cap;
} AlertVec;

typedef struct {
    char **v;
    size_t n, cap;
} StrVec;

typedef struct {
    int pid;
    char state;
    double cpu;
    double rss_mb;
    double score;  /* usage relative to configured limits; 1.0 = at limit */
    char comm[64];
} Row;

typedef struct {
    double interval;
    double cpu_pct;
    double mem_mb;
    double mem_pct;   /* 0 = disabled */
    int sustained;
    double cooldown;
    int topn;
    bool quiet;
    bool once;
    bool syslog;
    const char *logfile;
} Config;

static void die_oom(void) {
    fputs("error: out of memory\n", stderr);
    exit(1);
}

/* ------------------------------------------------------------------ helpers */

static void timestamp(char *buf, size_t n) {
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(buf, n, "%Y-%m-%d %H:%M:%S", &tm);
}

static double ts_sec(const struct timespec *ts) {
    return (double)ts->tv_sec + (double)ts->tv_nsec / 1e9;
}

/* ------------------------------------------------------------- /proc input */

static int read_stat(int pid, Sample *out) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;

    char *line = NULL;
    size_t cap = 0;
    ssize_t len = getline(&line, &cap, f);
    fclose(f);
    if (len <= 0) {
        free(line);
        return 0;
    }

    /* comm is parenthesised and may contain spaces or ')' -> parse from last ')'. */
    char *open = strchr(line, '(');
    char *close = strrchr(line, ')');
    if (!open || !close || close < open) {
        free(line);
        return 0;
    }

    size_t clen = (size_t)(close - open - 1);
    if (clen >= sizeof out->comm) clen = sizeof out->comm - 1;
    memcpy(out->comm, open + 1, clen);
    out->comm[clen] = '\0';

    char *tok[32];
    int nt = 0;
    for (char *t = strtok(close + 1, " \t\n"); t && nt < 32; t = strtok(NULL, " \t\n"))
        tok[nt++] = t;

    /* tok[0] is field 3 (state); utime=14 -> 11, stime=15 -> 12,
     * starttime=22 -> 19, rss=24 -> 21. */
    if (nt < 22) {
        free(line);
        return 0;
    }

    out->pid = pid;
    out->state = tok[0][0];
    out->utime = strtoul(tok[11], NULL, 10);
    out->stime = strtoul(tok[12], NULL, 10);
    out->start = strtoull(tok[19], NULL, 10);
    long rss_pages = strtol(tok[21], NULL, 10);
    out->rss_mb = (double)rss_pages * g_page_mb;

    free(line);
    return 1;
}

static void scan_proc(SampleVec *out) {
    DIR *d = opendir("/proc");
    if (!d) return;

    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        char *end = NULL;
        long pid = strtol(e->d_name, &end, 10);
        if (!end || *end != '\0' || pid <= 0) continue;

        Sample s;
        if (!read_stat((int)pid, &s)) continue;  /* racy: process exited */

        if (out->n == out->cap) {
            out->cap = out->cap ? out->cap * 2 : 256;
            out->v = realloc(out->v, out->cap * sizeof *out->v);
            if (!out->v) die_oom();
        }
        out->v[out->n++] = s;
    }
    closedir(d);
}

static double read_total_mem_mb(void) {
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return 0.0;
    char line[256];
    double mb = 0.0;
    while (fgets(line, sizeof line, f)) {
        double kb;
        if (sscanf(line, "MemTotal: %lf kB", &kb) == 1) {
            mb = kb / 1024.0;
            break;
        }
    }
    fclose(f);
    return mb;
}

/* ------------------------------------------------------------ comparisons */

static int cmp_sample(const void *a, const void *b) {
    const Sample *x = a, *y = b;
    if (x->pid != y->pid) return x->pid < y->pid ? -1 : 1;
    if (x->start != y->start) return x->start < y->start ? -1 : 1;
    return 0;
}

/* Separate comparator: each one casts to its own type (no aliasing punning). */
static int cmp_prev(const void *a, const void *b) {
    const Prev *x = a, *y = b;
    if (x->pid != y->pid) return x->pid < y->pid ? -1 : 1;
    if (x->start != y->start) return x->start < y->start ? -1 : 1;
    return 0;
}

static int cmp_row(const void *a, const void *b) {
    const Row *x = a, *y = b;
    if (x->score == y->score) return 0;
    return x->score > y->score ? -1 : 1;
}

static const Sample *find_sample(const SampleVec *v, int pid, unsigned long long start) {
    Sample key;
    memset(&key, 0, sizeof key);
    key.pid = pid;
    key.start = start;
    return bsearch(&key, v->v, v->n, sizeof *v->v, cmp_sample);
}

static const Prev *find_prev(const PrevVec *v, int pid, unsigned long long start) {
    Prev key;
    memset(&key, 0, sizeof key);
    key.pid = pid;
    key.start = start;
    return bsearch(&key, v->v, v->n, sizeof *v->v, cmp_prev);
}

/* ------------------------------------------------------------- alert state */

static Alert *alert_slot(AlertVec *a, int pid, unsigned long long start) {
    for (size_t i = 0; i < a->n; i++)
        if (a->v[i].pid == pid && a->v[i].start == start) return &a->v[i];

    if (a->n == a->cap) {
        a->cap = a->cap ? a->cap * 2 : 32;
        a->v = realloc(a->v, a->cap * sizeof *a->v);
        if (!a->v) die_oom();
    }
    Alert *al = &a->v[a->n++];
    al->pid = pid;
    al->start = start;
    al->count = 0;
    al->last_alert = NEVER;
    return al;
}

static void prune_alerts(AlertVec *a, const SampleVec *cur) {
    size_t w = 0;
    for (size_t i = 0; i < a->n; i++) {
        if (!find_sample(cur, a->v[i].pid, a->v[i].start)) continue;
        if (w != i) a->v[w] = a->v[i];
        w++;
    }
    a->n = w;
}

/* --------------------------------------------------------------- alert text */

static void strvec_push(StrVec *sv, const char *s) {
    if (sv->n == sv->cap) {
        size_t nc = sv->cap ? sv->cap * 2 : 8;
        char **nv = realloc(sv->v, nc * sizeof *nv);
        if (!nv) die_oom();
        sv->v = nv;
        sv->cap = nc;
    }
    char *dup = strdup(s);
    if (!dup) die_oom();
    sv->v[sv->n++] = dup;
}

static void strvec_clear(StrVec *sv) {
    for (size_t i = 0; i < sv->n; i++) free(sv->v[i]);
    sv->n = 0;
}

/* ------------------------------------------------------------------ output */

static void emit_alert(const Config *cfg, const char *msg) {
    char ts[32], line[2048];
    timestamp(ts, sizeof ts);
    snprintf(line, sizeof line, "[%s] ALERT %s", ts, msg);
    puts(line);

    if (cfg->logfile) {
        FILE *f = fopen(cfg->logfile, "a");
        if (f) {
            fprintf(f, "%s\n", line);
            fclose(f);
        } else {
            fprintf(stderr, "warning: cannot write log file %s\n", cfg->logfile);
        }
    }
    if (cfg->syslog) syslog(LOG_WARNING, "%s", msg);
}

static void print_report(const Row *rows, size_t nr, const Config *cfg,
                         double total_mb, double elapsed, unsigned long idx) {
    char ts[32];
    timestamp(ts, sizeof ts);

    printf("[%s] sample %lu | procs %zu | elapsed %.2fs | mem %.0fMB | cpu>=%.0f%% | mem>=%.0fMB",
           ts, idx, nr, elapsed, total_mb, cfg->cpu_pct, cfg->mem_mb);
    if (cfg->mem_pct > 0.0) printf(" or %.1f%%RAM", cfg->mem_pct);
    putchar('\n');

    printf("%7s %8s %10s %4s %6s  %s\n", "PID", "CPU%", "RSS MB", "ST", "LOAD", "COMMAND");

    size_t n = (size_t)cfg->topn < nr ? (size_t)cfg->topn : nr;
    for (size_t i = 0; i < n; i++) {
        char cmd[44];
        size_t cl = strlen(rows[i].comm);
        if (cl > 40) {
            memcpy(cmd, rows[i].comm, 37);
            memcpy(cmd + 37, "...", 3);
            cmd[40] = '\0';
        } else {
            memcpy(cmd, rows[i].comm, cl + 1);
        }
        printf("%7d %8.1f %10.1f %4c %6.0f  %s\n",
               rows[i].pid, rows[i].cpu, rows[i].rss_mb, rows[i].state,
               rows[i].score * 100.0, cmd);
    }
    putchar('\n');
}

/* --------------------------------------------------------------------- CLI */

static void usage(const char *prog) {
    printf("procmon - Linux process monitor & alert system\n\n"
           "Usage: %s [options]\n\n"
           "  -i, --interval SEC    sample interval (default 1)\n"
           "  -c, --cpu PCT         alert when CPU >= PCT of one core (default 80)\n"
           "  -m, --mem-mb MB       alert when RSS >= MB (default 1024)\n"
           "  -p, --mem-pct PCT     alert when RSS >= PCT of total RAM (default off)\n"
           "  -s, --sustained N     consecutive samples above limit before alerting (default 3)\n"
           "  -d, --cooldown SEC    seconds between repeat alerts per pid (default 60)\n"
           "  -n, --top N           rows per sample table (default 10)\n"
           "  -l, --log FILE        append alerts to FILE\n"
           "  -y, --syslog          also send alerts to syslog\n"
           "  -q, --quiet           alerts only, no table\n"
           "  -1, --once            take one measurement and exit\n"
           "  -h, --help            this help\n\n"
           "Examples:\n"
           "  %s -i 2 -c 90 -m 2048 -s 5\n"
           "  %s -p 20 -c 200 -l /var/log/procmon.log -y\n",
           prog, prog, prog);
}

static int parse_double(const char *s, double *out) {
    if (!s || !*s) return 0;
    char *end = NULL;
    errno = 0;
    double v = strtod(s, &end);
    if (errno != 0 || end == s || *end != '\0' || !isfinite(v)) return 0;
    *out = v;
    return 1;
}

static int parse_pos_int(const char *s, int *out) {
    if (!s || !*s) return 0;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v <= 0 || v > 1000000) return 0;
    *out = (int)v;
    return 1;
}

/* returns 0 = ok, 1 = exit success, 2 = usage error */
static int parse_args(int argc, char **argv, Config *cfg) {
    static const struct option long_opts[] = {
        {"interval",  required_argument, NULL, 'i'},
        {"cpu",       required_argument, NULL, 'c'},
        {"mem-mb",    required_argument, NULL, 'm'},
        {"mem-pct",   required_argument, NULL, 'p'},
        {"sustained", required_argument, NULL, 's'},
        {"cooldown",  required_argument, NULL, 'd'},
        {"top",       required_argument, NULL, 'n'},
        {"log",       required_argument, NULL, 'l'},
        {"syslog",    no_argument,       NULL, 'y'},
        {"quiet",     no_argument,       NULL, 'q'},
        {"once",      no_argument,       NULL, '1'},
        {"help",      no_argument,       NULL, 'h'},
        {NULL, 0, NULL, 0},
    };

    int c;
    while ((c = getopt_long(argc, argv, "i:c:m:p:s:d:n:l:yq1h", long_opts, NULL)) != -1) {
        switch (c) {
            case 'i':
                if (!parse_double(optarg, &cfg->interval) || cfg->interval <= 0.0)
                    goto bad_interval;
                break;
            case 'c':
                if (!parse_double(optarg, &cfg->cpu_pct) || cfg->cpu_pct <= 0.0) {
                    fputs("error: --cpu must be a positive number\n", stderr);
                    return 2;
                }
                break;
            case 'm':
                if (!parse_double(optarg, &cfg->mem_mb) || cfg->mem_mb <= 0.0) {
                    fputs("error: --mem-mb must be a positive number\n", stderr);
                    return 2;
                }
                break;
            case 'p':
                if (!parse_double(optarg, &cfg->mem_pct) || cfg->mem_pct <= 0.0) {
                    fputs("error: --mem-pct must be a positive number\n", stderr);
                    return 2;
                }
                break;
            case 's':
                if (!parse_pos_int(optarg, &cfg->sustained)) {
                    fputs("error: --sustained must be a positive integer\n", stderr);
                    return 2;
                }
                break;
            case 'd':
                if (!parse_double(optarg, &cfg->cooldown) || cfg->cooldown < 0.0) {
                    fputs("error: --cooldown must be a non-negative number\n", stderr);
                    return 2;
                }
                break;
            case 'n':
                if (!parse_pos_int(optarg, &cfg->topn)) {
                    fputs("error: --top must be a positive integer\n", stderr);
                    return 2;
                }
                break;
            case 'l':
                cfg->logfile = optarg;
                break;
            case 'y':
                cfg->syslog = true;
                break;
            case 'q':
                cfg->quiet = true;
                break;
            case '1':
                cfg->once = true;
                break;
            case 'h':
                usage(argv[0]);
                return 1;
            default:
                usage(argv[0]);
                return 2;
        }
    }
    if (optind < argc) {
        fprintf(stderr, "error: unexpected argument '%s'\n", argv[optind]);
        return 2;
    }
    return 0;

bad_interval:
    fputs("error: --interval must be a positive number\n", stderr);
    return 2;
}

/* -------------------------------------------------------------------- main */

int main(int argc, char **argv) {
    Config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.interval = 1.0;
    cfg.cpu_pct = 80.0;
    cfg.mem_mb = 1024.0;
    cfg.mem_pct = 0.0;
    cfg.sustained = 3;
    cfg.cooldown = 60.0;
    cfg.topn = 10;

    int rc = parse_args(argc, argv, &cfg);
    if (rc) return rc == 1 ? 0 : 2;

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);
    if (cfg.syslog) openlog("procmon", LOG_PID | LOG_NDELAY, LOG_DAEMON);

    g_hz = sysconf(_SC_CLK_TCK);
    long page = sysconf(_SC_PAGESIZE);
    if (g_hz <= 0 || page <= 0) {
        fputs("error: cannot query system clock/page size\n", stderr);
        return 1;
    }
    g_page_mb = (double)page / (1024.0 * 1024.0);

    const pid_t self = getpid();
    SampleVec cur = {0};
    PrevVec prev = {0};
    AlertVec alerts = {0};
    StrVec pending = {0};

    struct timespec start_ts, prev_ts, now;
    clock_gettime(CLOCK_MONOTONIC, &start_ts);
    prev_ts = start_ts;

    bool primed = false;
    unsigned long sample_idx = 0;

    for (;;) {
        if (g_stop) break;

        const double total_mb = read_total_mem_mb();

        cur.n = 0;
        scan_proc(&cur);
        /* Drop our own pid so the monitor never alerts on itself. */
        size_t w = 0;
        for (size_t i = 0; i < cur.n; i++) {
            if (cur.v[i].pid == (int)self) continue;
            if (w != i) cur.v[w] = cur.v[i];
            w++;
        }
        cur.n = w;
        qsort(cur.v, cur.n, sizeof *cur.v, cmp_sample);

        clock_gettime(CLOCK_MONOTONIC, &now);

        if (!primed) {
            primed = true;  /* first pass only primes the CPU delta baseline */
        } else {
            double elapsed = ts_sec(&now) - ts_sec(&prev_ts);
            if (elapsed < 1e-3) elapsed = 1e-3;
            const double now_sec = ts_sec(&now) - ts_sec(&start_ts);

            Row *rows = malloc(sizeof(Row) * (cur.n ? cur.n : 1));
            if (!rows) die_oom();
            size_t nr = 0;
            char msg[1024];

            for (size_t i = 0; i < cur.n; i++) {
                const Sample *s = &cur.v[i];

                double cpu = 0.0;
                const Prev *p = find_prev(&prev, s->pid, s->start);
                if (p) {
                    unsigned long long a = (unsigned long long)p->utime + p->stime;
                    unsigned long long b = (unsigned long long)s->utime + s->stime;
                    if (b >= a) cpu = (double)(b - a) / (double)g_hz / elapsed * 100.0;
                }

                const bool cpu_hit = cfg.cpu_pct > 0.0 && cpu >= cfg.cpu_pct;
                const bool mem_mb_hit = cfg.mem_mb > 0.0 && s->rss_mb >= cfg.mem_mb;
                const double mem_pct = total_mb > 0.0 ? s->rss_mb / total_mb * 100.0 : 0.0;
                const bool mem_pct_hit = cfg.mem_pct > 0.0 && mem_pct >= cfg.mem_pct;

                double score = 0.0;
                if (cfg.cpu_pct > 0.0) score = fmax(score, cpu / cfg.cpu_pct);
                if (cfg.mem_mb > 0.0) score = fmax(score, s->rss_mb / cfg.mem_mb);
                if (cfg.mem_pct > 0.0) score = fmax(score, mem_pct / cfg.mem_pct);

                rows[nr].pid = s->pid;
                rows[nr].state = s->state;
                rows[nr].cpu = cpu;
                rows[nr].rss_mb = s->rss_mb;
                rows[nr].score = score;
                snprintf(rows[nr].comm, sizeof rows[nr].comm, "%s", s->comm);
                nr++;

                /* Sustained-threshold alert with cooldown. */
                Alert *al = alert_slot(&alerts, s->pid, s->start);
                if (cpu_hit || mem_mb_hit || mem_pct_hit) {
                    al->count++;
                } else {
                    al->count = 0;
                    al->last_alert = NEVER;
                }

                if (al->count >= cfg.sustained) {
                    const bool cooled = al->last_alert == NEVER ||
                                        (now_sec - al->last_alert) >= cfg.cooldown;
                    if (cooled) {
                        char *m = msg;
                        size_t left = sizeof msg;
                        int w2 = snprintf(m, left,
                                          "pid=%d comm=\"%s\" cpu=%.1f%% rss=%.1fMB state=%c sustained=%d/%d",
                                          s->pid, s->comm, cpu, s->rss_mb, s->state,
                                          al->count, cfg.sustained);
                        if (w2 > 0 && (size_t)w2 < left) { m += w2; left -= (size_t)w2; }
                        if (cpu_hit)
                            w2 = snprintf(m, left, " [cpu>=%.1f%%]", cfg.cpu_pct);
                        else w2 = 0;
                        if (w2 > 0 && (size_t)w2 < left) { m += w2; left -= (size_t)w2; }
                        if (mem_mb_hit)
                            w2 = snprintf(m, left, " [mem>=%.0fMB]", cfg.mem_mb);
                        else w2 = 0;
                        if (w2 > 0 && (size_t)w2 < left) { m += w2; left -= (size_t)w2; }
                        if (mem_pct_hit)
                            w2 = snprintf(m, left, " [mem=%.1f%% of %.0fMB]",
                                          mem_pct, total_mb);
                        else w2 = 0;
                        (void)w2;

                        strvec_push(&pending, msg);
                        al->last_alert = now_sec;
                    }
                }
            }

            qsort(rows, nr, sizeof *rows, cmp_row);
            if (!cfg.quiet || cfg.once)
                print_report(rows, nr, &cfg, total_mb, elapsed, sample_idx + 1);
            for (size_t i = 0; i < pending.n; i++)
                emit_alert(&cfg, pending.v[i]);
            strvec_clear(&pending);
            free(rows);

            sample_idx++;
            if (cfg.once) break;
        }

        /* Carry ticks forward; forget pids that disappeared. */
        prev.n = 0;
        for (size_t i = 0; i < cur.n; i++) {
            if (prev.n == prev.cap) {
                prev.cap = prev.cap ? prev.cap * 2 : 256;
                prev.v = realloc(prev.v, prev.cap * sizeof *prev.v);
                if (!prev.v) die_oom();
            }
            prev.v[prev.n].pid = cur.v[i].pid;
            prev.v[prev.n].start = cur.v[i].start;
            prev.v[prev.n].utime = cur.v[i].utime;
            prev.v[prev.n].stime = cur.v[i].stime;
            prev.n++;
        }
        prune_alerts(&alerts, &cur);

        prev_ts = now;

        /* Sleep in small steps so SIGINT/SIGTERM are handled promptly. */
        const double deadline = ts_sec(&prev_ts) + cfg.interval;
        for (;;) {
            clock_gettime(CLOCK_MONOTONIC, &now);
            double left = deadline - ts_sec(&now);
            if (g_stop || left <= 0.0) break;
            if (left > 0.1) left = 0.1;
            struct timespec req;
            req.tv_sec = (time_t)left;
            req.tv_nsec = (long)((left - (double)req.tv_sec) * 1e9);
            nanosleep(&req, NULL);
        }
    }

    free(cur.v);
    free(prev.v);
    free(alerts.v);
    free(pending.v);
    if (cfg.syslog) closelog();
    return 0;
}