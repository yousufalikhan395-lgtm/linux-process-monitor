/*
 * procmon - Linux process monitor & alert system
 *
 * Samples /proc every interval, computes per-process CPU usage from the delta
 * of utime+stime and resident memory from RSS, then raises alerts when
 * configurable CPU% / memory thresholds are exceeded for a sustained number
 * of consecutive samples.
 *
 * No dependencies beyond libc and the Linux /proc filesystem.
 * Build: make      Run: ./procmon --help
 */

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fstream>
#include <getopt.h>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <syslog.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

volatile std::sig_atomic_t g_stop = 0;
void handleSignal(int) { g_stop = 1; }

using Clock = std::chrono::steady_clock;
constexpr double kNever = -1e300;

struct Config {
    double intervalSec = 1.0;
    double cpuPercent = 80.0;   // % of one core (multi-threaded apps can exceed 100)
    double memMb = 1024.0;      // absolute resident memory
    double memPercent = 0.0;    // % of total RAM, 0 = disabled
    int sustainedSamples = 3;   // consecutive samples above threshold before alerting
    double cooldownSec = 60.0;  // minimum gap between repeat alerts for the same pid
    int topN = 10;              // rows shown in the per-sample table
    bool quiet = false;         // alerts only, no table
    bool once = false;          // one measurement then exit
    bool syslog = false;        // also send alerts to syslog
    std::string logFile;        // append alerts to this file
};

struct RawStat {
    std::string comm;
    char state = '?';
    unsigned long utime = 0;
    unsigned long stime = 0;
    unsigned long long startTime = 0;
    long rssPages = 0;
};

// pid + process start time: the pair is unique even after PID reuse.
struct Key {
    int pid;
    unsigned long long start;
    bool operator<(const Key &o) const {
        return pid != o.pid ? pid < o.pid : start < o.start;
    }
};

struct TickPair {
    unsigned long utime;
    unsigned long stime;
};

struct AlertState {
    int count = 0;
    double lastAlert = kNever;
};

struct SampleEntry {
    Key key;
    RawStat st;
    double rssMb;
};

struct Row {
    int pid;
    std::string comm;
    char state;
    double cpu;
    double rssMb;
    double score;  // usage relative to the configured thresholds (1.0 = at limit)
};

// ---------------------------------------------------------------- /proc input

bool readStat(int pid, RawStat &out) {
    std::ifstream f("/proc/" + std::to_string(pid) + "/stat");
    if (!f) return false;
    std::string line;
    if (!std::getline(f, line)) return false;

    // The comm field is parenthesised and may contain spaces or ')', so parse
    // from the last ')' onward.
    const auto open = line.find('(');
    const auto close = line.rfind(')');
    if (open == std::string::npos || close == std::string::npos || close < open) return false;

    out.comm = line.substr(open + 1, close - open - 1);

    std::istringstream rest(line.substr(close + 1));
    std::vector<std::string> tok;
    std::string t;
    while (rest >> t) tok.push_back(t);

    // tok[0] is field 3 (state) of /proc/[pid]/stat.
    // utime=14 -> 11, stime=15 -> 12, starttime=22 -> 19, rss=24 -> 21.
    if (tok.size() < 22) return false;
    try {
        out.state = tok[0].empty() ? '?' : tok[0][0];
        out.utime = std::stoul(tok[11]);
        out.stime = std::stoul(tok[12]);
        out.startTime = std::stoull(tok[19]);
        out.rssPages = std::stol(tok[21]);
    } catch (const std::exception &) {
        return false;  // racy read: process exited mid-write
    }
    return true;
}

std::vector<int> listPids() {
    std::vector<int> pids;
    DIR *d = opendir("/proc");
    if (!d) return pids;
    while (struct dirent *e = readdir(d)) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        char *end = nullptr;
        long v = std::strtol(e->d_name, &end, 10);
        if (end && *end == '\0' && v > 0) pids.push_back(static_cast<int>(v));
    }
    closedir(d);
    return pids;
}

double readTotalMemMb() {
    std::ifstream f("/proc/meminfo");
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("MemTotal:", 0) != 0) continue;
        std::istringstream is(line.substr(9));
        double kb = 0.0;
        if (is >> kb) return kb / 1024.0;
    }
    return 0.0;
}

// ------------------------------------------------------------------- helpers

std::string timestampNow() {
    std::time_t t = std::time(nullptr);
    std::tm tm{};
    localtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S", &tm);
    return buf;
}

std::string truncate(const std::string &s, size_t n) {
    if (s.size() <= n) return s;
    return s.substr(0, n - 3) + "...";
}

void usage(std::ostream &os, const char *prog) {
    os << "procmon - Linux process monitor & alert system\n\n"
       << "Usage: " << prog << " [options]\n\n"
       << "  -i, --interval SEC    sample interval (default 1)\n"
       << "  -c, --cpu PCT         alert when CPU >= PCT of one core (default 80)\n"
       << "  -m, --mem-mb MB       alert when RSS >= MB (default 1024)\n"
       << "  -p, --mem-pct PCT     alert when RSS >= PCT of total RAM (default off)\n"
       << "  -s, --sustained N     consecutive samples above limit before alerting (default 3)\n"
       << "  -d, --cooldown SEC    seconds between repeat alerts per pid (default 60)\n"
       << "  -n, --top N           rows per sample table (default 10)\n"
       << "  -l, --log FILE        append alerts to FILE\n"
       << "  -y, --syslog          also send alerts to syslog\n"
       << "  -q, --quiet           alerts only, no table\n"
       << "  -1, --once            take one measurement and exit\n"
       << "  -h, --help            this help\n\n"
       << "Examples:\n"
       << "  " << prog << " -i 2 -c 90 -m 2048 -s 5\n"
       << "  " << prog << " -p 20 -c 200 -l /var/log/procmon.log -y\n";
}

bool parseDouble(const char *s, double &out) {
    if (!s || !*s) return false;
    char *end = nullptr;
    errno = 0;
    double v = std::strtod(s, &end);
    if (errno != 0 || end == s || *end != '\0' || !std::isfinite(v)) return false;
    out = v;
    return true;
}

bool parsePositiveInt(const char *s, int &out) {
    if (!s || !*s) return false;
    char *end = nullptr;
    errno = 0;
    long v = std::strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v <= 0 || v > 1000000) return false;
    out = static_cast<int>(v);
    return true;
}

// ----------------------------------------------------------------- CLI parse

bool parseArgs(int argc, char **argv, Config &cfg, bool &exitNow) {
    static const struct option kLongOpts[] = {
        {"interval",  required_argument, nullptr, 'i'},
        {"cpu",       required_argument, nullptr, 'c'},
        {"mem-mb",    required_argument, nullptr, 'm'},
        {"mem-pct",   required_argument, nullptr, 'p'},
        {"sustained", required_argument, nullptr, 's'},
        {"cooldown",  required_argument, nullptr, 'd'},
        {"top",       required_argument, nullptr, 'n'},
        {"log",       required_argument, nullptr, 'l'},
        {"syslog",    no_argument,       nullptr, 'y'},
        {"quiet",     no_argument,       nullptr, 'q'},
        {"once",      no_argument,       nullptr, '1'},
        {"help",      no_argument,       nullptr, 'h'},
        {nullptr, 0, nullptr, 0},
    };

    optind = 1;
    int c;
    while ((c = getopt_long(argc, argv, "i:c:m:p:s:d:n:l:yq1h", kLongOpts, nullptr)) != -1) {
        switch (c) {
            case 'i':
                if (!parseDouble(optarg, cfg.intervalSec) || cfg.intervalSec <= 0.0) {
                    std::cerr << "error: --interval must be a positive number\n";
                    return false;
                }
                break;
            case 'c':
                if (!parseDouble(optarg, cfg.cpuPercent) || cfg.cpuPercent <= 0.0) {
                    std::cerr << "error: --cpu must be a positive number\n";
                    return false;
                }
                break;
            case 'm':
                if (!parseDouble(optarg, cfg.memMb) || cfg.memMb <= 0.0) {
                    std::cerr << "error: --mem-mb must be a positive number\n";
                    return false;
                }
                break;
            case 'p':
                if (!parseDouble(optarg, cfg.memPercent) || cfg.memPercent <= 0.0) {
                    std::cerr << "error: --mem-pct must be a positive number\n";
                    return false;
                }
                break;
            case 's':
                if (!parsePositiveInt(optarg, cfg.sustainedSamples)) {
                    std::cerr << "error: --sustained must be a positive integer\n";
                    return false;
                }
                break;
            case 'd':
                if (!parseDouble(optarg, cfg.cooldownSec) || cfg.cooldownSec < 0.0) {
                    std::cerr << "error: --cooldown must be a non-negative number\n";
                    return false;
                }
                break;
            case 'n':
                if (!parsePositiveInt(optarg, cfg.topN)) {
                    std::cerr << "error: --top must be a positive integer\n";
                    return false;
                }
                break;
            case 'l':
                cfg.logFile = optarg;
                break;
            case 'y':
                cfg.syslog = true;
                break;
            case 'q':
                cfg.quiet = true;
                break;
            case '1':
                cfg.once = true;
                break;
            case 'h':
                usage(std::cout, argv[0]);
                exitNow = true;
                return true;
            default:
                usage(std::cerr, argv[0]);
                return false;
        }
    }
    if (optind < argc) {
        std::cerr << "error: unexpected argument '" << argv[optind] << "'\n";
        return false;
    }
    return true;
}

// -------------------------------------------------------------------- output

void emitAlert(const Config &cfg, const std::string &msg) {
    std::string line = "[" + timestampNow() + "] ALERT " + msg;
    std::cout << line << std::endl;

    if (!cfg.logFile.empty()) {
        std::ofstream f(cfg.logFile, std::ios::app);
        if (f) f << line << '\n';
        else std::cerr << "warning: cannot write log file " << cfg.logFile << "\n";
    }
    if (cfg.syslog) syslog(LOG_WARNING, "%s", msg.c_str());
}

std::string formatRow(const Row &r) {
    std::ostringstream os;
    os << std::setw(7) << r.pid
       << std::setw(8) << std::fixed << std::setprecision(1) << r.cpu
       << std::setw(10) << r.rssMb
       << std::setw(4) << r.state
       << std::setw(6) << static_cast<long>(std::lround(r.score * 100.0))
       << "  " << truncate(r.comm, 40);
    return os.str();
}

void printReport(const std::vector<Row> &rows, const Config &cfg,
                 unsigned long idx, double totalMb, double elapsed) {
    std::ostringstream os;
    os << '[' << timestampNow() << "] sample " << idx
       << " | procs " << rows.size()
       << " | elapsed " << std::fixed << std::setprecision(2) << elapsed << "s"
       << " | mem " << std::setprecision(0) << totalMb << "MB"
       << " | cpu>=" << std::setprecision(0) << cfg.cpuPercent << "%"
       << " | mem>=" << cfg.memMb << "MB";
    if (cfg.memPercent > 0.0) os << " or " << std::setprecision(1) << cfg.memPercent << "%RAM";
    os << '\n';

    os << std::setw(7) << "PID" << std::setw(8) << "CPU%" << std::setw(10) << "RSS MB"
       << std::setw(4) << "ST" << std::setw(6) << "LOAD" << "  COMMAND\n";

    const int n = std::min<int>(cfg.topN, static_cast<int>(rows.size()));
    for (int i = 0; i < n; ++i) os << formatRow(rows[i]) << '\n';
    os << std::endl;

    std::cout << os.str();
}

// ---------------------------------------------------------------------- main

}  // namespace

int main(int argc, char **argv) {
    Config cfg;
    bool exitNow = false;
    if (!parseArgs(argc, argv, cfg, exitNow)) return 2;
    if (exitNow) return 0;

    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);
    if (cfg.syslog) openlog("procmon", LOG_PID | LOG_NDELAY, LOG_DAEMON);

    const long hz = sysconf(_SC_CLK_TCK);
    const long pageSize = sysconf(_SC_PAGESIZE);
    const int self = static_cast<int>(getpid());
    if (hz <= 0 || pageSize <= 0) {
        std::cerr << "error: cannot query system clock/page size\n";
        return 1;
    }

    const double bytesToMb = static_cast<double>(pageSize) / (1024.0 * 1024.0);

    std::map<Key, TickPair> prevTicks;
    std::map<Key, AlertState> alertState;
    const auto startTime = Clock::now();
    Clock::time_point prevStamp = startTime;

    bool primed = false;
    unsigned long sampleIdx = 0;

    while (!g_stop) {
        const double totalMb = readTotalMemMb();
        const int cpuHz = static_cast<int>(hz);

        std::vector<SampleEntry> sample;
        sample.reserve(1024);
        for (int pid : listPids()) {
            if (pid == self) continue;  // never alert on ourselves
            RawStat st;
            if (!readStat(pid, st)) continue;
            SampleEntry e;
            e.key = Key{pid, st.startTime};
            e.st = std::move(st);
            e.rssMb = e.st.rssPages * bytesToMb;
            sample.push_back(std::move(e));
        }

        if (!primed) {
            primed = true;  // first pass only primes the CPU delta baseline
        } else {
            const auto now = Clock::now();
            const double elapsed = std::chrono::duration<double>(now - prevStamp).count();
            const double nowSec = std::chrono::duration<double>(now - startTime).count();

            std::vector<Row> rows;
            rows.reserve(sample.size());
            std::vector<std::string> alertLines;

            for (const auto &e : sample) {
                double cpu = 0.0;
                auto it = prevTicks.find(e.key);
                if (it != prevTicks.end()) {
                    const unsigned long long a =
                        static_cast<unsigned long long>(it->second.utime) + it->second.stime;
                    const unsigned long long b =
                        static_cast<unsigned long long>(e.st.utime) + e.st.stime;
                    if (b >= a) {
                        const double dt = elapsed > 1e-3 ? elapsed : 1e-3;
                        cpu = static_cast<double>(b - a) / cpuHz / dt * 100.0;
                    }
                }

                const bool cpuHit = cfg.cpuPercent > 0.0 && cpu >= cfg.cpuPercent;
                const bool memMbHit = cfg.memMb > 0.0 && e.rssMb >= cfg.memMb;
                const double memPct = (totalMb > 0.0) ? e.rssMb / totalMb * 100.0 : 0.0;
                const bool memPctHit = cfg.memPercent > 0.0 && memPct >= cfg.memPercent;

                double score = 0.0;
                if (cfg.cpuPercent > 0.0) score = std::max(score, cpu / cfg.cpuPercent);
                if (cfg.memMb > 0.0) score = std::max(score, e.rssMb / cfg.memMb);
                if (cfg.memPercent > 0.0) score = std::max(score, memPct / cfg.memPercent);

                Row r;
                r.pid = e.key.pid;
                r.comm = e.st.comm;
                r.state = e.st.state;
                r.cpu = cpu;
                r.rssMb = e.rssMb;
                r.score = score;
                rows.push_back(std::move(r));

                // Sustained-threshold alert with cooldown.
                AlertState &as = alertState[e.key];
                if (cpuHit || memMbHit || memPctHit) {
                    ++as.count;
                } else {
                    as.count = 0;
                    as.lastAlert = kNever;
                }

                if (as.count >= cfg.sustainedSamples) {
                    const bool cooledDown =
                        as.lastAlert == kNever || (nowSec - as.lastAlert) >= cfg.cooldownSec;
                    if (cooledDown) {
                        std::ostringstream m;
                        m << "pid=" << e.key.pid << " comm=\"" << e.st.comm
                          << "\" cpu=" << std::fixed << std::setprecision(1) << cpu
                          << "% rss=" << e.rssMb << "MB state=" << e.st.state
                          << " sustained=" << as.count << "/" << cfg.sustainedSamples;
                        if (cpuHit) m << " [cpu>=" << cfg.cpuPercent << "%]";
                        if (memMbHit) m << " [mem>=" << cfg.memMb << "MB]";
                        if (memPctHit) m << " [mem=" << std::setprecision(1) << memPct
                                         << "% of " << std::setprecision(0) << totalMb << "MB]";
                        alertLines.push_back(m.str());
                        as.lastAlert = nowSec;
                    }
                }
            }

            std::sort(rows.begin(), rows.end(),
                      [](const Row &a, const Row &b) { return a.score > b.score; });

            if (!cfg.quiet || cfg.once) {
                printReport(rows, cfg, sampleIdx + 1, totalMb, elapsed);
            }
            for (const auto &line : alertLines) emitAlert(cfg, line);

            ++sampleIdx;
            if (cfg.once) break;
        }

        // Carry ticks forward; forget pids that disappeared.
        prevTicks.clear();
        for (const auto &e : sample) prevTicks[e.key] = TickPair{e.st.utime, e.st.stime};
        for (auto a = alertState.begin(); a != alertState.end();) {
            if (prevTicks.find(a->first) == prevTicks.end()) a = alertState.erase(a);
            else ++a;
        }

        prevStamp = Clock::now();

        // Sleep in small steps so SIGINT/SIGTERM are handled promptly.
        const auto deadline = prevStamp + std::chrono::duration_cast<Clock::duration>(
                                            std::chrono::duration<double>(cfg.intervalSec));
        while (!g_stop && Clock::now() < deadline) {
            const auto left =
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
            if (left <= 0) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(std::min<long long>(left, 100)));
        }
    }

    if (cfg.syslog) closelog();
    return 0;
}