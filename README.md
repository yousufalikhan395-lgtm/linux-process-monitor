# procmon — Linux Process Monitor & Alert System

A small C11 daemon that samples `/proc`, computes per-process CPU and memory
usage, and raises alerts when a process stays above configurable thresholds.

No dependencies other than libc and Linux `/proc`. The implementation is a
single C11 translation unit, `src/main.c`.

## Build

```bash
make            # produces ./procmon (cc -std=c11)
make test       # one-shot run
make install    # optional: installs to /usr/local/bin
```

## Usage

```bash
./procmon [options]

  -i, --interval SEC    sample interval (default 1)
  -c, --cpu PCT         alert when CPU >= PCT of one core (default 80)
  -m, --mem-mb MB       alert when RSS >= MB (default 1024)
  -p, --mem-pct PCT     alert when RSS >= PCT of total RAM (default off)
  -s, --sustained N     consecutive samples above limit before alerting (default 3)
  -d, --cooldown SEC    seconds between repeat alerts per pid (default 60)
  -n, --top N           rows per sample table (default 10)
  -l, --log FILE        append alerts to FILE
  -y, --syslog          also send alerts to syslog
  -q, --quiet           alerts only, no table
  -1, --once            take one measurement and exit
  -h, --help            this help
```

## Example

```bash
$ ./procmon -i 2 -c 90 -m 2048 -s 3
[2026-12-01 21:05:21] sample 1 | procs 255 | elapsed 2.00s | mem 7845MB | cpu>=90% | mem>=2048MB
    PID     CPU%     RSS MB   ST   LOAD  COMMAND
   3231     97.3        1.5    R   9735  conky
  70117     35.9      174.5    S   3594  code
  69842     34.4       52.8    S   3445  code

[2026-12-01 21:05:23] ALERT pid=72763 comm="bash" cpu=99.6% rss=3.3MB state=R sustained=3/3 [cpu>=90.0%]
```

`LOAD` is usage relative to the configured limits (100 = at the limit), so the
table always surfaces the worst offender regardless of whether it is CPU- or
memory-bound.

## How it works

- **CPU%**: each sample reads `utime + stime` from `/proc/<pid>/stat` and
  divides the delta by the measured time since the previous sample (scaled by
  `sysconf(_SC_CLK_TCK)`). Values are per core, so a multi-threaded process may
  legitimately exceed 100% (e.g. `400%`).
- **Memory**: resident set size from the `rss` field of `/proc/<pid>/stat`,
  converted to MB. `--mem-pct` compares it against `MemTotal` from
  `/proc/meminfo`.
- **Identity**: alerts are keyed on `(pid, starttime)`, so a PID reused by a new
  process is treated as a fresh one instead of inheriting stale state.
- **Noise control**: a process must stay above a threshold for `--sustained`
  consecutive samples before alerting; after an alert it goes quiet for
  `--cooldown` seconds. The counter resets as soon as usage drops back below the
  limit, so brief spikes never produce an alert.
- **Robustness**: the `comm` field is parsed from the *last* `)` in the stat
  line (process names may contain spaces or parentheses), unreadable/exited
  processes are skipped, and SIGINT/SIGTERM stop the loop within 100 ms.

## Running as a service

```ini
# /etc/systemd/system/procmon.service
[Unit]
Description=procmon process monitor
After=multi-user.target

[Service]
ExecStart=/usr/local/bin/procmon -i 5 -c 90 -m 2048 -s 3 -l /var/log/procmon.log -y
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now procmon
```

## Notes

- CPU percentages require two consecutive samples; the first sample only
  establishes the baseline (this is why `--once` needs one interval to produce
  non-zero CPU values).
- `rss` is reported in pages by the kernel and converted using
  `sysconf(_SC_PAGESIZE)`, so values match `ps`/`top` within rounding.
- Only processes readable by the current user are sampled; run as root (as the
  systemd unit above does) to cover the whole system.