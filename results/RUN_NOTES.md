The machine (a laptop) suspended three times during this run, from the system journal:
23:03 to 23:58 on 19 November, 00:14 to 07:38 and 07:58 to 08:05 on 20 November (IST),
8 h 26 min in all. The full run started at 22:24, after the quick profile (22:21 to 22:24,
no suspend), and finished at 09:10. It was active for about 2 h 20 min.

| Experiment | Wall clock | Asleep | Active |
| --- | --- | --- | --- |
| E1 | 3.3 min | 0 | 3.3 min |
| E2 | 552.0 min | 499.9 min | 52.2 min |
| E3 | 41.5 min | 6.3 min | 35.2 min |
| E4 | 10.0 min | 0 | 10.0 min |
| E5 | 39.2 min | 0 | 39.2 min |

- Timed samples use Python's `perf_counter`, a monotonic clock that does not advance while
  the machine sleeps, so suspended time is not counted in any latency or build time. The
  `duration_s` field in each JSON file is wall-clock time and does include it.
- A sample that straddled a suspend, or ran just after a resume, can still be an outlier. E2
  overlapped all three suspends and E3 the last one; E1, E4 and E5 overlapped none. In E2 only
  two points show unusual spread: the build at n = 65536 (p95/median 1.33) and the top-level
  merge (1.14). Every other E2 point stays within 1.06.
- E3's p95 is often several times its median, including at points that did not overlap a
  suspend. That comes from the queries themselves: ranges of the same width return very
  different numbers of records, depending on where they fall in the data.
- Databases were on btrfs on an NVMe disk (results/tmp), so SQLite's fsync had its real cost.
- To rerun without suspends: `systemd-inhibit --what=sleep:idle .venv/bin/python -m
  rangesse.eval.bench --full`. E2 and E3 are the ones worth repeating (about 1.5 h active).
