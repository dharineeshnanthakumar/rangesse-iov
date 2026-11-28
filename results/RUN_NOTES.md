Full profile, run on a laptop from 21:38:47 on 27 November to 00:07:59 on 28 November 2026 (IST):
149.2 min wall clock (`/usr/bin/time`: 2:29:11 elapsed, 91% CPU, peak RSS 3.7 GB), exit 0.
The run was wrapped in `systemd-inhibit --what=sleep:idle`. The system journal has no suspend
between 21:30 and 00:15; on 19–20 November it logged all three suspends of the earlier run.
So no part of this run was asleep. The report (`python -m rangesse.eval.report`) ran right after,
at 00:08. Source: `results/bench_logs/` (`bench.started`, `bench_full.log`, `report.log`).

| Experiment | Started | Wall clock | Asleep | Active |
| --- | --- | --- | --- | --- |
| E1 | 21:38:48 | 4.8 min | 0 | 4.8 min |
| E2 | 21:43:38 | 48.6 min | 0 | 48.6 min |
| E3 | 22:32:15 | 31.0 min | 0 | 31.0 min |
| E4 | 23:03:17 | 7.5 min | 0 | 7.5 min |
| E5 | 23:10:46 | 32.8 min | 0 | 32.8 min |
| E6 | 23:43:32 | 11.4 min | 0 | 11.4 min |
| E7 | 23:54:54 | 3.6 min | 0 | 3.6 min |
| E8 | 23:58:28 | 9.5 min | 0 | 9.5 min |

- Start times and wall-clock durations come from each experiment's JSON (`started`, `duration_s`).
  They add up to the run's 149.2 min.
- Timed samples use Python's `perf_counter`, a monotonic clock. With no suspend in this run, the
  `duration_s` wall-clock field and the timed samples measure the same elapsed time.
- In E2, three of the 13 points have a p95/median spread above 1.06: the top-level merge at
  n = 65536 (1.37), the merge at n = 32768 (1.17) and the build at n = 1024 (1.10). Nothing was
  suspended, so sleep is not the cause; the cause was not investigated.
- E3's p95 is 2–5 times its median in every row (median ratio 2.9). That comes from the queries
  themselves: ranges of the same width return very different numbers of records, depending on
  where they fall in the data.
- Databases were on btrfs on an NVMe disk (results/tmp), so SQLite's fsync had its real cost.
- This run replaces the 19–20 November run, whose E2 and E3 overlapped three suspends (8 h 26 min
  asleep). Those results are in git history (commit `d6349a3`).
