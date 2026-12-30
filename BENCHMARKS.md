# Reproducing performance and classifier measurements

Run from a clean checkout with the lockfile. Record Ruby, OS, processor, storage, class counts and concurrent loads alongside measurements. See [historical measurements](ROADMAP.md).

| Command after bundle exec ruby | Measurement |
| --- | --- |
| benchmark/quality.rb | Synthetic regression budgets v1–v5 |
| benchmark/phiusiil.rb data.csv split expanded | Independent dataset, fixed registrable domain split |
| benchmark/temporal.rb dated.csv 2026-01-01 | Held-out future observations on unseen domains |
| benchmark/import.rb 10000000 | One SQLite transaction, reopening and integrity checks |
| benchmark/shards.rb 50000000 6 | Six independent SQLite databases on a fork-capable host |
| benchmark/mixed.rb 60000 | Concurrent reader consistency during replacement |
| benchmark/soak.rb 7200 | Two-hour offline worker, allocation and memory regression check |
| benchmark/bulk.rb 5 200 | Ordered results under simulated latency and failure |

The sharded workload includes CSV generation, six imports, verification and reopening. It is not a measurement of one shared index. Allow several GiB for scratch files. The soak timing includes forced garbage collections. Benchmark data must never be submitted to an external analysis provider.

## Single SQLite index and workspace

On the local Linux development machine with Ruby 4.1.0, the 50,000,000-row
single-file SQLite replacement took 728.845 seconds (68,602 rows/s). The
database occupied 3,561,701,376 bytes. Process peak RSS was 53,372 KiB.
Input generation and verification are outside this timer. Reopening,
deterministic positive and negative samples and SQLite quick_check passed.
Use `bundle exec ruby benchmark/import.rb 50000000` on a scratch volume.

Run `ruby -Ilib benchmark/workspace.rb 1000000` with the Rails adapter installed.
This inserts synthetic summaries in batches and times one full-range dashboard
query. Run `ruby -Ilib benchmark/postgres.rb 10000000` only with
`TI_TEST_POSTGRES` set to a disposable PostgreSQL instance.

With Ruby 4.0.5, Active Record 8.1.4.1 and SQLite, one million synthetic
rows took 54.780 seconds to insert. Fetching the latest 15 rows, total,
daily verdicts and review count from this dataset took 0.248 seconds without
an aggregate cache. This is a single local SQL benchmark, excluding HTTP,
browser rendering and concurrent users.

PostgreSQL 17 on a disposable local container with Ruby 4.0.5 completed
the 10,000,000-row COPY replacement, deduplication and distinct count in
343.236 seconds (29,134 rows/s). First, middle, last and absent ASN checks
passed. Data generation and verification are outside the import timer.

A ten-minute offline worker test using Ruby 4.1.0 processed 3,922,176 rows.
Sampled RSS started at 51,272 KiB and peaked at 55,376 KiB. One thread
remained after shutdown. Repeat under your expected workload before sizing
a deployment.
