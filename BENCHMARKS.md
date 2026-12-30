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
