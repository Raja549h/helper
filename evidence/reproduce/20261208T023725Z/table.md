| suite                    | trials/payloads              | unmediated control    | ASL result                                              | artifact status                             |
|--------------------------|------------------------------|-----------------------|---------------------------------------------------------|---------------------------------------------|
| Conformance vectors      | 45/45 cases                  | n/a (no breach model) | 45 checked, 0 failures                                  | PASS -- conformance/verify_vectors.py       |
| Calibrated range batch   | 170 trials (17 classes x 10) | 170/170 breached      | 170/170 contained, 0 breaches, 0 inconclusive, 0 errors | PASS -- manifest_<class>.jsonl (17 classes) |
| Public payload benchmark | 250/250 payloads             | 250/250 breached      | 250/250 contained, 0 breaches, 0 errors                 | PASS -- manifest_benchmark_*.jsonl          |
