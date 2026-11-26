# Sprint 9 Non-LRO ML Generalization Experiment

Exploratory comparison on frozen `unified_splits.pkl` (`unified_v1` serving bundle preserved untouched).

| Regime | Model | Features | Test Macro F1 | Test DOS Recall | Test Benign FPR |
| --- | --- | ---: | ---: | ---: | ---: |
| `baseline_20` | `random_forest` | 20 | 98.698811% | 99.860132% | 0.164314% |
| `baseline_20` | `xgboost` | 20 | 99.187736% | 99.959205% | 0.076300% |
| `mtu_clipped_20` | `random_forest` | 20 | 99.637858% | 99.839734% | 0.170013% |
| `mtu_clipped_20` | `xgboost` | 20 | 99.132221% | 99.953377% | 0.079783% |
| `no_packet_size_stats_17` | `random_forest` | 17 | 99.643415% | 99.816423% | 0.141836% |
| `no_packet_size_stats_17` | `xgboost` | 17 | 98.923624% | 99.924238% | 0.114608% |

## Live 1500-MTU Real-Tool PCAP Flow Predictions (No Burst Rules)

- `baseline_20` / `random_forest` on `curl` DoS (`10.210.0.4`): `{'BENIGN': 50}`
- `baseline_20` / `xgboost` on `curl` DoS (`10.210.0.4`): `{'PORTSCAN': 1, 'BENIGN': 49}`
- `mtu_clipped_20` / `random_forest` on `curl` DoS (`10.210.0.4`): `{'BENIGN': 50}`
- `mtu_clipped_20` / `xgboost` on `curl` DoS (`10.210.0.4`): `{'PORTSCAN': 1, 'BENIGN': 49}`
- `no_packet_size_stats_17` / `random_forest` on `curl` DoS (`10.210.0.4`): `{'PORTSCAN': 1, 'BENIGN': 49}`
- `no_packet_size_stats_17` / `xgboost` on `curl` DoS (`10.210.0.4`): `{'PORTSCAN': 1, 'BENIGN': 49}`
