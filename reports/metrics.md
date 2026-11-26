| Feature set | Model | Threshold (tuned on val) | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|---|---|---|
| flow (27) | RandomForest | default = 0.500 | 0.969 | 0.614 | 0.752 | 0.026 | 0.959 | 0.961 |
| flow (27) | RandomForest | max_f1 = 0.420 | 0.970 | 0.658 | 0.784 | 0.027 | 0.959 | 0.961 |
| flow (27) | RandomForest | fpr_1pct = 0.080 | 0.920 | 0.870 | 0.894 | 0.100 | 0.959 | 0.961 |
| flow (27) | IsolationForest | max_f1 = 0.500 | 0.973 | 0.633 | 0.767 | 0.023 | 0.941 | 0.954 |
| flow (27) | IsolationForest | fpr_1pct = 0.577 | 0.984 | 0.578 | 0.728 | 0.013 | 0.941 | 0.954 |
| full (41) | RandomForest | default = 0.500 | 0.967 | 0.580 | 0.725 | 0.026 | 0.960 | 0.962 |
| full (41) | RandomForest | max_f1 = 0.421 | 0.969 | 0.633 | 0.765 | 0.027 | 0.960 | 0.962 |
| full (41) | RandomForest | fpr_1pct = 0.075 | 0.922 | 0.898 | 0.910 | 0.101 | 0.960 | 0.962 |
| full (41) | IsolationForest | max_f1 = 0.500 | 0.971 | 0.720 | 0.827 | 0.029 | 0.951 | 0.961 |
| full (41) | IsolationForest | fpr_1pct = 0.618 | 0.984 | 0.564 | 0.717 | 0.012 | 0.951 | 0.961 |

**Per-category (RandomForest, `flow` features, argmax)** - macro F1 0.516

| Category | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| normal | 0.643 | 0.974 | 0.774 | 9711 |
| dos | 0.961 | 0.765 | 0.852 | 7458 |
| probe | 0.862 | 0.590 | 0.701 | 2421 |
| r2l | 0.987 | 0.078 | 0.144 | 2887 |
| u2r | 0.500 | 0.060 | 0.107 | 67 |

Confusion matrix (rows = true, cols = predicted; order normal, dos, probe, r2l, u2r):

```
 normal   9457     66    185      1      2
    dos   1711   5706     41      0      0
  probe    829    163   1429      0      0
    r2l   2657      0      3    225      2
    u2r     61      0      0      2      4
```

Detection rate at the `max_f1` threshold: attack types seen in training 78.4%, attack types *not* seen in training 35.4% (3750 rows).

**Per-category (RandomForest, `full` features, argmax)** - macro F1 0.476

| Category | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| normal | 0.634 | 0.974 | 0.768 | 9711 |
| dos | 0.961 | 0.765 | 0.852 | 7458 |
| probe | 0.861 | 0.591 | 0.701 | 2421 |
| r2l | 0.667 | 0.002 | 0.004 | 2887 |
| u2r | 0.500 | 0.030 | 0.056 | 67 |

Confusion matrix (rows = true, cols = predicted; order normal, dos, probe, r2l, u2r):

```
 normal   9461     67    182      0      1
    dos   1708   5704     46      0      0
  probe    826    163   1432      0      0
    r2l   2876      0      4      6      1
    u2r     62      0      0      3      2
```

Detection rate at the `max_f1` threshold: attack types seen in training 75.8%, attack types *not* seen in training 32.9% (3750 rows).
