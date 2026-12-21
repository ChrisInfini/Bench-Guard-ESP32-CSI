# Evaluation

The desktop KNN report uses leave-one-round-out validation across five rounds from one session, with 85 recordings and k=5. The binary matrix treats any object alert as positive. It does not measure standalone firmware performance.

![Binary confusion matrix](confusion-matrix.svg)

| Actual / predicted | Safe | Alert |
| --- | ---: | ---: |
| Safe | 19 | 11 |
| Alert | 18 | 37 |

| Metric | Result |
| --- | ---: |
| Binary accuracy | 65.9% |
| Alert recall | 67.3% |
| False-alert rate | 36.7% |
| Alert precision | 77.1% |
| Exact object-label accuracy | 45.5% |

Binary accuracy and precision are calculated from the counts above. The source report lists 51.8% overall accuracy, which includes object labels, and 45.5% exact object-label accuracy. See [the original report](knn-validation.txt). These results are exploratory and do not establish reliable security performance. More independent sessions are needed.

See the [object-label confusion matrix](object-confusion-matrix.md) for per-class errors.

## Workbench

![Workbench with sender on the left and receiver on the right](workbench.jpeg)
