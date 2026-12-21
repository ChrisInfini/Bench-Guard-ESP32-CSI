# Object-label confusion matrix

Rows are actual labels and columns are predicted labels. Counts come from five-round leave-one-round-out KNN validation on the same 85 recordings. The diagonal shows correct predictions.

| Actual / predicted | box | harddisk | laptop | notebook | pendrive | safe | steel_bottle |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| box | 7 | 0 | 0 | 0 | 0 | 3 | 0 |
| harddisk | 0 | 7 | 0 | 2 | 0 | 1 | 0 |
| laptop | 0 | 0 | 1 | 1 | 0 | 3 | 0 |
| notebook | 0 | 0 | 0 | 10 | 0 | 0 | 0 |
| pendrive | 0 | 0 | 0 | 2 | 0 | 6 | 2 |
| safe | 2 | 0 | 0 | 4 | 4 | 19 | 1 |
| steel_bottle | 0 | 1 | 1 | 2 | 1 | 5 | 0 |

This exploratory evaluation uses one recording session. It does not establish reliable performance on new sessions or on the standalone receiver.
