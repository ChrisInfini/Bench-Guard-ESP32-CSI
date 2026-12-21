"""Export the saved all-object KNN model into a C header."""
import argparse
import json
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("model", type=Path)
p.add_argument("header", type=Path)
a = p.parse_args()
m = json.loads(a.model.read_text(encoding="utf-8"))
if m.get("classifier") != "knn" or len(m["mean"]) != 384:
    raise SystemExit("Expected the 384-feature all-object KNN model")
labels = m["labels"]
def floats(xs):
    return "{" + ",".join(format(float(x), ".9g") + ("" if "." in format(float(x), ".9g") or "e" in format(float(x), ".9g") else ".0") + "f" for x in xs) + "}"
lines = ["/* Generated from csi_knn_current.json */", "#pragma once",
         "#define BG_DIM 384", f"#define BG_SAMPLES {len(m['samples'])}",
         f"#define BG_CLASSES {len(labels)}", f"#define BG_K {m['k']}",
         "static const char *const bg_labels[] = {" + ",".join(json.dumps(x) for x in labels) + "};",
         "static const float bg_mean[] = " + floats(m["mean"]) + ";",
         "static const float bg_std[] = " + floats(m["std"]) + ";",
         "static const unsigned char bg_label_id[] = {" + ",".join(str(labels.index(s["label"])) for s in m["samples"]) + "};",
         "static const float bg_samples[BG_SAMPLES][BG_DIM] = {"]
lines += [floats(s["vector"]) + "," for s in m["samples"]]
lines += ["};"]
a.header.write_text("\n".join(lines) + "\n", encoding="utf-8")
