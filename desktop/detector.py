"""Training and small-feature helpers for the Bench Guard CSI prototype."""
from __future__ import annotations

import ast
import csv
import json
import math
import statistics
from collections import Counter, defaultdict
from pathlib import Path


def packet_feature(raw: list[int], rssi: float) -> list[float] | None:
    if (not isinstance(raw, (list, tuple)) or len(raw) < 4 or len(raw) % 2
            or any(not isinstance(value, (int, float)) or isinstance(value, bool)
                   or not math.isfinite(float(value)) for value in raw)
            or not math.isfinite(float(rssi))):
        return None
    amps = [math.hypot(raw[i], raw[i + 1]) for i in range(0, len(raw), 2)]
    active = [x for x in amps if x > 0]
    if not active:
        return None
    scale = sum(active) / len(active)
    if scale <= 0:
        return None
    return [x / scale for x in amps] + [float(rssi)]


def aggregate_packets(packets: list[list[float]]) -> list[float] | None:
    if not packets:
        return None
    width = len(packets[0])
    valid = [p for p in packets if len(p) == width]
    if not valid:
        return None
    means = [sum(p[i] for p in valid) / len(valid) for i in range(width)]
    # Include within-window spread: a touch or movement can change CSI variance,
    # even when the average shape is similar.
    if len(valid) > 1:
        spread = [math.sqrt(sum((p[i] - means[i]) ** 2 for p in valid) / len(valid)) for i in range(width - 1)]
    else:
        spread = [0.0] * (width - 1)
    rssi = [p[-1] for p in valid]
    means[-1] = sum(rssi) / len(rssi)
    spread.append(math.sqrt(sum((x - means[-1]) ** 2 for x in rssi) / len(rssi)) if len(rssi) > 1 else 0.0)
    return means + spread


def row_label(row: dict[str, str]) -> str:
    if str(row.get("expected_alert", "0")).lower() in ("1", "true"):
        scene = row.get("scene_label", "")
        if scene == "hand_touch_laptop":
            return "laptop"
        missing = (row.get("missing_object") or "").strip()
        if missing:
            return missing
    return "safe"


def recording_feature(path: Path) -> tuple[list[float], int, str, int] | None:
    packet_features: list[list[float]] = []
    label = "safe"
    round_no = 0
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            label = row_label(row)
            round_no = int(row.get("round", "0") or 0)
            try:
                raw = ast.literal_eval(row["data"])
                packet = packet_feature(raw, float(row.get("rssi", -100)))
            except (ValueError, SyntaxError, KeyError, TypeError):
                continue
            if packet is not None:
                packet_features.append(packet)
    feature = aggregate_packets(packet_features)
    if feature is None:
        return None
    return feature, len(packet_features), label, round_no


def load_recordings(data_root: Path) -> list[dict]:
    records = []
    for path in sorted(data_root.glob("*.csv")):
        if path.name == "session_summary.csv":
            continue
        result = recording_feature(path)
        if result is None:
            continue
        feature, packets, label, round_no = result
        records.append({"file": path.name, "feature": feature, "packets": packets,
                        "label": label, "round": round_no})
    return records


def fit_standardizer(records: list[dict]) -> tuple[list[float], list[float]]:
    width = len(records[0]["feature"])
    mean = [sum(r["feature"][i] for r in records) / len(records) for i in range(width)]
    std = [math.sqrt(sum((r["feature"][i] - mean[i]) ** 2 for r in records) / len(records)) for i in range(width)]
    std = [s if s > 1e-8 else 1.0 for s in std]
    return mean, std


def scale(vector: list[float], mean: list[float], std: list[float]) -> list[float]:
    return [(x - m) / s for x, m, s in zip(vector, mean, std)]


def centroids(records: list[dict], mean: list[float], std: list[float]) -> dict[str, list[float]]:
    groups: dict[str, list[list[float]]] = defaultdict(list)
    for row in records:
        groups[row["label"]].append(scale(row["feature"], mean, std))
    return {label: [sum(v[i] for v in vectors) / len(vectors) for i in range(len(vectors[0]))]
            for label, vectors in groups.items()}


def predict(vector: list[float], model: dict) -> tuple[str, dict[str, float]]:
    x = scale(vector, model["mean"], model["std"])
    distances = {label: math.sqrt(sum((a - b) ** 2 for a, b in zip(x, center)) / len(x))
                 for label, center in model["centroids"].items()}
    return min(distances, key=distances.get), distances


def train(data_root: Path, output: Path, report_path: Path) -> None:
    records = load_recordings(data_root)
    if len(records) < 10 or {r["round"] for r in records} != {1, 2, 3, 4, 5}:
        raise SystemExit("Expected at least ten recordings spanning all five rounds.")
    if len({len(r["feature"]) for r in records}) != 1:
        raise SystemExit("CSI packet shapes vary in length; this model needs a consistent receiver/channel configuration.")

    labels = sorted({r["label"] for r in records})
    counts = Counter(r["label"] for r in records)
    confusion = Counter()
    binary_confusion = Counter()
    for held_round in range(1, 6):
        train_rows = [r for r in records if r["round"] != held_round]
        test_rows = [r for r in records if r["round"] == held_round]
        mean, std = fit_standardizer(train_rows)
        model = {"mean": mean, "std": std, "centroids": centroids(train_rows, mean, std)}
        binary_rows = [dict(r, label="safe" if r["label"] == "safe" else "alert") for r in train_rows]
        binary_model = {"mean": mean, "std": std, "centroids": centroids(binary_rows, mean, std)}
        for row in test_rows:
            guess, _ = predict(row["feature"], model)
            confusion[(row["label"], guess)] += 1
            binary_guess, _ = predict(row["feature"], binary_model)
            actual_binary = "safe" if row["label"] == "safe" else "alert"
            binary_confusion[(actual_binary, binary_guess)] += 1

    total = len(records)
    correct = sum(confusion[(label, label)] for label in labels)
    alert_labels = [x for x in labels if x != "safe"]
    tp = binary_confusion[("alert", "alert")]
    fn = binary_confusion[("alert", "safe")]
    fp = binary_confusion[("safe", "alert")]
    tn = binary_confusion[("safe", "safe")]
    report = [
        "Bench Guard experimental CSI detector validation",
        "Classifier: standardized nearest centroid; one 20-second capture = one sample.",
        "Validation: leave one complete capture round out, then combine the five held-out rounds.",
        "A label is the object removed, laptop touched, or safe (all-present and non-alert touches).",
        "This is offline feasibility only. It does not establish reliable real-time performance.",
        "",
        f"Recordings: {total}",
        "Label counts: " + ", ".join(f"{k}={counts[k]}" for k in labels),
        f"Exact label accuracy: {correct}/{total} = {100*correct/total:.1f}%",
        f"Binary alert vs safe: TP={tp}, FN={fn}, FP={fp}, TN={tn}",
        f"Alert recall: {100*tp/max(1,tp+fn):.1f}%",
        f"False-alert rate on safe captures: {100*fp/max(1,fp+tn):.1f}%",
        "",
        "Confusion rows=actual, columns=predicted; columns: " + ", ".join(labels),
    ]
    report.append("actual | " + " | ".join(labels))
    for actual in labels:
        report.append(actual + " | " + " | ".join(str(confusion[(actual, guess)]) for guess in labels))

    mean, std = fit_standardizer(records)
    binary_records = [dict(r, label="safe" if r["label"] == "safe" else "alert") for r in records]
    model = {"version": 1, "table_id": "bench2", "capture_seconds": 20,
             "labels": labels, "mean": mean, "std": std,
             "centroids": centroids(records, mean, std),
             "binary_centroids": centroids(binary_records, mean, std),
             "object_centroids": {k: v for k, v in centroids(records, mean, std).items() if k != "safe"},
             "training_counts": dict(counts),
             "validation": {"exact_accuracy": correct / total,
                            "alert_recall": tp / max(1, tp + fn),
                            "false_alert_rate": fp / max(1, fp + tn)}}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(model, separators=(",", ":")), encoding="utf-8")
    report_path.write_text("\n".join(report) + "\n", encoding="utf-8")
    print("\n".join(report))
    print(f"\nModel saved to {output}")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("csi_model.json"))
    parser.add_argument("--report", type=Path, default=Path("csi_detector_report.txt"))
    args = parser.parse_args()
    train(args.data_root, args.output, args.report)
