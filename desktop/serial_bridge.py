"""Report receiver CSI serial-stream health to the local Bench Guard service."""
from __future__ import annotations

import argparse
import ast
import csv
import json
import os
import time
from collections import deque
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import serial

from detector import aggregate_packets, packet_feature, predict, scale


def heartbeat(server: str, token: str) -> None:
    request = Request(
        server.rstrip("/") + "/api/heartbeat",
        data=json.dumps({"source": "csi_serial_bridge"}).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Device-Token": token},
        method="POST",
    )
    with urlopen(request, timeout=3) as response:
        if response.status != 200:
            raise RuntimeError(f"Heartbeat returned HTTP {response.status}")


def send_alert(server: str, token: str, object_name: str) -> None:
    request = Request(
        server.rstrip("/") + "/api/alerts",
        data=json.dumps({
            "object": object_name,
            "event": "Experimental CSI tamper prediction",
            "detail": "Prototype model predicted a change at this object's trained home position. Confirm the bench visually.",
        }).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Device-Token": token},
        method="POST",
    )
    with urlopen(request, timeout=3) as response:
        if response.status != 201:
            raise RuntimeError(f"Alert endpoint returned HTTP {response.status}")


def send_blynk_event(token: str, event_code: str, object_name: str) -> None:
    description = f"Workbench tamper prediction: {object_name}. Check the bench; prototype CSI model may be wrong."
    url = "https://blynk.cloud/external/api/logEvent?" + urlencode({
        "token": token, "code": event_code, "description": description[:290]
    })
    request = Request(url, method="GET")
    with urlopen(request, timeout=8) as response:
        if response.status != 200:
            raise RuntimeError(f"Blynk returned HTTP {response.status}")


def update_blynk_datastream(token: str, pin: str, value: str) -> None:
    url = "https://blynk.cloud/external/api/update?" + urlencode({"token": token, pin: value})
    with urlopen(Request(url, method="GET"), timeout=8) as response:
        if response.status != 200:
            raise RuntimeError(f"Blynk datastream update returned HTTP {response.status}")


def forest_probabilities(vector: list[float], forest: dict) -> list[float]:
    scaled = [(value - mean) / scale_value
              for value, mean, scale_value in zip(vector, forest["mean"], forest["scale"])]
    totals = [0.0] * len(forest["classes"])
    for tree in forest["trees"]:
        node = 0
        while tree["feature"][node] >= 0:
            feature = tree["feature"][node]
            node = tree["left"][node] if scaled[feature] <= tree["threshold"][node] else tree["right"][node]
        values = tree["value"][node]
        total = sum(values)
        if total:
            for i, value in enumerate(values):
                totals[i] += value / total
    count = len(forest["trees"])
    return [value / count for value in totals] if count else totals


def infer_window(window: deque, model: dict) -> tuple[str, str]:
    vector = aggregate_packets([item[1] for item in window])
    if vector is None:
        return "safe", ""
    if model.get("classifier") == "combined_knn":
        state, item = infer_window(window, model["base"])
        if state == "alert":
            return state, item
        specialist = model["specialist"]
        n = len(vector) // 2
        x = scale(vector[:n-1] + vector[n:-1], specialist["mean"], specialist["std"])
        nearest = sorted((sum((a-b)**2 for a,b in zip(x, sample["vector"])) / len(x), sample["label"])
                         for sample in specialist["samples"])[:specialist["k"]]
        fraction = sum(label == "steel_bottle" for _, label in nearest) / max(1, len(nearest))
        if nearest and fraction >= model["threshold"]:
            return "alert", "steel_bottle"
        return "safe", ""
    if model.get("classifier") == "knn":
        n = len(vector) // 2
        x = scale(vector[:n-1] + vector[n:-1], model["mean"], model["std"])
        ranked = sorted((sum((a-b)**2 for a,b in zip(x, sample["vector"])) / len(x), sample["label"])
                        for sample in model["samples"])[:model.get("k", 5)]
        from collections import Counter
        votes = Counter(label for _, label in ranked)
        distance_sums = Counter()
        for d, label in ranked:
            distance_sums[label] += d
        max_votes = max(votes.values())
        predicted = min((label for label, count in votes.items() if count == max_votes),
                        key=lambda label: distance_sums[label])
        return ("safe", "") if predicted == "safe" else ("alert", predicted)
    if model.get("classifier") == "rf_two_stage":
        n = len(vector) // 2
        x = vector[:n-1] + vector[n:-1]
        binary = model["binary_forest"]
        binary_probs = forest_probabilities(x, binary)
        alert_index = binary["classes"].index("alert")
        if binary_probs[alert_index] < model["threshold"]:
            return "safe", ""
        objects = model["object_forest"]
        object_probs = forest_probabilities(x, objects)
        best = max(range(len(object_probs)), key=object_probs.__getitem__)
        return "alert", objects["classes"][best]
    state, _ = predict(vector, {"mean": model["mean"], "std": model["std"],
                                "centroids": model["binary_centroids"]})
    if state == "safe":
        return state, ""
    item, _ = predict(vector, {"mean": model["mean"], "std": model["std"],
                               "centroids": model["object_centroids"]})
    return state, item


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", default="COM12", help="Receiver serial port (default: COM12)")
    parser.add_argument("--baud", type=int, default=921600)
    parser.add_argument("--server", default="http://127.0.0.1:8765")
    parser.add_argument("--token", default="", help="Token printed by server.py, for the local dashboard")
    parser.add_argument("--blynk-token", default=os.environ.get("BLYNK_AUTH_TOKEN", ""),
                        help="Blynk device auth token (prefer BLYNK_AUTH_TOKEN environment variable)")
    parser.add_argument("--blynk-event-code", default="bench_tamper",
                        help="Blynk custom event code (default: bench_tamper)")
    parser.add_argument("--blynk-status-pin", default="V0", help="String datastream for bench status (default: V0)")
    parser.add_argument("--blynk-last-event-pin", default="V1", help="String datastream for last predicted event (default: V1)")
    parser.add_argument("--model", type=Path, help="Experimental model JSON from detector.py")
    parser.add_argument("--enable-experimental-alerts", action="store_true",
                        help="Post model predictions to the UI; expect false alerts")
    args = parser.parse_args()
    if args.enable_experimental_alerts and not args.model:
        parser.error("--enable-experimental-alerts requires --model")
    if args.enable_experimental_alerts and not args.token and not args.blynk_token:
        parser.error("Experimental alerts require --token for the local dashboard or BLYNK_AUTH_TOKEN for Blynk")
    model = json.loads(args.model.read_text(encoding="utf-8")) if args.model else None
    if model and model.get("table_id") != "bench2":
        parser.error("This prototype model is trained for bench2")
    last_beat = 0.0
    last_seen = 0.0
    last_inference = 0.0
    window = deque()
    candidate = ""
    candidate_count = 0
    active_alert = ""
    safe_count = 0
    armed = False
    stream_online = False
    blynk_status = ""
    print(f"Opening receiver {args.port} at {args.baud} baud. Close ESP-IDF monitor first.")
    if model:
        print("Experimental model loaded. It was trained for the fixed bench2 layout.")
        print("Startup calibration: keep all monitored objects at their home positions; alerts arm after two safe windows.")
        validation = model.get("validation", {})
        if validation:
            print("Five-round held-out validation: "
                  f"{validation.get('alert_recall', 0)*100:.1f}% alert recall, "
                  f"{validation.get('false_alert_rate', 0)*100:.1f}% false-alert rate, "
                  f"{validation.get('object_accuracy', validation.get('exact_accuracy', 0))*100:.1f}% object-label accuracy.")
        print("Predictions are not reliable security alerts; visually confirm every event.")
    if args.enable_experimental_alerts:
        print("Experimental alert posting is ON; the UI will receive model predictions.")
    else:
        print("Alert posting is OFF. Add --enable-experimental-alerts to forward prototype predictions.")
    if args.blynk_token:
        print(f"Blynk event destination enabled (event code: {args.blynk_event_code}).")
    try:
        with serial.Serial(args.port, args.baud, timeout=1) as port:
            port.reset_input_buffer()
            print("Serial open; waiting for CSI_DATA packets. Press Ctrl+C to stop.")
            while True:
                line = port.readline().decode("ascii", errors="ignore").strip()
                if line.startswith("CSI_DATA,"):
                    last_seen = time.monotonic()
                    if not stream_online:
                        stream_online = True
                        if args.blynk_token:
                            update_blynk_datastream(args.blynk_token, args.blynk_status_pin, "Monitoring")
                            blynk_status = "Monitoring"
                    if args.token and last_seen - last_beat >= 5:
                        heartbeat(args.server, args.token)
                        last_beat = last_seen
                        print("CSI packets arriving; dashboard receiver status updated.")
                    if model:
                        try:
                            columns = next(csv.reader([line]))
                            raw = ast.literal_eval(columns[-1])
                            packet = packet_feature(raw, float(columns[3]))
                        except (ValueError, SyntaxError, IndexError, csv.Error, TypeError, OverflowError):
                            packet = None
                        if packet is not None:
                            window.append((last_seen, packet))
                            while window and last_seen - window[0][0] > 20:
                                window.popleft()
                            if last_seen - window[0][0] >= 19.5 and last_seen - last_inference >= 5:
                                last_inference = last_seen
                                state, item = infer_window(window, model)
                                print(f"Experimental 20s window: {state}" + (f" ({item})" if item else ""))
                                if state == "alert":
                                    safe_count = 0
                                    if not armed:
                                        candidate, candidate_count = "", 0
                                        print("Startup alert prediction suppressed; waiting for a stable all-present baseline.")
                                    elif not active_alert:
                                        if item == candidate:
                                            candidate_count += 1
                                        else:
                                            candidate, candidate_count = item, 1
                                    if armed and candidate_count >= 2 and not active_alert:
                                        if args.enable_experimental_alerts:
                                            destinations = []
                                            if args.token:
                                                send_alert(args.server, args.token, item)
                                                destinations.append("Bench Guard UI")
                                            if args.blynk_token:
                                                send_blynk_event(args.blynk_token, args.blynk_event_code, item)
                                                update_blynk_datastream(args.blynk_token, args.blynk_last_event_pin,
                                                                       f"{item} tamper prediction")
                                                destinations.append("Blynk")
                                            print(f"Posted experimental alert for {item} to {', '.join(destinations)}.")
                                        active_alert = item
                                        print(f"Alert latched for {item}; waiting for two consecutive safe windows to re-arm.")
                                else:
                                    candidate, candidate_count = "", 0
                                    if active_alert:
                                        safe_count += 1
                                        if safe_count >= 2:
                                            restored_item = active_alert
                                            active_alert, safe_count = "", 0
                                            armed = True
                                            print(f"Safe state confirmed; {restored_item} alert cleared and detector re-armed.")
                                    elif not armed:
                                        safe_count += 1
                                        if safe_count >= 2:
                                            armed, safe_count = True, 0
                                            print("Two safe windows confirmed; detector armed.")
                                next_status = (f"Alert: {active_alert}" if active_alert else
                                               ("Calibrating baseline" if not armed else
                                                (f"Alert candidate: {item}" if state == "alert" else "All present")))
                                if args.blynk_token and next_status != blynk_status:
                                    update_blynk_datastream(args.blynk_token, args.blynk_status_pin, next_status)
                                    blynk_status = next_status
                elif stream_online and time.monotonic() - last_seen > 25:
                    stream_online = False
                    if args.token:
                        last_beat = 0.0
                    if args.blynk_token:
                        update_blynk_datastream(args.blynk_token, args.blynk_status_pin, "Receiver offline")
                        blynk_status = "Receiver offline"
                    print("No CSI packet for 25 seconds; receiver marked offline.")
    except KeyboardInterrupt:
        print("Bridge stopped.")
    except serial.SerialException as exc:
        raise SystemExit(f"Could not open/read {args.port}: {exc}\nClose ESP-IDF monitor and check the receiver COM port.")
    except URLError as exc:
        raise SystemExit(f"Could not reach Bench Guard at {args.server}: {exc}\nStart server.py first.")


if __name__ == "__main__":
    main()
