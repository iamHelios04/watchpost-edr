"""Compare Layer 3 and Layer 4 against a fully reviewed, scoped event holdout."""
import argparse
import json
from pathlib import Path


def metrics(predicted, positive, reviewed):
    tp = len(predicted & positive)
    fp = len(predicted - positive)
    fn = len(positive - predicted)
    return dict(tp=tp, fp=fp, fn=fn, tn=len(reviewed - (positive | predicted)),
                precision=tp / (tp + fp) if tp + fp else None,
                recall=tp / (tp + fn) if tp + fn else None)


def evaluate(report, labels):
    if report["model_version"] != labels["model_version"]:
        raise ValueError("model version mismatch")
    for key in ("baseline", "current"):
        if report[key] != labels[key]:
            raise ValueError("dataset identity mismatch")
    reviewed = set(report["holdout_ids"])
    if len(reviewed) != len(report["holdout_ids"]) or set(labels["labels"]) != reviewed:
        raise ValueError("labels must cover each holdout event exactly once")
    if any(v not in ("positive", "negative") for v in labels["labels"].values()):
        raise ValueError("invalid label")
    positive = {k for k, v in labels["labels"].items() if v == "positive"}
    rules = {f["evidence"][-1]["event_id"] for f in report["layer3_holdout"]["findings"]}
    behavior = {f["trigger_event_id"] for f in report["behavior_findings"]}
    if (rules | behavior) - reviewed:
        raise ValueError("prediction outside holdout")
    return {"reviewed": len(reviewed), "layer3": metrics(rules, positive, reviewed),
            "layer4": metrics(behavior, positive, reviewed),
            "combined": metrics(rules | behavior, positive, reviewed),
            "added_true_positives": len((behavior - rules) & positive),
            "added_false_positives": len((behavior - rules) - positive)}


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def read(path):
    with Path(path).open("rb") as src:
        data = src.read((32 << 20) + 1)
    if len(data) > 32 << 20:
        raise ValueError("evaluation document too large")
    return json.loads(data, object_pairs_hook=unique_object)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report")
    parser.add_argument("labels")
    args = parser.parse_args()
    print(json.dumps(evaluate(read(args.report), read(args.labels)), indent=2))
