"""Exploratory non-LRO packet-size ablation on frozen unified partitions & captured PCAPs.

Read-only with respect to ml_engine/models/: never replaces or modifies unified_v1.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.utils.class_weight import compute_sample_weight

from ml_engine.ablation import make_models, manifest, sample_positions, validate_payload
from ml_engine.datasets import get_dataset
from ml_engine.preprocess import SELECTED_COLUMNS, sha256_file
from ml_engine.train import score_predictions

LRO_SIZE_COLUMNS = (
    "Packet Length Max",
    "Packet Length Mean",
    "Average Packet Size",
)
ETHERNET_MTU = 1500.0
REGIMES = ("baseline_20", "mtu_clipped_20", "no_packet_size_stats_17")


def prepare_regime_frame(frame, regime):
    """Return a clean feature-frame copy and column list without mutating input splits."""
    if regime not in REGIMES:
        raise ValueError(f"Unsupported regime: {regime}")
    if regime == "no_packet_size_stats_17":
        cols = [col for col in SELECTED_COLUMNS if col not in LRO_SIZE_COLUMNS]
        return frame[cols].copy(), cols
    cols = list(SELECTED_COLUMNS)
    out = frame[cols].copy()
    if regime == "mtu_clipped_20":
        for col in LRO_SIZE_COLUMNS:
            out[col] = out[col].clip(lower=0.0, upper=ETHERNET_MTU)
    return out, cols


def extract_pcap_flows(pcap_path, termination_grace=0.1):
    """Extract flow dicts from a local capture via the sniffer flow table."""
    from sniffer.capture import start_capture
    from sniffer.main import run as run_sniffer

    flows = []
    run_sniffer(start_capture(None, str(pcap_path), None), flows.append, termination_grace)
    return flows


def summarize_pcap_predictions(src_ips, predicted_labels):
    """Group predicted ML labels by source IP without rewriting or rule promotion."""
    grouped = {}
    for src_ip, label in zip(src_ips, predicted_labels):
        grouped.setdefault(str(src_ip), Counter())[str(label)] += 1
    return {ip: dict(counts) for ip, counts in sorted(grouped.items())}


def run_lro_ablation(splits_path=None, output_dir="reports/sprint9", eval_pcap=None,
                     sample_size=50000, seed=42, workers=2, project_root=None):
    root = Path(project_root or Path(__file__).resolve().parents[1]).resolve()
    out_dir = Path(output_dir)
    out_dir = (out_dir if out_dir.is_absolute() else root / out_dir).resolve()
    allowed = (root / "reports").resolve()
    if allowed not in out_dir.parents and out_dir != allowed:
        raise ValueError("Output directory must live inside reports/")
    out_dir.mkdir(parents=True, exist_ok=True)

    source = Path(splits_path or get_dataset("unified").splits_path).resolve()
    digest = sha256_file(source)
    parts = validate_payload(joblib.load(source))
    positions = sample_positions(parts["train"]["Label"], sample_size, seed)
    train = parts["train"].iloc[positions]
    encoder = LabelEncoder().fit(train["Label"])
    classes = list(encoder.classes_)
    targets_y = {name: encoder.transform(frame["Label"]) for name, frame in {**parts, "train": train}.items()}

    pcap_df = None
    if eval_pcap is not None:
        raw_flows = extract_pcap_flows(Path(eval_pcap))
        if raw_flows:
            pcap_df = pd.DataFrame(raw_flows)

    report = {
        "schema_version": 1,
        "experiment": "non_lro_dos_generalization",
        "scope": "exploratory comparison on frozen unified splits; unified_v1 serving bundle untouched",
        "split_sha256": digest,
        "seed": seed,
        "workers": workers,
        "classes": classes,
        "training_sample": manifest(train),
        "eval_pcap": str(eval_pcap) if eval_pcap else None,
        "eval_pcap_flows": int(len(pcap_df)) if pcap_df is not None else 0,
        "regimes": {},
        "model_artifacts_saved": False,
    }

    started = time.monotonic()
    for regime in REGIMES:
        train_df, cols = prepare_regime_frame(train, regime)
        scaler = StandardScaler().fit(train_df.to_numpy(dtype=float))
        matrices = {
            name: scaler.transform(prepare_regime_frame(frame, regime)[0].to_numpy(dtype=float))
            for name, frame in {**parts, "train": train}.items()
        }
        pcap_matrix = (
            scaler.transform(prepare_regime_frame(pcap_df, regime)[0].to_numpy(dtype=float))
            if pcap_df is not None else None
        )
        regime_entry = {"feature_names": cols, "models": {}}
        for model_name, model in make_models(seed, workers).items():
            fit_kwargs = {"sample_weight": compute_sample_weight("balanced", targets_y["train"])} if model_name == "xgboost" else {}
            model.fit(matrices["train"], targets_y["train"], **fit_kwargs)
            entry = {}
            for part_name in ("validation", "test"):
                preds = model.predict(matrices[part_name])
                scored = score_predictions(targets_y[part_name], preds, classes)
                scored["key_class_recall"] = {
                    cls: scored["classification_report"][cls]["recall"]
                    for cls in ("BENIGN", "PORTSCAN", "BRUTE_FORCE", "DOS")
                    if cls in scored["classification_report"]
                }
                entry[part_name] = scored
            if pcap_matrix is not None:
                pcap_preds = encoder.inverse_transform(model.predict(pcap_matrix))
                entry["eval_pcap_by_src_ip"] = summarize_pcap_predictions(pcap_df["Src IP"], pcap_preds)
            regime_entry["models"][model_name] = entry
        report["regimes"][regime] = regime_entry
        del matrices

    report["elapsed_seconds"] = round(time.monotonic() - started, 3)
    report["status"] = "completed"
    json_path = out_dir / "lro_generalization.json"
    md_path = out_dir / "README.md"
    json_path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")

    lines = [
        "# Sprint 9 Non-LRO ML Generalization Experiment",
        "",
        "Exploratory comparison on frozen `unified_splits.pkl` (`unified_v1` serving bundle preserved untouched).",
        "",
        "| Regime | Model | Features | Test Macro F1 | Test DOS Recall | Test Benign FPR |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for regime, r_data in report["regimes"].items():
        feat_count = len(r_data["feature_names"])
        for model_name, m_data in r_data["models"].items():
            t = m_data["test"]
            lines.append(
                f"| `{regime}` | `{model_name}` | {feat_count} | {t['macro_f1']:.6%} | "
                f"{t['key_class_recall']['DOS']:.6%} | {t['benign_false_positive_rate']:.6%} |"
            )
    if pcap_df is not None:
        lines += ["", "## Live 1500-MTU Real-Tool PCAP Flow Predictions (No Burst Rules)", ""]
        for regime, r_data in report["regimes"].items():
            for model_name, m_data in r_data["models"].items():
                dos_ip = m_data.get("eval_pcap_by_src_ip", {}).get("10.210.0.4", {})
                lines.append(f"- `{regime}` / `{model_name}` on `curl` DoS (`10.210.0.4`): `{dos_ip}`")
    md_path.write_text("\n".join(lines) + "\n")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--splits", type=Path, default=None)
    parser.add_argument("--output-dir", type=Path, default=Path("reports/sprint9"))
    parser.add_argument("--eval-pcap", type=Path, default=None)
    parser.add_argument("--sample-size", type=int, default=50000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--workers", type=int, choices=(1, 2), default=2)
    args = parser.parse_args(argv)
    try:
        res = run_lro_ablation(args.splits, args.output_dir, args.eval_pcap, args.sample_size, args.seed, args.workers)
        print(json.dumps({"status": res["status"], "elapsed_seconds": res["elapsed_seconds"]}))
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
