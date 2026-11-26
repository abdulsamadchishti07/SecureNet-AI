"""Unit tests for the Sprint 9 non-LRO ML generalization ablation."""

import pandas as pd
import pytest

from ml_engine.lro_ablation import ETHERNET_MTU, LRO_SIZE_COLUMNS, prepare_regime_frame, summarize_pcap_predictions
from ml_engine.preprocess import SELECTED_COLUMNS


def test_prepare_regime_frame_clips_lro_features_without_mutating_input():
    row = {col: 10.0 for col in SELECTED_COLUMNS}
    row["Packet Length Max"] = 5792.0
    row["Packet Length Mean"] = 1850.0
    row["Average Packet Size"] = 1900.0
    original = pd.DataFrame([row])

    base_df, base_cols = prepare_regime_frame(original, "baseline_20")
    assert base_cols == SELECTED_COLUMNS
    assert base_df["Packet Length Max"].iloc[0] == 5792.0

    clipped_df, clipped_cols = prepare_regime_frame(original, "mtu_clipped_20")
    assert clipped_cols == SELECTED_COLUMNS
    for col in LRO_SIZE_COLUMNS:
        assert clipped_df[col].iloc[0] == ETHERNET_MTU
    # Input split DataFrame must stay untouched.
    assert original["Packet Length Max"].iloc[0] == 5792.0

    reduced_df, reduced_cols = prepare_regime_frame(original, "no_packet_size_stats_17")
    assert len(reduced_cols) == 17
    assert set(LRO_SIZE_COLUMNS).isdisjoint(reduced_df.columns)

    with pytest.raises(ValueError, match="Unsupported regime"):
        prepare_regime_frame(original, "unknown_regime")


def test_summarize_pcap_predictions_groups_by_src_ip():
    grouped = summarize_pcap_predictions(
        ["10.210.0.4", "10.210.0.4", "10.210.0.2"],
        ["DOS", "BENIGN", "PORTSCAN"],
    )
    assert grouped == {
        "10.210.0.2": {"PORTSCAN": 1},
        "10.210.0.4": {"DOS": 1, "BENIGN": 1},
    }
