"""DWGF phishing prediction for one URL.

The model is the deployment-aligned DWGF of the revised paper: random forest, XGBoost and
LightGBM trained on the 24 UCI predictors that the feature extractor also measures, with
fusion weights and the decision cutoff fitted on held-out calibration rows. The extractor
codes 1 = phishing indicator, 0 = suspicious/unavailable, -1 = legitimate; each value is
converted to the UCI level with the same risk direction (dwgf_config.json, built from UCI
training rows only).
"""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from feature_extractor import FEATURE_NAMES, extract_features

HERE = Path(__file__).resolve().parent
CONFIG = json.loads((HERE / "dwgf_config.json").read_text())
MODELS = [joblib.load(HERE / f) for f in CONFIG["model_files"]]   # rf, xgb, lgbm
WEIGHTS = np.asarray(CONFIG["weights"], dtype=float)
CUTOFF = float(CONFIG["cutoff"])
UCI_ORDER = CONFIG["uci_feature_order"]
MAPPING = CONFIG["extractor_to_uci"]
EXTRACTOR_LABEL = {1: "Phishing indicator", 0: "Suspicious / unavailable", -1: "Legitimate"}


def to_uci(raw_values):
    """Convert the 27 extractor values (FEATURE_NAMES order) to the model's 24 UCI-coded inputs."""
    raw = dict(zip(FEATURE_NAMES, (int(v) for v in raw_values)))
    row = {}
    for name, m in MAPPING.items():
        v = raw[name] if raw[name] in (-1, 0, 1) else 0
        row[m["uci_name"]] = m[str(v)]
    return pd.DataFrame([row], columns=UCI_ORDER), raw


def model_probabilities(X_uci):
    """Phishing probability of each base model, one column per model."""
    x = X_uci[UCI_ORDER].to_numpy(dtype=float)
    return np.column_stack([m.predict_proba(x)[:, 1] for m in MODELS])


def dwgf_score(X_uci):
    """Fused DWGF phishing probability."""
    return model_probabilities(X_uci) @ WEIGHTS


def predict_url(url, return_features=False):
    """Return (prediction, phishing probability) and optionally the model inputs and raw extractor values."""
    raw_values = extract_features(url)
    X_uci, raw = to_uci(raw_values)
    score = float(dwgf_score(X_uci)[0])
    prediction = int(score >= CUTOFF)
    if return_features:
        return prediction, score, X_uci, raw
    return prediction, score
