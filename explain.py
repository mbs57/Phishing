"""TreeSHAP explanation of the fused DWGF probability.

DWGF is a weighted average of the three base-model probabilities, so with interventional
TreeSHAP on the probability scale and one shared background set the SHAP values of the
fused score are the same weighted average of the base-model SHAP values. Base value plus
attributions reproduces the DWGF probability. Random-forest attributions are exact Shapley
values; for XGBoost and LightGBM, SHAP converts log-odds contributions to the probability
scale, so their individual feature allocations are approximate.
"""
import numpy as np
import shap

from predict_ensemble import CONFIG, MODELS, UCI_ORDER, WEIGHTS

BACKGROUND = np.asarray(CONFIG["shap_background"], dtype=float)


def _explainer(model):
    e = shap.TreeExplainer(model, data=BACKGROUND, feature_perturbation="interventional",
                           model_output="probability")
    # shap 0.52 reads XGBoost 3.x's enable_categorical setting as True even though these
    # models were trained on numeric arrays and contain no categorical splits.
    if hasattr(e.model, "_xgb_enable_categorical"):
        e.model._xgb_enable_categorical = False
    return e


EXPLAINERS = [_explainer(m) for m in MODELS]


def explain(X_uci):
    """Return (shap values for the first row, base value) of the fused DWGF probability."""
    x = X_uci[UCI_ORDER].to_numpy(dtype=float)
    values, base = np.zeros(x.shape[1]), 0.0
    for e, w in zip(EXPLAINERS, WEIGHTS):
        v = e.shap_values(x)
        v = v[..., 1] if np.ndim(v) == 3 else v
        b = np.atleast_1d(e.expected_value)[-1]
        values += w * np.asarray(v)[0]
        base += w * float(b)
    return values, base
