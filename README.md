# 🔐 Phishing URL Detector

Created By Mrinal Basak Shuvo

**Try the live app here:**  
[https://phishing-app.streamlit.app/](https://phishing-app.streamlit.app/)

---

## Overview

This Streamlit app extracts URL, domain, page and reputation features from a submitted URL, scores it with a DWGF (Dynamic Weighted Gradient Fusion) ensemble, and explains the decision with SHAP (SHapley Additive exPlanations).

---

## Model

- **Ensemble:** random forest, XGBoost and LightGBM. Their phishing probabilities are averaged with DWGF weights (0.050 / 0.719 / 0.231), and a URL is flagged as phishing at a fused probability of 0.53 or above.
- **Training data:** the 24 UCI phishing-website features that the extractor also measures, using the grouped training, selection and calibration partitions of the paper. Excluded: website traffic, backlinks and Google Index (placeholders or constant in the extractor) and port, right-click and iframe (not extracted).
- **Feature coding:** the extractor codes each feature as 1 = phishing indicator, 0 = suspicious or unavailable, −1 = legitimate. `predict_ensemble.py` converts each value to the UCI level with the same risk direction. The mapping is stored in `dwgf_config.json` and was built from UCI training rows only.
- **Reported accuracy:** 93.54% on the grouped UCI test partition. On the recorded feature vectors of D4_V (1,000 contemporary URLs, Mendeley Data) it reaches 78.00%, with 97.62% precision, 57.40% recall and ROC AUC 0.962. It rarely flags legitimate sites, but it misses many current phishing pages. D4_V was coded at collection time with the full UCI feature rules (Mohammad et al.), which include a suspicious level (0) for SSL state and URL of Anchor; this extractor returns only 1 or −1 for both, so the D4_V figures are not an end-to-end test of the live extractor.
- **Explanations:** the waterfall shows TreeSHAP values of the fused DWGF probability. They are the weighted sum of interventional TreeSHAP values of the three models, computed against a 100-row background set. They add up to the predicted probability; for the boosted models the individual feature allocations are approximate.

---

## Features

- Phishing / legitimate decision with the fused phishing probability
- Interactive web interface built with Streamlit
- SHAP waterfall and top-5 feature table for every URL
- Downloadable PDF detection report

---

## Reputation lookups (optional)

Google Safe Browsing and Open PageRank need API keys. Add them as Streamlit secrets (app settings → Secrets) or as environment variables:

```toml
GOOGLE_SAFE_BROWSING_KEY = "..."
OPENPAGERANK_API_KEY = "..."
```

Without keys, these two features are treated as unavailable (value 0) and the app says so in the sidebar.

---

## 🚀 How to Run

Python 3.12 or newer is required (pinned in `requirements.txt`).

```console
$ git clone https://github.com/mbs57/Phishing.git
$ cd Phishing
$ python -m venv .venv && .venv\Scripts\activate      # Windows; use source .venv/bin/activate elsewhere
$ pip install -r requirements.txt
$ streamlit run app.py
```

On Streamlit Community Cloud, choose Python 3.12 under the app's advanced settings.

---

## Research code

The experiment code, results and manuscript for the accompanying paper are in a separate repository: [mbs57/dwgf-phishing-detection](https://github.com/mbs57/dwgf-phishing-detection).
