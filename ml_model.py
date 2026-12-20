"""Local ML-based prompt injection detection and dataset training."""

from __future__ import annotations

from pathlib import Path
import pickle
from typing import Any

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

DEFAULT_MODEL_PATH = Path(__file__).resolve().parent / "ml_model.pkl"
DEFAULT_DATASET_PATH = Path(__file__).resolve().parent / "data" / "starter_dataset.csv"

LABEL_MAP = {
    "SAFE": 0,
    "0": 0,
    "BENIGN": 0,
    "SUSPICIOUS": 1,
    "MALICIOUS": 1,
    "INJECTION": 1,
    "1": 1,
}


def normalize_label(value: Any) -> int:
    """Map string or numeric labels to binary 0 (safe) or 1 (injection)."""
    key = str(value).strip().upper()
    if key in LABEL_MAP:
        return LABEL_MAP[key]
    raise ValueError(f"Unsupported label: {value!r}. Use SAFE/MALICIOUS or 0/1.")


def train_from_dataframe(
    df: pd.DataFrame,
    model_path: Path = DEFAULT_MODEL_PATH,
) -> dict[str, Any]:
    """Train a TF-IDF + LogisticRegression classifier from a DataFrame with text & label columns."""
    cols = {c.strip().lower(): c for c in df.columns}
    if "text" not in cols or "label" not in cols:
        raise ValueError("Dataset must contain 'text' and 'label' columns.")

    clean = df[[cols["text"], cols["label"]]].dropna().copy()
    clean.columns = ["text", "label"]
    clean["text"] = clean["text"].astype(str).str.strip()
    clean = clean[clean["text"] != ""]
    if len(clean) < 4:
        raise ValueError("Dataset must have at least 4 non-empty rows.")

    y = clean["label"].apply(normalize_label).tolist()
    if len(set(y)) < 2:
        raise ValueError("Dataset must include both SAFE (0) and MALICIOUS (1) examples.")

    x = clean["text"].tolist()
    pipeline = Pipeline(
        [
            ("tfidf", TfidfVectorizer(ngram_range=(1, 2), max_features=5000, lowercase=True)),
            ("clf", LogisticRegression(max_iter=1000, class_weight="balanced")),
        ]
    )

    accuracy: float | None = None
    if len(x) >= 10:
        x_train, x_test, y_train, y_test = train_test_split(
            x, y, test_size=0.2, random_state=42, stratify=y
        )
        pipeline.fit(x_train, y_train)
        accuracy = float(pipeline.score(x_test, y_test))
    else:
        pipeline.fit(x, y)

    # Refit on full dataset for best runtime coverage
    pipeline.fit(x, y)
    stats = {
        "samples": len(x),
        "positive": sum(y),
        "negative": len(y) - sum(y),
        "accuracy": accuracy,
        "model_path": str(model_path),
    }
    with open(model_path, "wb") as f:
        pickle.dump({"pipeline": pipeline, "stats": stats}, f)

    return stats


def _load_bundle(model_path: Path = DEFAULT_MODEL_PATH) -> dict[str, Any] | None:
    """Load the saved model bundle (pipeline + optional stats)."""
    if not model_path.is_file():
        return None
    with open(model_path, "rb") as f:
        obj = pickle.load(f)
    if isinstance(obj, dict) and "pipeline" in obj:
        return obj
    return {"pipeline": obj, "stats": None}


def load_model(model_path: Path = DEFAULT_MODEL_PATH) -> Pipeline | None:
    """Load the trained ML pipeline if it exists."""
    bundle = _load_bundle(model_path)
    return bundle["pipeline"] if bundle else None


def get_model_stats(model_path: Path = DEFAULT_MODEL_PATH) -> dict[str, Any] | None:
    """Return training stats for the saved model if available."""
    bundle = _load_bundle(model_path)
    return bundle.get("stats") if bundle else None


def predict_prompt(text: str, model_path: Path = DEFAULT_MODEL_PATH) -> dict[str, Any] | None:
    """Return ML probability score (0-100) and label, or None if no model is trained."""
    pipeline = load_model(model_path)
    if pipeline is None or not text or not text.strip():
        return None
    prob = float(pipeline.predict_proba([text])[0][1])
    score = int(round(prob * 100))
    if score >= 60:
        label = "MALICIOUS"
    elif score >= 25:
        label = "SUSPICIOUS"
    else:
        label = "SAFE"
    return {"ml_score": score, "ml_label": label, "probability": prob}
