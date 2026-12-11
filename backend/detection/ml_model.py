"""Random Forest baseline."""
import os
import pickle
from backend.config import MODEL_PATH


def load_model():
    if not os.path.exists(MODEL_PATH) or os.path.getsize(MODEL_PATH) == 0:
        return None  # not trained yet
    with open(MODEL_PATH, "rb") as f:
        return pickle.load(f)


def predict_proba(features: list[float]) -> float | None:
    model = load_model()
    if model is None:
        return None
    return float(model.predict_proba([features])[0][1])


def train(X, y):
    from sklearn.ensemble import RandomForestClassifier
    model = RandomForestClassifier(n_estimators=100, random_state=42).fit(X, y)
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(model, f)
    return model
