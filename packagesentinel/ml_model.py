"""Optional Random Forest baseline. It is not trained or used for verdicts by default.

Train only with a labelled, package-disjoint dataset. Do not treat a model score as proof.
"""
from __future__ import annotations

from pathlib import Path


class RandomForestBaseline:
    def __init__(self, random_state: int = 42, n_estimators: int = 300):
        try:
            from sklearn.ensemble import RandomForestClassifier
            from sklearn.feature_extraction import DictVectorizer
            from sklearn.pipeline import Pipeline
        except ImportError as exc:
            raise RuntimeError("Install the optional ML dependencies: pip install -e '.[ml]'") from exc
        self.model = Pipeline([
            ("vectorizer", DictVectorizer(sparse=False)),
            ("classifier", RandomForestClassifier(
                n_estimators=n_estimators, class_weight="balanced_subsample",
                random_state=random_state, n_jobs=-1,
            )),
        ])
        self.trained = False

    def fit(self, feature_rows: list[dict], labels: list[str]):
        if len(feature_rows) != len(labels) or len(feature_rows) < 4:
            raise ValueError("Provide at least four feature rows with matching labels")
        if len(set(labels)) < 2:
            raise ValueError("Training requires at least two label classes")
        self.model.fit(feature_rows, labels)
        self.trained = True
        return self

    def predict(self, feature_rows: list[dict]):
        if not self.trained:
            raise RuntimeError("The Random Forest baseline has not been trained")
        return self.model.predict(feature_rows).tolist()

    def predict_proba(self, feature_rows: list[dict]):
        if not self.trained:
            raise RuntimeError("The Random Forest baseline has not been trained")
        return self.model.predict_proba(feature_rows).tolist()

    def save(self, path: Path):
        if not self.trained:
            raise RuntimeError("Cannot save an untrained model")
        import joblib
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.model, path)

    def load(self, path: Path):
        import joblib
        self.model = joblib.load(path)
        self.trained = True
        return self

    def feature_importances(self) -> dict[str, float]:
        if not self.trained:
            raise RuntimeError("The Random Forest baseline has not been trained")
        vectorizer = self.model.named_steps["vectorizer"]
        classifier = self.model.named_steps["classifier"]
        return dict(sorted(zip(vectorizer.get_feature_names_out(), classifier.feature_importances_),
                           key=lambda item: item[1], reverse=True))
