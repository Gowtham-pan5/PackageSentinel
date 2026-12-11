"""Combine rules + ML into an Allow / Review / Block verdict with evidence."""
from backend.config import BLOCK_THRESHOLD, REVIEW_THRESHOLD
from backend.detection.rules import evaluate
from backend.detection.feature_extractor import extract
from backend.detection.ml_model import predict_proba


def score(static: dict, runtime: dict) -> dict:
    hits = evaluate(static, runtime)
    rule_score = min(1.0, sum(h["weight"] for h in hits))
    ml_score = predict_proba(extract(static, runtime))
    final = rule_score if ml_score is None else max(rule_score, ml_score)
    decision = "block" if final >= BLOCK_THRESHOLD else "review" if final >= REVIEW_THRESHOLD else "allow"
    return {"decision": decision, "score": round(final, 3), "rule_hits": hits, "ml_score": ml_score}
