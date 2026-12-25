# loki rs diminishing returns math pretty simple
# strong hit jumps fast while weak ones stack slow instead of hitting 100 right away

DEFAULT_WEIGHTS = {
    "hash_match": 100,
    "yara_high": 75,
    "yara_medium": 45,
    "yara_low": 20,
    "pe_packer": 35,
    "high_entropy": 25,
}


def combine_scores(scores: list[int | float]) -> float:
    positive = sorted((min(float(s), 100.0) for s in scores if s > 0), reverse=True)
    if not positive:
        return 0.0

    product = 1.0
    for idx, s in enumerate(positive):
        product *= 1.0 - (s / 100.0 / (2**idx))
    return round(100.0 * (1.0 - product), 2)


def verdict(score: float, thresholds: dict | None = None) -> str:
    t = thresholds or {}
    if score >= t.get("alert", 80):
        return "alert"
    if score >= t.get("warning", 60):
        return "warning"
    if score >= t.get("notice", 40):
        return "notice"
    return "clean"
