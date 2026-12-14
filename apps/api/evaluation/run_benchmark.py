from app.detection.metrics import calculate_metrics
from app.detection.recognizers import (
    detect_international_phones,
    detect_secrets,
    detect_ugandan_phones,
)
from app.evaluation.synthetic_cases import CASES
from app.services.inspection import _get_analyzer, _remove_overlaps


def main() -> None:
    analyzer = _get_analyzer()
    expected = set()
    predicted = set()

    for case in CASES:
        text = case["text"]
        expected.update(
            (start, end, entity_type)
            for start, end, entity_type in case["expected"]
        )
        results = analyzer.analyze(text=text, language="en")
        detections = [
            (item.start, item.end, item.entity_type)
            for item in results
        ]
        custom = (
            detect_secrets(text)
            + detect_international_phones(text)
            + detect_ugandan_phones(text)
        )
        detections.extend(
            (item.start, item.end, item.entity_type)
            for item in custom
        )
        unique = _remove_overlaps_from_tuples(detections)
        predicted.update(unique)

    metrics = calculate_metrics(expected, predicted)
    print("Synthetic exact-span benchmark")
    print(f"TP: {metrics.true_positives}")
    print(f"FP: {metrics.false_positives}")
    print(f"FN: {metrics.false_negatives}")
    print(f"Precision: {metrics.precision:.3f}")
    print(f"Recall: {metrics.recall:.3f}")
    print(f"F1: {metrics.f1:.3f}")
    print("This small synthetic set is a smoke test, not a production quality claim.")


def _remove_overlaps_from_tuples(items):
    ordered = sorted(items, key=lambda item: (item[0], -(item[1] - item[0])))
    accepted = []
    for item in ordered:
        if accepted and item[0] < accepted[-1][1]:
            continue
        accepted.append(item)
    return set(accepted)


if __name__ == "__main__":
    main()
