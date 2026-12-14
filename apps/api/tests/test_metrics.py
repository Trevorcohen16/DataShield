from app.detection.metrics import calculate_metrics


def test_metrics_calculate_precision_recall_and_f1():
    expected = {(0, 5, "EMAIL_ADDRESS"), (10, 20, "PHONE_NUMBER")}
    predicted = {(0, 5, "EMAIL_ADDRESS"), (30, 40, "PERSON")}
    metrics = calculate_metrics(expected, predicted)
    assert metrics.true_positives == 1
    assert metrics.false_positives == 1
    assert metrics.false_negatives == 1
    assert metrics.precision == 0.5
    assert metrics.recall == 0.5
    assert metrics.f1 == 0.5


def test_metrics_handle_empty_sets():
    metrics = calculate_metrics(set(), set())
    assert metrics.precision == 0.0
    assert metrics.recall == 0.0
    assert metrics.f1 == 0.0
