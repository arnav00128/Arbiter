from sentinel.scoring import combine_scores, verdict


def test_combine_scores_matches_formula():
    assert combine_scores([]) == 0.0
    assert combine_scores([0, -5]) == 0.0
    assert combine_scores([75]) == 75.0
    assert abs(combine_scores([40, 60, 80]) - 87.4) < 0.01
    assert combine_scores([100, 100]) == 100.0


def test_verdict_levels():
    assert verdict(0) == "clean"
    assert verdict(39.9) == "clean"
    assert verdict(40) == "notice"
    assert verdict(65) == "warning"
    assert verdict(80) == "alert"
