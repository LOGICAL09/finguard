from evaluation.dataset import build_dataset
from evaluation.evaluate import Metrics, evaluate


def test_dataset_is_deterministic():
    a, b = build_dataset(seed=7), build_dataset(seed=7)
    assert len(a.events) == len(b.events)
    assert a.scenarios == b.scenarios


def test_attack_and_normal_events_are_labelled_separately():
    ds = build_dataset()
    assert ds.attack_labels  # some attack events exist
    assert ds.normal_events  # some normal events exist
    # no event is both attack and normal
    normal_ids = {e.event_id for e in ds.normal_events}
    assert normal_ids.isdisjoint(ds.attack_labels)


def test_web_attacks_are_detected():
    m = evaluate(build_dataset())
    for scenario in ("sql_injection", "xss", "path_traversal", "scanner"):
        assert m.scenarios[scenario] is True


def test_account_takeover_is_detected_via_clean_profiles():
    # New-device / new-country rules only work because profiles come from clean history.
    m = evaluate(build_dataset())
    assert m.scenarios["account_takeover"] is True


def test_password_spray_is_detected():
    # Week 5 closed this gap: the per-IP spray detector catches what per-user
    # brute force could not. Before week 5 this scenario was missed.
    m = evaluate(build_dataset())
    assert m.scenarios["password_spray"] is True


def test_all_scenarios_detected():
    # After week 5, recall is 100%: every attack scenario fires at least one rule.
    m = evaluate(build_dataset())
    assert all(m.scenarios.values())
    assert m.recall == 1.0


def test_week6_incident_level_is_clean():
    # After week 6: every raised incident is a real attack (precision 100%) and
    # recall stays 100%. Correlation + risk scoring removed the lone-signal noise.
    m = evaluate(build_dataset())
    assert m.recall == 1.0
    assert m.precision == 1.0
    assert m.false_positive_incidents == 0


def test_benign_travel_and_new_phone_are_not_incidents():
    # Week 6 fixed this: a lone new-device or new-country signal scores below the
    # incident threshold, so correlation + scoring no longer raises it.
    m = evaluate(build_dataset())
    assert m.false_positive_incidents == 0


def test_metrics_math():
    m = Metrics(
        scenarios={"a": True, "b": False},
        true_positive_incidents=8,
        false_positive_incidents=2,
        normal_event_count=1000,
        attack_event_count=20,
        raised_incidents=10,
    )
    assert m.recall == 0.5
    assert m.precision == 0.8
    assert m.fp_per_10k == 20.0
