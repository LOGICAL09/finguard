"""Run the detection engine over a labelled dataset and compute metrics.

Metrics (see docs/metrics.md for plain-language definitions):
- recall per scenario: did at least one rule fire on that attack?
- precision: of all alerts, how many were on real attack events?
- false positives per 10,000 normal events: how noisy are the rules on normal traffic?
"""

from dataclasses import dataclass, field

from detection_engine.rules import (
    build_profiles,
    detect_brute_force,
    detect_impossible_travel,
    detect_password_spray,
    detect_scanner,
    run_rules,
)
from evaluation.dataset import LabeledDataset, build_dataset


def run_all_rules(events, profiles):
    """Every alert the engine can raise: per-event rules plus the windowed detectors."""
    alerts = []
    for event in events:
        alerts.extend(run_rules(event, profiles))
    alerts.extend(detect_brute_force(events))
    alerts.extend(detect_password_spray(events))
    alerts.extend(detect_impossible_travel(events))
    alerts.extend(detect_scanner(events))
    return alerts


@dataclass
class Metrics:
    scenarios: dict[str, bool]  # scenario -> caught?
    true_positive_alerts: int
    false_positive_alerts: int
    normal_event_count: int
    attack_event_count: int
    false_positive_samples: list[str] = field(default_factory=list)

    @property
    def recall(self) -> float:
        if not self.scenarios:
            return 0.0
        return sum(self.scenarios.values()) / len(self.scenarios)

    @property
    def precision(self) -> float:
        total = self.true_positive_alerts + self.false_positive_alerts
        return self.true_positive_alerts / total if total else 0.0

    @property
    def fp_per_10k(self) -> float:
        if not self.normal_event_count:
            return 0.0
        return self.false_positive_alerts / self.normal_event_count * 10_000


def evaluate(dataset: LabeledDataset) -> Metrics:
    # Profiles are learned ONLY from clean history, never from the test day. This is what
    # keeps attack activity from quietly becoming part of "normal".
    profiles = build_profiles(dataset.clean_history)
    alerts = run_all_rules(dataset.events, profiles)

    scenarios = dict.fromkeys(sorted(dataset.scenarios), False)
    tp = fp = 0
    fp_samples: list[str] = []
    for alert in alerts:
        scenario = dataset.attack_labels.get(alert.event.event_id)
        if scenario is not None:
            scenarios[scenario] = True
            tp += 1
        else:
            fp += 1
            if len(fp_samples) < 10:
                fp_samples.append(f"{alert.alert_type} on {alert.event.actor.user_id}")

    return Metrics(
        scenarios=scenarios,
        true_positive_alerts=tp,
        false_positive_alerts=fp,
        normal_event_count=len(dataset.normal_events),
        attack_event_count=len(dataset.attack_labels),
        false_positive_samples=fp_samples,
    )


def main() -> None:
    from evaluation.report import render, write_report

    metrics = evaluate(build_dataset())
    print(render(metrics))
    path = write_report(metrics)
    print(f"\nWritten to {path}")


if __name__ == "__main__":
    main()
