"""Run the detection engine over a labelled dataset and compute metrics.

Up to week 5 we scored raw ALERTS, so one lone new-device or new-country alert
on an innocent user counted as a false positive. Week 6 measures INCIDENTS:
alerts are correlated per user, scored, and only those whose score reaches the
incident threshold are raised. A single weak signal no longer becomes an
incident, while a real attack (many signals, or one strong one) still does.

Metrics (see docs/metrics.md for plain-language definitions):
- recall per scenario: did at least one RAISED incident cover that attack?
- precision: of all raised incidents, how many were real (held an attack event)?
- false positives: raised incidents on purely normal activity.
"""

from dataclasses import dataclass, field

from correlation_engine.correlate import correlate
from detection_engine.rules import (
    build_profiles,
    detect_brute_force,
    detect_impossible_travel,
    detect_password_spray,
    detect_scanner,
    run_rules,
)
from evaluation.dataset import LabeledDataset, build_dataset
from risk_engine.score import calculate_risk, is_incident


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
    scenarios: dict[str, bool]  # scenario -> covered by a raised incident?
    true_positive_incidents: int  # raised incidents holding at least one attack event
    false_positive_incidents: int  # raised incidents on purely normal activity
    normal_event_count: int
    attack_event_count: int
    raised_incidents: int = 0  # total incidents above the threshold
    false_positive_samples: list[str] = field(default_factory=list)

    @property
    def recall(self) -> float:
        if not self.scenarios:
            return 0.0
        return sum(self.scenarios.values()) / len(self.scenarios)

    @property
    def precision(self) -> float:
        total = self.true_positive_incidents + self.false_positive_incidents
        return self.true_positive_incidents / total if total else 0.0

    @property
    def fp_per_10k(self) -> float:
        if not self.normal_event_count:
            return 0.0
        return self.false_positive_incidents / self.normal_event_count * 10_000


def evaluate(dataset: LabeledDataset) -> Metrics:
    # Profiles are learned ONLY from clean history, never from the test day. This is what
    # keeps attack activity from quietly becoming part of "normal".
    profiles = build_profiles(dataset.clean_history)
    alerts = run_all_rules(dataset.events, profiles)

    # Correlate alerts into per-user incidents, then keep only those that score
    # high enough to raise to an analyst.
    incidents = correlate(alerts)

    scenarios = dict.fromkeys(sorted(dataset.scenarios), False)
    tp = fp = 0
    fp_samples: list[str] = []
    raised = 0

    for incident in incidents:
        score, _ = calculate_risk(incident)
        if not is_incident(score):
            continue  # below threshold: not raised, so it is neither a hit nor a false alarm
        raised += 1

        # Which attack scenarios (if any) does this incident cover?
        covered = {
            dataset.attack_labels[a.event.event_id]
            for a in incident.alerts
            if a.event.event_id in dataset.attack_labels
        }
        if covered:
            tp += 1
            for scenario in covered:
                scenarios[scenario] = True
        else:
            fp += 1
            if len(fp_samples) < 10:
                types = ", ".join(sorted({a.alert_type for a in incident.alerts}))
                fp_samples.append(f"{incident.user_id}: {types} (score {score})")

    return Metrics(
        scenarios=scenarios,
        true_positive_incidents=tp,
        false_positive_incidents=fp,
        normal_event_count=len(dataset.normal_events),
        attack_event_count=len(dataset.attack_labels),
        raised_incidents=raised,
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
