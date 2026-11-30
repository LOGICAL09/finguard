from datetime import datetime
from attack_simulator.generator import scanner_attack

for event in scanner_attack(datetime(2026, 10, 14, 17, 0)):
    print(event.timestamp, event.actor.user_id, event.target.resource_id, event.metadata["status"])
    