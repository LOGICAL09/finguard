"""Rough geography for the impossible-travel rule.

We only know which COUNTRY a login came from, not the exact city. So we use
each country's approximate centre (latitude, longitude), measure the great-circle
distance between two countries, and work out the FASTEST a human could plausibly
travel between them. If two logins for one user happen faster than that, the
travel is physically impossible -- a strong sign the account is shared or stolen.

This is the same idea real systems use (distance / max speed); we just use
country centres instead of precise coordinates.
"""

from math import asin, cos, radians, sin, sqrt

# Approximate centre of each country we see in the data (latitude, longitude).
COUNTRY_CENTRES = {
    "NL": (52.1, 5.3),
    "DE": (51.2, 10.4),
    "BE": (50.6, 4.6),
    "FR": (46.6, 2.2),
    "GB": (54.0, -2.0),
    "ES": (40.2, -3.7),
    "AE": (24.0, 54.0),
    "PK": (30.4, 69.3),
    "IN": (22.0, 79.0),
    "BR": (-10.3, -53.2),
    "US": (39.8, -98.6),
}

# Fastest plausible travel: a fast plane plus airport/transit overhead.
MAX_SPEED_KMH = 900.0
TRANSIT_BUFFER_HOURS = 2.0


def haversine_km(a: tuple[float, float], b: tuple[float, float]) -> float:
    """Great-circle distance in kilometres between two (lat, lon) points."""
    lat1, lon1 = radians(a[0]), radians(a[1])
    lat2, lon2 = radians(b[0]), radians(b[1])
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    h = sin(dlat / 2) ** 2 + cos(lat1) * cos(lat2) * sin(dlon / 2) ** 2
    earth_radius_km = 6371.0
    return 2 * earth_radius_km * asin(sqrt(h))


def min_travel_hours(country_a: str, country_b: str) -> float | None:
    """Fastest plausible hours between two countries, or None if either is unknown.

    Same country -> 0 hours. Otherwise distance / max speed, plus a fixed
    buffer for getting to and from airports.
    """
    if country_a == country_b:
        return 0.0
    centre_a = COUNTRY_CENTRES.get(country_a)
    centre_b = COUNTRY_CENTRES.get(country_b)
    if centre_a is None or centre_b is None:
        return None  # unknown country: we cannot judge, so do not guess
    distance = haversine_km(centre_a, centre_b)
    return distance / MAX_SPEED_KMH + TRANSIT_BUFFER_HOURS
