"""Versioned comparisons of public observations. No inferred exploitation date."""
import datetime as dt

SCHEMA = 2
KEV = 'CISA – KEV'


def timestamp(value):
    try:
        t = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
        return (t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)).astimezone(dt.timezone.utc)
    except (AttributeError, TypeError, ValueError):
        return None


def comparable(old, now):
    last = timestamp(old.get('last_run'))
    return bool(old.get('history_schema') == SCHEMA and last and dt.timedelta(0) < now-last <= dt.timedelta(hours=6))


def kev_additions(current, old, good, now):
    """Membership differences in two healthy catalogs, bounded by dateAdded (day precision)."""
    previous = old.get('kev_catalog')
    if not comparable(old, now) or KEV not in good or KEV not in old.get('good', []) or not isinstance(previous, dict):
        return set()
    start = timestamp(old['last_run']).date()
    return {c for c, value in current.items() if c not in previous and (added := timestamp(value)) and start <= added.date() <= now.date()}


def retained_events(old, key):
    # Keep other legacy changes, but quarantine unverified KEV transitions from older code.
    result = []
    for event in old.get(key, []):
        if old.get('history_schema') == SCHEMA:
            result.append(event)
        else:
            changes = [c for c in event.get('changes', []) if 'KEV' not in c]
            if changes:
                result.append({**event, 'changes': changes})
    return result
