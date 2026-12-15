"""Task 6: Event Correlation Engine."""

from .correlator import CorrelatedAlert, Event, correlate, format_alert, inject_demo_scenarios, load_events

__all__ = [
    "CorrelatedAlert",
    "Event",
    "correlate",
    "format_alert",
    "inject_demo_scenarios",
    "load_events",
]
