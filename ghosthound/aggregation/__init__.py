"""Finding aggregation module."""

from ghosthound.aggregation.aggregator import AggregatedFinding, FindingAggregator
from ghosthound.aggregation.correlation import ExposureBreakdown, FindingCorrelator, get_exposure_breakdown

__all__ = ["AggregatedFinding", "FindingAggregator", "ExposureBreakdown", "FindingCorrelator"]
