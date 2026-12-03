"""Per-organization plans. Example product limits (blueprint sections 12 and 13)."""

from __future__ import annotations

from dataclasses import dataclass

from logsphere.contracts.models import Quota

DEFAULT_PLAN_ID = "free"
DEFAULT_RETENTION_DAYS = 7


@dataclass(frozen=True)
class Plan:
    id: str
    quota: Quota
    max_retention_days: int
    max_projects: int
    max_query_range_hours: int
    max_concurrent_queries: int

    def effective_retention(self, requested_days: int) -> int:
        """A plan downgrade caps retention without rewriting project settings."""
        return max(1, min(requested_days, self.max_retention_days))


PLANS: dict[str, Plan] = {
    plan.id: plan
    for plan in (
        Plan(
            "free",
            Quota(requests_per_second=10, events_per_second=200, bytes_per_second=200_000),
            max_retention_days=3,
            max_projects=3,
            max_query_range_hours=24 * 3,
            max_concurrent_queries=2,
        ),
        Plan(
            "developer",
            Quota(requests_per_second=50, events_per_second=1_000, bytes_per_second=1_000_000),
            max_retention_days=7,
            max_projects=10,
            max_query_range_hours=24 * 7,
            max_concurrent_queries=5,
        ),
        Plan(
            "business",
            Quota(requests_per_second=200, events_per_second=10_000, bytes_per_second=10_000_000),
            max_retention_days=30,
            max_projects=50,
            max_query_range_hours=24 * 31,
            max_concurrent_queries=10,
        ),
        Plan(
            "enterprise",
            Quota(requests_per_second=1_000, events_per_second=50_000, bytes_per_second=50_000_000),
            max_retention_days=365,
            max_projects=500,
            max_query_range_hours=24 * 92,
            max_concurrent_queries=25,
        ),
    )
}


def get_plan(plan_id: str) -> Plan:
    """An unknown plan id gets the most restrictive limits."""
    return PLANS.get(plan_id, PLANS[DEFAULT_PLAN_ID])
