"""Category retention rules and the effective deadline of an item."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from uuid import UUID

from noctornal_api.retention.core import RetentionError
from noctornal_api.retention.models import Rule


class RulesMixin:
    def rules(self) -> dict[str, Rule]:
        rows = self._c.execute(
            """SELECT category, retain_days, rationale, confirmed_by,
                      confirmed_at
                 FROM core.retention_rule ORDER BY category""").fetchall()
        return {r[0]: Rule(r[0], r[1], r[2], r[3], r[4]) for r in rows}

    def confirm_rule(self, category: str, *, retain_days: int, rationale: str,
                     confirmed_by: UUID) -> Rule:
        """Record that a human has actually decided this number.

        The point of the confirmation is not the number -- it is that
        somebody's id is attached to it. docs/16 D3 is the register entry
        this closes, and it closes only when the row says who.
        """
        if retain_days <= 0:
            raise RetentionError("a retention period has to be positive")
        self._c.execute(
            """INSERT INTO core.retention_rule
                   (category, retain_days, rationale, confirmed_by,
                    confirmed_at, updated_at)
               VALUES (%s, %s, %s, %s, now(), now())
               ON CONFLICT (category) DO UPDATE SET
                   retain_days = EXCLUDED.retain_days,
                   rationale = EXCLUDED.rationale,
                   confirmed_by = EXCLUDED.confirmed_by,
                   confirmed_at = EXCLUDED.confirmed_at,
                   updated_at = now()""",
            (category, retain_days, rationale, confirmed_by))
        self._audit(None, confirmed_by, "RETENTION_RULE_CONFIRMED",
                    {"category": category, "retain_days": retain_days})
        return self.rules()[category]

    def effective_deadline(self, case_retention: date | datetime,
                           category: str, captured_at: datetime) -> datetime:
        """The EARLIER of the case's own retention and the category's.

        A category rule may only shorten. Allowing it to extend would let
        an ingest category outlive the authority the case was opened
        under, which is the one direction that is never acceptable --
        holding something longer than your basis is the failure that ends
        up in a regulator's letter.
        """
        if isinstance(case_retention, date) and not isinstance(
                case_retention, datetime):
            case_deadline = datetime.combine(
                case_retention, datetime.min.time(), tzinfo=timezone.utc)
        else:
            case_deadline = case_retention
        rule = self.rules().get(category)
        if rule is None:
            return case_deadline
        category_deadline = captured_at + timedelta(days=rule.retain_days)
        return min(case_deadline, category_deadline)
