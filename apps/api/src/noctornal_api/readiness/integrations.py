"""Outbound integrations: SMTP, the notification outbox, Jira and the lookup providers."""
from __future__ import annotations

import os
from datetime import timedelta

import psycopg

from noctornal_api.readiness.core import Check


def _smtp_configured(conn: psycopg.Connection) -> Check:
    """Configured, and not in the plaintext exception. docs/07: "never
    plaintext" -- SMTP_ALLOW_PLAINTEXT exists for a development relay
    (Mailpit), and a production deployment carrying it would send case
    summaries in the clear on the day STARTTLS fails."""
    host = os.environ.get("SMTP_HOST", "").strip()
    port = os.environ.get("SMTP_PORT", "587").strip()
    plaintext = os.environ.get("SMTP_ALLOW_PLAINTEXT", "").lower() in {"1", "true"}
    if not host:
        return Check(
            "smtp_configured", False,
            "SMTP_HOST is not set: every email delivery raises TransportError",
            "set SMTP_HOST (and SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD): 587 "
            "with STARTTLS or 465 with implicit TLS (docs/07)")
    if plaintext:
        return Check(
            "smtp_configured", False,
            f"SMTP_HOST={host}:{port} with SMTP_ALLOW_PLAINTEXT set: a failed "
            f"STARTTLS negotiation falls back to sending in the clear",
            "unset SMTP_ALLOW_PLAINTEXT; it is for a development relay only "
            "(docs/07: never plaintext)")
    # Email leaves only through the egress route "smtp" (docs/00 decision 68); a route that is missing or does
    # not allow the relay HOLDS every email, so this row says so rather than the drain.
    from noctornal_api import transports
    state = transports.route_state(transports.SMTP, conn)
    if not state.ok:
        return Check(
            "smtp_configured", False,
            f"SMTP_HOST={host}:{port}, and email is held: {state.why}",
            f"add {host}:{port} to the smtp route in Administration, Egress, or "
            f"fix SMTP_HOST")
    return Check("smtp_configured", True,
                 f"SMTP_HOST={host}:{port}; TLS required; "
                 f"{transports.route_line(state)}")


# The compartment registry and the records written under older rules (docs/00 decision 71). Counts and column
# labels only: the register's reader holds user.manage, not case content.


# Outbound integrations. Not blocking: each refuses at the point of use, and a blocking row would stop
# collection polls for a feature nobody turned on.
#: How long a due email or webhook may wait before the outbox row says no drain is reaching it.
OUTBOX_OVERDUE_AFTER = timedelta(minutes=30)


def _notify_outbox_draining(conn: psycopg.Connection) -> Check:
    """Is anything draining the outbox? Over the email and webhook channels that can send: Jira's backlog is
    jira_destination's business, and a held channel (no route) is smtp_configured's and the Integrations
    card's, so a Jira outage or a missing route is never reported as "no drain is running"."""
    from noctornal_api import transports
    from noctornal_api.wording import count_of

    sendable, held = [], []
    for channel in (transports.SMTP, transports.WEBHOOK):
        state = transports.route_state(channel, conn)
        (sendable if state.ok else held).append((channel, state))
    notes = [f"{'Email' if c == transports.SMTP else 'Webhook'} held: {s.why}"
             for c, s in held if not (c == transports.WEBHOOK
                                      and transports.webhook_url() is None)]
    channels = [c for c, _ in sendable]
    row = conn.execute(
        """SELECT count(*), min(deliver_after) FROM notify.delivery
            WHERE state = 'PENDING' AND deliver_after <= now() - %s
              AND channel = ANY(%s)""",
        (OUTBOX_OVERDUE_AFTER, channels)).fetchone()
    overdue, oldest = int(row[0]), row[1]
    if overdue:
        return Check(
            "notify_outbox_draining", False,
            f"{count_of(overdue, 'delivery', 'deliveries')} overdue, the oldest due "
            f"at {oldest:%Y-%m-%d %H:%M} UTC: no drain has run since, or it stops "
            f"before sending.",
            "Start the cron service (infra/production/compose.yml, service cron), "
            "or run python scripts/notify_drain.py every five minutes; Drain now in "
            "Administration, Integrations runs one pass.")
    due = conn.execute(
        """SELECT min(deliver_after) FROM notify.delivery
            WHERE state = 'PENDING' AND deliver_after <= now() AND channel = ANY(%s)""",
        (channels,)).fetchone()[0]
    evidence = "Nothing has waited more than 30 minutes past its due time."
    if due is not None:
        evidence += f" The oldest due row has waited since {due:%Y-%m-%d %H:%M} UTC."
    if notes:
        evidence += " " + " ".join(notes)
    return Check("notify_outbox_draining", True, evidence)


def _jira_destination(conn: psycopg.Connection) -> Check:
    """The Jira destination's own verdict: its route, its credential, its health and its backlog."""
    from noctornal_api import jira

    ok, evidence, action, caveat = jira.readiness_verdict(conn)
    return Check("jira_destination", ok, evidence, "" if ok else action,
                 caveat=caveat if ok else "")


def _outbound_lookup_providers(conn: psycopg.Connection) -> Check:
    """The host switch and every enabled provider's key, route and adapter."""
    from noctornal_api import providers

    ok, evidence, action, caveat = providers.readiness_verdict(conn)
    return Check("outbound_lookup_providers", ok, evidence, "" if ok else action,
                 caveat=caveat if ok else "")
