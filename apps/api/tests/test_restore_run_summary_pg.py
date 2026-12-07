"""A restore whose run summary cannot be audited does not exit 0.

The `RESTORE_RUN` event is the one row that says a restore was run, under what authority and with what
counts. When it cannot be written the run is not on the record, so the script must say so in its exit
status, while each object's own outcome (already restored, already audited) stays as it was.

Every row is made in a transaction that is rolled back. Account prefix `rsum-`.
"""
from __future__ import annotations

import json
from uuid import UUID

import psycopg
import pytest
import rls_support as s
from restore_support import World
from rolled_back import rolled_back
from test_restore_pg import _script

pytestmark = s.GATED

PREFIX = "rsum-"


@pytest.fixture
def world(tmp_path):
    (tmp_path / "mirror").mkdir()
    with rolled_back() as conn:
        boss = s.user(conn, "AMBER", prefix=PREFIX)
        yield World(conn, boss, s.case(conn, boss), tmp_path / "mirror")


def _email(world) -> str:
    s.grant_global(world.conn, world.boss, "SYS_ADMIN")
    return world.conn.execute("SELECT email FROM iam.app_user WHERE id = %s",
                              (world.boss,)).fetchone()[0]


def _args(world, email, *extra):
    return ["--evidence-mirror", str(world.mirror), "--apply", "--actor", email,
            "--authority", "TICKET-1234", "--case", str(world.case_id), *extra]


def _break_run_summary(monkeypatch):
    from noctornal_api import restore as rs
    real = rs.Restore._audit

    def audit(self, action, *args, **kwargs):
        if action == rs.EVENT_RUN:
            raise psycopg.errors.InsufficientPrivilege("no insert on audit.event")
        return real(self, action, *args, **kwargs)
    monkeypatch.setattr(rs.Restore, "_audit", audit)


def test_a_run_whose_summary_cannot_be_audited_exits_nonzero_and_keeps_each_outcome(
        world, monkeypatch, capsys, tmp_path):
    module = _script()
    ex = world.lodge()
    email = _email(world)
    _break_run_summary(monkeypatch)
    report_file = tmp_path / "report.json"
    code = module.main(_args(world, email, "--report", str(report_file)), conn=world.conn,
                       evidence=world.fresh_storage)
    assert code != 0, "the run is not on the audit log, and the exit status said all was well"
    out = capsys.readouterr().out
    assert "summary could not be written to the audit log" in out
    data = json.loads(report_file.read_text(encoding="utf-8"))
    assert [(o["id"], o["outcome"]) for o in data["outcomes"]] == [(str(ex.id), "RESTORED")]
    assert data["audit_failed"] is True and data["counts"]["restored"] == 1
    assert len(world.versions()) == 1 and len(world.restored_rows(ex.id)) == 1
    assert world.audit("RESTORE_RUN", UUID(data["run_id"])) == []


def test_a_run_whose_summary_is_written_still_exits_zero(world, capsys, tmp_path):
    module = _script()
    world.lodge()
    email = _email(world)
    report_file = tmp_path / "report.json"
    assert module.main(_args(world, email, "--report", str(report_file)), conn=world.conn,
                       evidence=world.fresh_storage) == 0
    data = json.loads(report_file.read_text(encoding="utf-8"))
    assert data["audit_failed"] is False
    assert len(world.audit("RESTORE_RUN", UUID(data["run_id"]))) == 1
