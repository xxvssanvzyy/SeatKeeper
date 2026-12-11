import copy
import json
import sys
import threading
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent / "payload"))
import sentinel


def rule(id="daily", **values):
    return dict({"id": id, "enabled": True, "time": "12:00", "strategy": "compatible",
                 "repeat": "daily", "weekdays": [], "date": ""}, **values)


def test_schedule_settings():
    cfg = sentinel.load_config()
    cfg["lock"].update(strategy="desktop", mode="session")
    sentinel.HUB = sentinel.Hub(cfg)
    for invalid in (
        [rule(time="25:00")],
        [rule(time="12:60")],
        [rule(enabled="false")],
        [rule(strategy="invalid")],
        [rule(repeat="weekly", weekdays=[0, 1])],
        [rule(repeat="weekly", weekdays=[True])],
        [rule(repeat="weekly")],
        [rule(repeat="once", date="2026-02-30")],
        [rule("same"), rule("same")],
        [rule(str(number)) for number in range(11)],
    ):
        try:
            sentinel.persist_settings(cfg, {"schedules": invalid})
        except ValueError:
            continue
        raise AssertionError(f"Invalid settings accepted: {invalid}")

    sentinel.persist_settings(cfg, {"schedules": [rule("daily", last_fire="2100-01-01T12:00")]})
    config = sentinel.panel_state()["config"]
    row, = config["schedules"]
    assert row["enabled"] is True
    assert row["time"] == "12:00"
    assert row["strategy"] == "compatible"
    assert row["next"] and "last_fire" not in row
    assert not cfg["schedules"][0]["last_fire"]
    assert config["lock_strategy"] == "desktop"
    assert sentinel.load_config()["schedules"] == cfg["schedules"]


def test_daily_trigger():
    cfg = sentinel.HUB.cfg
    sch, = cfg["schedules"]
    noon = datetime(2026, 12, 10, 12, 0)
    tomorrow = datetime(2026, 12, 11, 12, 0)
    assert sentinel.next_schedule_fire(sch, datetime(2026, 12, 10, 11, 59, 59)) == noon
    assert sentinel.next_schedule_fire(sch, datetime(2026, 12, 10, 12, 0, 45)) == noon
    assert sentinel.next_schedule_fire(sch, datetime(2026, 12, 10, 12, 1)) == tomorrow
    assert sentinel.next_schedule_fire(dict(sch, enabled=False), noon) is None
    assert sentinel.next_schedule_fire(dict(sch, time="invalid"), noon) is None
    assert not sentinel.claim_scheduled_locks(datetime(2026, 12, 10, 12, 1))

    sentinel.HUB.paused.set()
    assert not cfg["phone"]["ip"]
    (fire, preview), = sentinel.claim_scheduled_locks(noon, dry_run=True)
    assert fire == noon and preview["lock"]["strategy"] == "compatible"
    assert not sentinel.claim_scheduled_locks(noon, dry_run=True)
    assert not sentinel.load_config()["schedules"][0]["last_fire"]

    (fire, target), = sentinel.claim_scheduled_locks(noon)
    assert fire == noon and target["lock"]["strategy"] == "compatible"
    assert cfg["lock"]["strategy"] == "desktop"
    assert not sentinel.claim_scheduled_locks(noon)
    sentinel.persist_settings(cfg, {"schedules": [rule("daily", last_fire="")]})
    assert cfg["schedules"][0]["last_fire"] == "2026-12-10T12:00"
    sentinel.HUB = sentinel.Hub(sentinel.load_config())
    assert not sentinel.claim_scheduled_locks(datetime(2026, 12, 10, 12, 0, 12))
    assert not sentinel.claim_scheduled_locks(datetime(2026, 12, 9, 12, 0))
    assert sentinel.next_schedule_fire(sentinel.HUB.cfg["schedules"][0], noon) == tomorrow
    assert sentinel.claim_scheduled_locks(tomorrow)[0][0] == tomorrow
    return fire, target


def test_serialized_lock(fire, target):
    calls = []
    started_wait = threading.Event()
    original_lock = sentinel.ACTION_LOCK
    original_impl = sentinel._wechat_lock_impl

    class ObservedLock:
        def acquire(self, *args, **kwargs):
            started_wait.set()
            return original_lock.acquire(*args, **kwargs)

        def release(self):
            original_lock.release()

    def fake_lock(cfg, dry_run=False):
        assert original_lock.locked(), "Lock operations must be serialized"
        calls.append((cfg["lock"]["strategy"], dry_run))
        return True, "模拟锁定"

    sentinel.ACTION_LOCK = ObservedLock()
    sentinel._wechat_lock_impl = fake_lock
    original_lock.acquire()
    try:
        # Simulate a concurrent lock. The schedule waits for it and then calls the real dispatcher.
        thread = threading.Thread(target=sentinel.run_scheduled_lock, args=(target, fire, True), daemon=True)
        thread.start()
        assert started_wait.wait(2)
        assert not calls
    finally:
        original_lock.release()
    try:
        thread.join(timeout=2)
        assert not thread.is_alive(), "Schedule deadlocked while dispatching the lock"
        assert calls == [("compatible", True)]
        assert not sentinel.get_status()["last_lock"], "A dry run must not confirm a real lock"
        assert not original_lock.locked()
    finally:
        sentinel.ACTION_LOCK = original_lock
        sentinel._wechat_lock_impl = original_impl


def test_upgrade():
    path = Path(sentinel.CONFIG_PATH)
    path.write_text(json.dumps({
        "phone": {"label": "已绑定手机", "ip": "192.0.2.13"},
        "lock": {"strategy": "desktop"},
        "schedule": {"enabled": True, "time": "12:00", "last_fire": "2026-12-09"},
    }), encoding="utf-8")
    cfg = sentinel.load_config()
    assert cfg["phone"]["ip"] == "192.0.2.13"
    migrated, = cfg["schedules"]
    assert migrated["strategy"] == "current" and migrated["repeat"] == "daily"
    assert migrated["last_fire"] == "2026-12-09T12:00"
    sentinel.HUB = sentinel.Hub(cfg)
    assert not sentinel.claim_scheduled_locks(datetime(2026, 12, 9, 12, 0))
    cfg = sentinel.claim_scheduled_locks(datetime(2026, 12, 10, 12, 0))[0][1]
    assert cfg["lock"]["strategy"] == "desktop" and cfg["lock"]["mode"] == "session"


def test_once_weekly_and_collisions():
    thursday = datetime(2026, 12, 10, 12, 0)
    friday = datetime(2026, 12, 11, 12, 0)
    monday = datetime(2026, 12, 14, 12, 0)
    cfg = copy.deepcopy(sentinel.DEFAULTS)
    cfg['schedules'] = sentinel.load_schedule_rules({'schedules': [
        rule("desktop", strategy="desktop"),
        rule("once", repeat="once", date="2026-12-10"),
        rule("weekly", repeat="weekly", weekdays=[5, 1, 5]),
        rule("duplicate-target"),
        rule("missed", repeat="once", date="2026-12-09"),
    ]})
    sentinel.HUB = sentinel.Hub(cfg)
    rules = {item["id"]: item for item in cfg["schedules"]}
    assert rules["weekly"]["weekdays"] == [1, 5]
    assert sentinel.next_schedule_fire(rules["weekly"], thursday) == friday
    assert sentinel.next_schedule_fire(rules["weekly"], datetime(2026, 12, 11, 12, 1)) == monday
    pending = sentinel.claim_scheduled_locks(thursday)
    assert [snapshot["lock"]["strategy"] for _, snapshot in pending] == ["compatible", "desktop"]
    rules = {item["id"]: item for item in cfg["schedules"]}
    assert not rules["once"]["enabled"] and rules["once"]["last_fire"]
    assert not rules["missed"]["enabled"] and not rules["missed"]["last_fire"]
    assert not sentinel.claim_scheduled_locks(thursday)
    assert sentinel.schedule_rule(rule(repeat="once"), datetime(2026, 12, 10, 11, 59))["date"] == "2026-12-10"
    assert sentinel.schedule_rule(rule(repeat="once"), thursday)["date"] == "2026-12-11"


def test_failed_claim_can_retry():
    cfg = copy.deepcopy(sentinel.DEFAULTS)
    cfg["schedules"] = sentinel.load_schedule_rules({"schedules": [rule()]})
    sentinel.HUB = sentinel.Hub(cfg)
    now = datetime(2026, 12, 10, 12, 0)
    original_write = sentinel.save_config

    def fail_write(_):
        raise OSError("save failed")

    sentinel.save_config = fail_write
    try:
        sentinel.claim_scheduled_locks(now)
    except OSError:
        assert not cfg["schedules"][0]["last_fire"]
    else:
        raise AssertionError("The scheduler attempted an unpersisted claim")
    finally:
        sentinel.save_config = original_write
    assert sentinel.claim_scheduled_locks(now)


def test_worker_dispatch():
    class Clock(datetime):
        current = datetime(2026, 12, 11, 12, 0, 1)

        @classmethod
        def now(cls):
            return cls.current

    calls = []
    first_action = threading.Event()
    second_claim = threading.Event()
    release = threading.Event()
    clock, operation, write = sentinel.datetime, sentinel._wechat_lock_impl, sentinel.save_config
    cfg = copy.deepcopy(sentinel.DEFAULTS)
    cfg["schedules"] = sentinel.load_schedule_rules({"schedules": [rule("first"), rule("second", time="12:01")]})
    cfg["action"]["muted"] = True
    sentinel.HUB = sentinel.Hub(cfg)
    sentinel.HUB.paused.set()

    def fake_lock(snapshot, dry_run=False):
        calls.append((snapshot["lock"]["strategy"], dry_run))
        if len(calls) == 1:
            first_action.set()
            assert release.wait(5)
        else:
            sentinel.HUB.stop.set()
        return True, "模拟锁定"

    def observe_save(value):
        write(value)
        if value["schedules"][1]["last_fire"]:
            second_claim.set()

    sentinel.datetime = Clock
    sentinel.save_config = observe_save
    sentinel._wechat_lock_impl = fake_lock
    worker = threading.Thread(target=sentinel.schedule_thread, daemon=True)
    try:
        worker.start()
        assert first_action.wait(3)
        Clock.current = datetime(2026, 12, 11, 12, 1)
        assert second_claim.wait(3), "Active lock prevented the next minute being claimed"
        assert calls == [("compatible", False)]
        release.set()
        worker.join(timeout=3)
        assert not worker.is_alive()
        assert calls == [("compatible", False), ("compatible", False)]
        assert sentinel.get_status()["last_lock"]
    finally:
        sentinel.HUB.stop.set()
        release.set()
        sentinel.datetime, sentinel._wechat_lock_impl, sentinel.save_config = clock, operation, write


if __name__ == "__main__":
    with TemporaryDirectory() as temp:
        sentinel.CONFIG_PATH = str(Path(temp) / "config.json")
        sentinel.LOG_PATH = str(Path(temp) / "sentinel.log")
        test_schedule_settings()
        test_serialized_lock(*test_daily_trigger())
        test_upgrade()
        test_once_weekly_and_collisions()
        test_failed_claim_can_retry()
        test_worker_dispatch()
    print("Schedule validation, daily/weekly/once recurrence, migration, and serialized dispatch tests passed.")
