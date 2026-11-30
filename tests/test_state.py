import random
import secrets
import threading

import pytest

from common import prng
from common.constants import SID_LEN, ServerState
from server.state import StateTable

OFFLINE, IDLE, PENDING, BUSY = (
    ServerState.OFFLINE,
    ServerState.IDLE,
    ServerState.PENDING,
    ServerState.BUSY,
)


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture(autouse=True)
def fake_sid(monkeypatch):
    # Stands in for prng.new_sid, which is tested separately.
    monkeypatch.setattr(prng, "new_sid", lambda host_key: secrets.token_bytes(SID_LEN))


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def table(clock):
    table = StateTable(host_key=None, chat_request_timeout_s=30.0, clock=clock)
    for uid in ("alice", "bob", "carol"):
        assert table.set_online(uid)
    return table


def states(table, *uids):
    return [table.state_of(uid) for uid in uids]


# Online and listing


def test_unknown_user_is_offline(table):
    assert table.state_of("mallory") is OFFLINE


def test_list_idle_is_sorted_and_can_exclude(table):
    assert table.list_idle() == ["alice", "bob", "carol"]
    assert table.list_idle(exclude="bob") == ["alice", "carol"]


def test_list_idle_omits_pending_busy_and_offline(table):
    table.set_online("dave")
    table.request_chat("alice", "bob")
    assert table.list_idle() == ["carol", "dave"]
    table.accept("alice", "bob")
    table.set_online("dave", False)
    assert table.list_idle() == ["carol"]


@pytest.mark.parametrize("stage", ["idle", "pending", "busy"])
def test_second_login_is_refused_and_changes_nothing(table, stage):
    if stage != "idle":
        table.request_chat("alice", "bob")
    if stage == "busy":
        table.accept("alice", "bob")
    before = states(table, "alice", "bob")
    assert not table.set_online("alice")
    assert states(table, "alice", "bob") == before


def test_going_offline_twice_returns_false(table):
    assert table.set_online("alice", False)
    assert not table.set_online("alice", False)


@pytest.mark.parametrize("leaver, other", [("alice", "bob"), ("bob", "alice")])
def test_going_offline_cancels_pending_request(table, leaver, other):
    table.request_chat("alice", "bob")
    table.set_online(leaver, False)
    assert states(table, leaver, other) == [OFFLINE, IDLE]
    assert table.accept("alice", "bob") is None
    assert table.expire_requests() == []


@pytest.mark.parametrize("leaver, other", [("alice", "bob"), ("bob", "alice")])
def test_going_offline_ends_session(table, leaver, other):
    table.request_chat("alice", "bob")
    sid = table.accept("alice", "bob")
    table.set_online(leaver, False)
    assert states(table, leaver, other) == [OFFLINE, IDLE]
    assert not table.end_session(sid, other)


# Requests


def test_request_makes_both_pending(table):
    assert table.request_chat("alice", "bob")
    assert states(table, "alice", "bob", "carol") == [PENDING, PENDING, IDLE]


@pytest.mark.parametrize(
    "requester, target",
    [("alice", "alice"), ("alice", "mallory"), ("mallory", "alice")],
)
def test_invalid_requests_refused(table, requester, target):
    assert not table.request_chat(requester, target)
    assert table.state_of("alice") is IDLE


@pytest.mark.parametrize(
    "requester, target",
    [("carol", "alice"), ("carol", "bob"), ("alice", "carol"), ("bob", "alice")],
)
@pytest.mark.parametrize("accepted", [False, True])
def test_request_involving_a_non_idle_user_refused(table, requester, target, accepted):
    table.request_chat("alice", "bob")
    if accepted:
        table.accept("alice", "bob")
    assert not table.request_chat(requester, target)
    assert table.state_of("carol") is IDLE


# Accept, decline, expiry


def test_accept_returns_sid_and_makes_both_busy(table):
    table.request_chat("alice", "bob")
    sid = table.accept("alice", "bob")
    assert len(sid) == SID_LEN
    assert states(table, "alice", "bob") == [BUSY, BUSY]


@pytest.mark.parametrize(
    "requester, target", [("bob", "alice"), ("alice", "carol"), ("carol", "bob")]
)
def test_only_the_exact_request_can_be_accepted(table, requester, target):
    table.request_chat("alice", "bob")
    assert table.accept(requester, target) is None
    assert states(table, "alice", "bob", "carol") == [PENDING, PENDING, IDLE]


def test_request_can_be_accepted_only_once(table):
    table.request_chat("alice", "bob")
    assert table.accept("alice", "bob")
    assert table.accept("alice", "bob") is None


def test_failed_sid_generation_changes_nothing(table, monkeypatch):
    def fail(host_key):
        raise RuntimeError("no randomness")

    table.request_chat("alice", "bob")
    monkeypatch.setattr(prng, "new_sid", fail)
    with pytest.raises(RuntimeError):
        table.accept("alice", "bob")
    assert states(table, "alice", "bob") == [PENDING, PENDING]


def test_decline_returns_both_to_idle(table):
    table.request_chat("alice", "bob")
    assert table.decline_or_expire("alice", "bob")
    assert states(table, "alice", "bob") == [IDLE, IDLE]
    assert not table.decline_or_expire("alice", "bob")
    assert table.expire_requests() == []


def test_stale_decline_does_not_end_a_session(table):
    table.request_chat("alice", "bob")
    table.accept("alice", "bob")
    assert not table.decline_or_expire("alice", "bob")
    assert states(table, "alice", "bob") == [BUSY, BUSY]


def test_request_survives_until_timeout(table, clock):
    table.request_chat("alice", "bob")
    clock.now += 29.9
    assert table.accept("alice", "bob")


@pytest.mark.parametrize("elapsed", [30.0, 31.0])
def test_expired_request_cannot_be_accepted(table, clock, elapsed):
    table.request_chat("alice", "bob")
    clock.now += elapsed
    assert table.accept("alice", "bob") is None
    assert states(table, "alice", "bob") == [IDLE, IDLE]


def test_expiry_is_reported_once_even_if_another_call_noticed_it(table, clock):
    table.request_chat("alice", "bob")
    clock.now += 30
    assert table.list_idle() == ["alice", "bob", "carol"]
    assert table.expire_requests() == [("alice", "bob")]
    assert table.expire_requests() == []


def test_new_request_discards_old_notice_for_same_pair(table, clock):
    table.request_chat("alice", "bob")
    clock.now += 30
    assert table.request_chat("alice", "bob")
    assert table.expire_requests() == []


# Ending sessions


@pytest.mark.parametrize("reporter", ["alice", "bob"])
def test_either_member_can_end_session(table, reporter):
    table.request_chat("alice", "bob")
    sid = table.accept("alice", "bob")
    assert table.end_session(sid, reporter)
    assert states(table, "alice", "bob") == [IDLE, IDLE]
    assert not table.end_session(sid, reporter)


def test_outsider_cannot_end_session(table):
    table.request_chat("alice", "bob")
    sid = table.accept("alice", "bob")
    assert not table.end_session(sid, "carol")
    assert not table.end_session(bytes(SID_LEN), "alice")
    assert states(table, "alice", "bob") == [BUSY, BUSY]


def test_old_sid_cannot_end_new_session(table):
    table.request_chat("alice", "bob")
    old = table.accept("alice", "bob")
    table.end_session(old, "alice")
    table.request_chat("alice", "bob")
    table.accept("alice", "bob")
    assert not table.end_session(old, "alice")
    assert states(table, "alice", "bob") == [BUSY, BUSY]


# Disconnecting


@pytest.mark.parametrize("leaver, other", [("alice", "bob"), ("bob", "alice")])
def test_disconnect_returns_the_cancelled_request(table, leaver, other):
    table.request_chat("alice", "bob")
    assert table.disconnect(leaver) == [("alice", "bob")]
    assert states(table, leaver, other) == [OFFLINE, IDLE]
    assert table.disconnect(leaver) == []
    assert table.expire_requests() == []


def test_disconnect_leaves_other_requests_pending(table):
    table.set_online("dave")
    table.request_chat("alice", "bob")
    table.request_chat("carol", "dave")
    assert table.disconnect("alice") == [("alice", "bob")]
    assert states(table, "carol", "dave") == [PENDING, PENDING]


def test_disconnect_of_idle_user(table):
    assert table.disconnect("alice") == []
    assert table.state_of("alice") is OFFLINE


@pytest.mark.parametrize("leaver, other", [("alice", "bob"), ("bob", "alice")])
def test_disconnect_ends_a_session(table, leaver, other):
    table.request_chat("alice", "bob")
    sid = table.accept("alice", "bob")
    assert table.disconnect(leaver) == []
    assert states(table, leaver, other) == [OFFLINE, IDLE]
    assert not table.end_session(sid, other)


def test_disconnect_of_offline_user(table):
    before = states(table, "alice", "bob", "carol")
    assert table.disconnect("mallory") == []
    assert states(table, "alice", "bob", "carol") == before


def test_disconnect_does_not_report_an_expired_request(table, clock):
    table.request_chat("alice", "bob")
    clock.now += 30
    assert table.disconnect("alice") == []
    assert table.expire_requests() == [("alice", "bob")]


# Concurrency


def run_threads(count, work):
    errors = []

    def wrapped(index):
        try:
            work(index)
        except Exception as error:  # surface failures from worker threads
            errors.append(error)

    threads = [threading.Thread(target=wrapped, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
        assert not thread.is_alive(), "thread hung (deadlock?)"
    assert not errors


def test_only_one_concurrent_request_wins_a_target(table):
    users = [f"user{i}" for i in range(50)]
    for uid in users:
        table.set_online(uid)
    barrier = threading.Barrier(len(users))
    results = []

    def work(index):
        barrier.wait(timeout=5)
        results.append(table.request_chat(users[index], "bob"))

    run_threads(len(users), work)
    assert results.count(True) == 1
    assert len(table.list_idle()) == 51  # 53 users minus the pending pair


def test_table_stays_consistent_under_random_operations(table):
    users = [f"user{i}" for i in range(8)]

    def work(index):
        rng = random.Random(index)
        for _ in range(500):
            a, b = rng.sample(users, 2)
            action = rng.randrange(5)
            if action == 0:
                table.set_online(a, rng.random() < 0.8)
            elif action == 1:
                table.request_chat(a, b)
            elif action == 2:
                sid = table.accept(a, b)
                if sid and rng.random() < 0.5:
                    table.end_session(sid, a)
            elif action == 3:
                table.decline_or_expire(a, b)
            else:
                table.list_idle()

    run_threads(8, work)
    with table.lock:
        pending = [uid for pair in table._pending for uid in pair]
        busy = [uid for pair in table._sessions.values() for uid in pair]
        assert sorted(pending) == sorted(u for u, s in table._states.items() if s is PENDING)
        assert sorted(busy) == sorted(u for u, s in table._states.items() if s is BUSY)
