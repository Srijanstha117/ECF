"""
The capture bugs fixed on 2026-11-25: data carried over between runs of
one container, harmless signals taken for the cause of death, and the
listener ending on a connection error or a Docker restart.

Run from code/:  venv\\Scripts\\python.exe -m unittest discover tests
"""

import datetime
import io
import os
import sys
import threading
import time
import types
import unittest
from unittest import mock

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

import capture  # noqa: E402
import listener  # noqa: E402
import poller  # noqa: E402

NET = {"method": "exec_fallback", "data": "sl", "sockets": []}
DEAD = {"error": "container is not running"}


def ts(epoch):
    return datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ns(epoch):
    return int(epoch * 1e9)


class _Quiet(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch("sys.stdout", new_callable=io.StringIO), mock.patch("sys.stderr", new_callable=io.StringIO)):
            p.start()
            self.addCleanup(p.stop)

    def patch(self, target, **attrs):
        for name, value in attrs.items():
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)


class _FreshPoller(_Quiet):
    def setUp(self):
        super().setUp()
        self.patch(poller, _latest_snapshot={}, _port_history={}, _resources={}, _last_stored={}, _running={},
                   _finished_runs=poller.collections.OrderedDict())

    def store(self, run, process="p", at=None):
        with poller._lock:
            poller._store(run, "web", {"network_state": (at or time.time(), NET),
                                       "process_list": (at or time.time(), {"Processes": [[process]]})}, None, 0)


class RunsAreKeptApartTests(_FreshPoller):
    ONE, TWO = ("c" * 64, ts(1000)), ("c" * 64, ts(2000))

    def test_poll_in_flight_at_death_is_not_given_to_the_next_run(self):
        started, release = threading.Event(), threading.Event()

        def slow_logs(_):
            started.set()
            release.wait(5)
            return "logs"
        web = types.SimpleNamespace(id=self.ONE[0], name="web", attrs={"State": {"StartedAt": self.ONE[1]}})
        client = types.SimpleNamespace(containers=types.SimpleNamespace(
            list=lambda **_: [] if release.is_set() else [web]))
        self.patch(poller, _CAPTURE_FIELDS={"network_state": lambda _: NET,
                                            "process_list": lambda _: {"Processes": [["run one"]]},
                                            "filesystem_diff": lambda _: [], "logs": slow_logs},
                   get_client=lambda: client, capture_resource_counters=lambda _: None,
                   get_container_started_at=lambda _: self.ONE[1], _stop_flag=threading.Event())
        thread = threading.Thread(target=poller._poll_loop, daemon=True)
        thread.start()
        self.assertTrue(started.wait(2))
        poller.get_last_snapshot(*self.ONE, died_at=1001)  # run one dies while that poll is in flight
        poller._stop_flag.set()
        release.set()
        thread.join(2)
        self.assertEqual(poller._latest_snapshot, {})  # the late result wasn't kept at all
        self.assertIn("error", poller.get_last_snapshot(*self.TWO, died_at=2000.1)["process_list"])

    def test_each_run_gets_its_own_data_even_if_both_are_stored(self):
        self.store(self.ONE, "run one", at=1000.5)
        self.store(self.TWO, "run two", at=2000.5)
        one = poller.get_last_snapshot(*self.ONE, died_at=1001)
        self.assertEqual(one["process_list"], {"Processes": [["run one"]]})
        self.assertAlmostEqual(one["process_list_age_seconds"], 0.5)
        self.assertEqual(poller.get_last_snapshot(*self.TWO)["process_list"], {"Processes": [["run two"]]})

    def test_restart_during_a_poll_discards_that_poll(self):
        web = types.SimpleNamespace(id=self.ONE[0], name="web", attrs={"State": {"StartedAt": self.ONE[1]}})
        client = types.SimpleNamespace(containers=types.SimpleNamespace(list=lambda **_: [web]))
        done = threading.Event()
        stop = threading.Event()

        def restarted(_):
            stop.set()
            done.set()
            return self.TWO[1]
        self.patch(poller, _CAPTURE_FIELDS={f: (lambda _: NET) for f in poller._CAPTURE_FIELDS},
                   get_client=lambda: client, capture_resource_counters=lambda _: None,
                   get_container_started_at=restarted, _stop_flag=stop)
        poller._poll_loop()
        self.assertTrue(done.is_set())
        self.assertEqual(poller._latest_snapshot, {})

    def test_unreadable_started_at_finds_nothing_rather_than_another_run(self):
        self.store(self.ONE)
        self.assertIn("error", poller.get_last_snapshot(self.ONE[0], {"error": "gone"})["process_list"])

    def test_run_a_death_belongs_to(self):
        self.store(self.ONE)
        self.store(self.TWO)
        self.assertEqual(poller.run_started_at(self.ONE[0], 1500), self.ONE[1])
        self.assertEqual(poller.run_started_at(self.ONE[0], 2500), self.TWO[1])
        self.assertIsNone(poller.run_started_at(self.ONE[0], 500))
        self.assertIsNone(poller.run_started_at("x" * 64, 2500))

    def test_run_whose_death_was_missed_is_eventually_dropped(self):
        self.store(self.ONE)
        self.store(self.TWO)
        poller._last_stored = {run: time.time() - 3600 for run in poller._last_stored}
        poller._running = {self.TWO[0]: self.TWO}
        with poller._lock:
            poller._drop_unclaimed()
        self.assertEqual(list(poller._latest_snapshot), [self.TWO])  # still running: kept

    def test_nothing_is_watched_while_docker_is_unreachable(self):
        stop = threading.Event()

        def unreachable(**_):
            stop.set()
            raise requests.exceptions.ConnectionError("pipe closed")
        poller._running = {self.ONE[0]: self.ONE}
        self.patch(poller, _stop_flag=stop, get_client=lambda: types.SimpleNamespace(
            containers=types.SimpleNamespace(list=unreachable)))
        poller._poll_loop()
        self.assertEqual(poller.watching_count(), 0)


class _Deaths(_FreshPoller):
    """handle_kill / handle_die against a fake container."""
    CID = "d" * 64

    def setUp(self):
        super().setUp()
        self.saved = []
        self.captures = 0
        self.started, self.finished = ts(1000), None

        def processes(_):
            self.captures += 1
            return {"Processes": [[f"capture {self.captures}"]]}
        self.patch(listener, _pending_live_capture={}, capture_network_state=lambda _: NET,
                   capture_process_list=processes, capture_filesystem_diff=lambda _: [], capture_logs=lambda _: "",
                   get_container_started_at=lambda _: self.started,
                   get_container_finished_at=lambda _: self.finished or {"error": "removed"},
                   get_container_stop_signal=lambda _: "SIGTERM",
                   measure_daemon_clock_offset=lambda: {"offset_seconds": 0.0, "uncertainty_seconds": 0.0},
                   save_evidence=self.saved.append)

    def kill(self, at, signal):
        listener.handle_kill(self.CID, "web", ns(at), signal)

    def die(self, at, exit_code="0"):
        self.finished = self.finished or ts(at - 0.3)
        listener.handle_die(self.CID, "web", ns(at), exit_code)
        self.finished = None
        return self.saved[-1]


class SignalsThatDidNotEndItTests(_Deaths):
    def test_reload_signal_long_before_death_is_not_how_it_ended(self):
        self.kill(2000, "1")  # SIGHUP: reload
        self.store((self.CID, self.started), "poller, just before death", at=9199.5)
        e = self.die(9200.3)
        self.assertEqual(e["termination"]["label"], "Exited on its own")
        self.assertIn("SIGHUP", e["termination"]["detail"])
        self.assertEqual([s["signal"] for s in e["signals_received"]], ["SIGHUP"])
        self.assertEqual(e["process_list"]["source"], "poller_snapshot")
        self.assertAlmostEqual(e["process_list"]["snapshot_age_seconds"], 0.5, places=3)
        self.assertIsNone(e["live_kill_trigger_started_at"])

    def test_old_capture_is_not_used_even_with_nothing_better(self):
        self.kill(2000, "1")
        e = self.die(9200)
        self.assertTrue(e["process_list"]["source"].startswith("none"))
        self.assertIn("didn't end the container", e["process_list"]["live_attempt"]["error"])

    def test_signal_that_really_did_end_it_still_counts(self):
        self.kill(2000, "1")
        e = self.die(2000.4, exit_code="129")  # 128 + SIGHUP
        self.assertEqual(e["termination"]["label"], "Sent SIGHUP")
        self.assertEqual(e["process_list"]["source"], "live_kill_trigger")

    def test_reload_then_docker_kill_captures_again(self):
        self.kill(2000, "1")
        self.kill(5000, "9")
        e = self.die(5000.3, exit_code="137")
        self.assertEqual(e["termination"]["label"], "Killed")
        self.assertEqual(e["process_list"]["data"], {"Processes": [["capture 2"]]})
        self.assertEqual([s["signal"] for s in e["signals_received"]], ["SIGHUP", "SIGKILL"])

    def test_reload_then_docker_stop(self):
        self.kill(2000, "1")
        self.kill(5000, "15")
        self.kill(5010, "9")
        e = self.die(5010.3, exit_code="137")
        self.assertEqual(e["termination"]["label"], "Stopped, then force-killed")
        self.assertIn("10.0 s later", e["termination"]["detail"])
        self.assertEqual(self.captures, 2)

    def test_ignored_sigterm_then_much_later_docker_kill(self):
        self.kill(2000, "15")  # ignored by the process
        self.kill(9000, "9")
        self.assertEqual(self.die(9000.3, exit_code="137")["termination"]["label"], "Killed")

    def test_docker_stop_with_a_long_grace_period(self):
        self.kill(2000, "15")
        e = self.die(2090)
        self.assertEqual(e["termination"]["label"], "Stopped")
        self.assertEqual(e["process_list"]["source"], "live_kill_trigger")

    def test_image_with_its_own_stop_signal(self):
        self.patch(listener, get_container_stop_signal=lambda _: "SIGWINCH")  # e.g. httpd
        self.kill(2000, "28")
        self.kill(2010, "9")
        e = self.die(2010.3, exit_code="137")
        self.assertEqual(e["termination"]["label"], "Stopped, then force-killed")
        self.assertIn("SIGWINCH", e["termination"]["detail"])

    def test_signal_names_and_numbers(self):
        for given in (15, "15", "TERM", "SIGTERM", "sigterm"):
            self.assertEqual(listener._signal_number(given), 15)
        self.assertEqual(listener._signal_name("28"), "SIGWINCH")
        self.assertEqual(listener._signal_name("42"), "signal 42")


class RestartedBeforeHandledTests(_Deaths):
    def test_restart_policy_does_not_give_a_negative_lifetime(self):
        self.store((self.CID, ts(1000)), at=1004.8)
        self.started = ts(1005.2)          # already running again
        self.finished = ts(1005.0)         # Docker keeps the last exit's time
        e = self.die(1005.3)
        self.assertEqual(e["container_started_at_raw"], ts(1000))
        self.assertAlmostEqual(e["container_lifetime_seconds"], 5.0, places=3)
        self.assertEqual(e["process_list"]["source"], "poller_snapshot")

    def test_restarted_and_never_polled_is_unknown_not_negative(self):
        self.started, self.finished = ts(1005.2), ts(1005.0)
        e = self.die(1005.3)
        self.assertIsNone(e["container_lifetime_seconds"])
        self.assertIn("error", e["container_started_at_raw"])

    def test_next_runs_exit_time_is_not_used(self):
        self.started, self.finished = ts(1000), ts(1009.0)  # it died again before this was handled
        e = self.die(1005.3)
        self.assertAlmostEqual(e["container_lifetime_seconds"], 5.3, places=3)  # from the die event, labelled so
        self.assertIn("FALLBACK", e["timing"]["death_time_source"])

    def test_removed_container_gets_its_start_from_the_poller(self):
        self.store((self.CID, ts(1000)), at=1004.8)
        self.started = {"error": "No such container"}
        e = self.die(1005.3)
        self.assertEqual(e["container_started_at_raw"], ts(1000))


class ConnectionErrorsTests(_Quiet):
    def test_captures_return_connection_errors_as_data(self):
        def broken(*_, **__):
            raise requests.exceptions.ConnectionError("pipe closed")
        api = types.SimpleNamespace(top=broken, diff=broken, logs=broken, inspect_container=broken)
        client = types.SimpleNamespace(api=api, containers=types.SimpleNamespace(get=broken))
        self.patch(capture, get_client=lambda: client)
        for fn in (capture.capture_process_list, capture.capture_filesystem_diff,
                   capture.capture_logs, capture.capture_network_state):
            result = fn("c")
            self.assertTrue(capture.is_failure(result), fn.__name__)
        self.assertIn("ConnectionError", capture.capture_process_list("c")["error"])

    def test_docker_not_running_is_an_error_not_a_crash(self):
        def down():
            raise RuntimeError("Can't reach the Docker daemon")
        self.patch(capture, get_client=down)
        self.assertTrue(capture.is_failure(capture.capture_process_list("c")))


def event(action, cid, at, **attributes):
    return {"Type": "container", "Action": action, "timeNano": ns(at),
            "Actor": {"ID": cid, "Attributes": {"name": cid, **attributes}}}


class EventLoopTests(_Quiet):
    def setUp(self):
        super().setUp()
        self.died = []
        self.patch(listener, _handled_events=listener.collections.deque(maxlen=500), _last_event_since=None,
                   _stopping=threading.Event(), _events_stream=None, _write_heartbeat=self.heartbeat,
                   handle_kill=lambda *a: None, handle_die=self.handle_die, _state="running")
        self.states = []

    def heartbeat(self, state):
        self.states.append(state)

    def handle_die(self, cid, *_):
        if cid == "bad":
            raise ValueError("something unexpected")
        self.died.append(cid)

    def test_one_containers_failure_does_not_stop_the_rest(self):
        client = types.SimpleNamespace(events=lambda **_: iter([event("die", "bad", 1), event("die", "good", 2)]))
        listener._event_loop(client)
        self.assertEqual(self.died, ["good"])

    def test_reconnects_after_the_stream_ends_and_resumes_without_repeats(self):
        asked = []

        def events(decode, since):
            asked.append(since)
            if len(asked) == 1:
                return iter([event("die", "one", 100.5)])
            if len(asked) == 2:
                raise requests.exceptions.ConnectionError("Docker restarting")
            listener_events = [event("die", "one", 100.5), event("die", "two", 101)]

            def stream():
                yield from listener_events
                listener._stopping.set()
            return stream()
        client = types.SimpleNamespace(events=events, ping=lambda: True)
        self.patch(listener, get_client=lambda: client)
        self.patch(listener._stopping, wait=lambda _: listener._stopping.is_set())
        listener._listen(client)
        self.assertEqual(self.died, ["one", "two"])  # "one" was sent twice, handled once
        self.assertEqual(asked[1:], ["100.500000000"] * 2)
        self.assertEqual(self.states, ["running", "waiting_docker", "running", "waiting_docker", "running"])

    def test_reconnecting_never_relaunches_docker_desktop(self):
        tries = []

        def get_client():
            tries.append(1)
            if len(tries) < 3:
                raise RuntimeError("Can't reach the Docker daemon")
            listener._stopping.set()
            return types.SimpleNamespace(ping=lambda: True)
        self.patch(listener, get_client=get_client)
        self.patch(listener._stopping, wait=lambda _: False)
        with mock.patch.object(listener, "start_docker_desktop") as launch:
            self.assertIsNotNone(listener._wait_for_docker(launch=False, wait=True))
        launch.assert_not_called()

    def test_stop_request_ends_the_wait_for_docker(self):
        def get_client():
            listener._stopping.set()
            raise RuntimeError("Can't reach the Docker daemon")
        self.patch(listener, get_client=get_client)
        self.assertIsNone(listener._wait_for_docker(launch=False, wait=True))

    def test_in_a_terminal_docker_missing_at_start_is_still_an_error(self):
        def get_client():
            raise RuntimeError("Can't reach the Docker daemon")
        self.patch(listener, get_client=get_client)
        with self.assertRaises(RuntimeError):
            listener._wait_for_docker(launch=False, wait=False)


if __name__ == "__main__":
    unittest.main()
