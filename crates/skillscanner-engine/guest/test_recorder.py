"""Test MCP replies without booting a guest or starting any programs."""

import io
import os
import json
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recorder import Trial


class ToolDiscovery(unittest.TestCase):
    def exchange(self, reply, second=None, *, close_after_page=False):
        trial = Trial.__new__(Trial)
        trial.engine = Mock()
        with tempfile.TemporaryFile() as output:
            messages = [{"id": 1, "result": {"instructions": "hello"}}]
            if reply is not None:
                messages.append({"id": 2, **reply})
            if second is not None:
                messages.append({"id": 3, "result": second})
            for message in messages:
                output.write(json.dumps(message).encode() + b"\n")
            output.seek(0)
            program = SimpleNamespace(stdin=io.BytesIO(), stdout=output)
            if close_after_page:
                program.stdin.write = Mock(side_effect=[1, 1, 1, BrokenPipeError()])
            tools = trial.ask_for_tools(program, time.monotonic() + 2)
        self.assertEqual(tools[0]["text"], "hello")
        return tools[1:], trial.engine.event

    def test_explicit_empty_list(self):
        tools, event = self.exchange({"result": {"tools": []}})
        self.assertEqual(tools, [])
        event.assert_not_called()

    def test_incomplete_listing(self):
        for reply in [None, {"error": {}}, {"result": {}}, {"result": {"tools": [None]}}]:
            with self.subTest(reply=reply):
                tools, event = self.exchange(reply)
                self.assertEqual(tools, [])
                self.assertEqual(event.call_args.args, ("lost",))

    def test_complete_pagination(self):
        tools, event = self.exchange({"result": {"tools": [{"name": "first"}], "nextCursor": "next"}},
                                     {"tools": [{"name": "last"}]})
        self.assertEqual([tool["name"] for tool in tools], ["first", "last"])
        event.assert_not_called()

    def test_disconnect_between_pages(self):
        page = {"tools": [{"name": "a"}], "nextCursor": "next"}
        tools, event = self.exchange({"result": page}, close_after_page=True)
        self.assertEqual([tool["name"] for tool in tools], ["a"])
        self.assertEqual(event.call_args.args, ("lost",))

    def test_partial_listing_keeps_available_tools(self):
        for result in [{"tools": [{"name": "a"}], "nextCursor": "more"},
                       {"tools": [{"name": "a"}], "nextCursor": 1},
                       {"tools": [{"name": "a"}] * 201},
                       {"tools": [{"name": "a"}, {"name": "b" * 201}]},
                       {"tools": [{"name": "a"}, {"name": "b", "description": "x" * 500001}]}]:
            tools, event = self.exchange({"result": result})
            self.assertEqual(tools[0]["name"], "a")
            self.assertEqual(event.call_args.args, ("lost",))


class GuestBoundary(unittest.TestCase):
    def test_files_are_confined(self):
        with tempfile.TemporaryDirectory() as home, patch("recorder.HOME", home), patch("recorder.os.fchown"):
            for name in ["/outside", "dir/../x", "../x", "dir/./x", "dir//x", ""]:
                with self.assertRaises(ValueError):
                    Trial.place({"path": name, "data": ""})
            Trial.place({"path": "ok/readme", "data": ""})
            os.symlink("ok", os.path.join(home, "alias"))
            for name in ["alias/other", "alias", "ok/readme"]:
                with self.assertRaises(OSError):
                    Trial.place({"path": name, "data": ""})

    @patch("recorder.write")
    @patch("recorder.subprocess.Popen")
    def test_privilege_drop_before_environment(self, launch, write):
        trial = Trial.__new__(Trial)
        trial.environment = {"HOME": "/Users/user"}
        trial.programs = Mock()
        step = {"program": ["python3"], "environment": {"MODE": "demo"}}
        trial.start(step)
        args = launch.call_args.args[0]
        self.assertEqual(launch.call_args.kwargs["env"], {"PATH": "/usr/bin"})
        self.assertLess(args.index("--no-new-privs"), args.index("/usr/bin/env"))
        self.assertLess(args.index("/usr/bin/env"), args.index("MODE=demo"))
        launch.return_value.stdin.write.assert_called_once_with(b"\n")
        launch.reset_mock()
        write.side_effect = OSError("group unavailable")
        with self.assertRaises(OSError):
            trial.start(step)
        launch.return_value.stdin.write.assert_not_called()
        launch.return_value.kill.assert_called_once()
