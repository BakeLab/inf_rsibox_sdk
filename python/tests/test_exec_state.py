"""Regression coverage for the public 1.3 execution-state API."""

import json

import pytest

from rsibox import ExecState, SandboxNetworkMode
from rsibox.wire import ExecState as WireExecState
from rsibox.wire import SandboxNetworkMode as WireSandboxNetworkMode


def test_original_import_paths_share_the_same_types() -> None:
    assert WireExecState is ExecState
    assert WireSandboxNetworkMode is SandboxNetworkMode


@pytest.mark.parametrize(
    ("value", "terminal"),
    [("pending", False), ("done", True), ("failed", True), ("cancelled", True)],
)
def test_wire_values_and_terminal_property(value: str, terminal: bool) -> None:
    state = ExecState(value)
    assert state == value
    assert state.terminal is terminal
    assert json.dumps(state) == json.dumps(value)


@pytest.mark.parametrize("value", ["running", "succeeded", "timed_out"])
def test_non_protocol_states_are_not_members(value: str) -> None:
    with pytest.raises(ValueError):
        ExecState(value)
