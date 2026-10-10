import pytest

from core.enums import PipelineState
from orchestrator.pipeline_manager import IllegalTransitionError, PipelineManager


def test_full_legal_happy_path():
    pm = PipelineManager()
    path = [
        PipelineState.VALIDATING, PipelineState.EXTRACTING, PipelineState.DISCOVERING,
        PipelineState.CLASSIFYING, PipelineState.ANALYZING, PipelineState.CORRELATING,
        PipelineState.REPORTING, PipelineState.VALIDATING_REPORT, PipelineState.COMPLETED,
    ]
    for state in path:
        pm.transition(state)
    assert pm.state == PipelineState.COMPLETED
    assert pm.is_terminal()


def test_cannot_skip_a_stage():
    pm = PipelineManager()
    pm.transition(PipelineState.VALIDATING)
    with pytest.raises(IllegalTransitionError):
        pm.transition(PipelineState.CLASSIFYING)  # skips EXTRACTING, DISCOVERING


def test_cannot_go_backwards():
    pm = PipelineManager()
    pm.transition(PipelineState.VALIDATING)
    pm.transition(PipelineState.EXTRACTING)
    with pytest.raises(IllegalTransitionError):
        pm.transition(PipelineState.VALIDATING)


def test_any_stage_can_transition_to_failed():
    pm = PipelineManager()
    pm.transition(PipelineState.VALIDATING)
    pm.transition(PipelineState.EXTRACTING)
    pm.transition(PipelineState.FAILED)
    assert pm.state == PipelineState.FAILED
    assert pm.is_terminal()


def test_terminal_states_reject_all_further_transitions():
    pm = PipelineManager()
    pm.transition(PipelineState.VALIDATING)
    pm.transition(PipelineState.FAILED)
    with pytest.raises(IllegalTransitionError):
        pm.transition(PipelineState.EXTRACTING)


def test_cancel_allowed_from_created():
    pm = PipelineManager()
    pm.transition(PipelineState.CANCELLED)
    assert pm.state == PipelineState.CANCELLED
    assert pm.is_terminal()


def test_history_tracks_full_path():
    pm = PipelineManager()
    pm.transition(PipelineState.VALIDATING)
    pm.transition(PipelineState.FAILED)
    assert pm.history == [PipelineState.CREATED, PipelineState.VALIDATING, PipelineState.FAILED]
