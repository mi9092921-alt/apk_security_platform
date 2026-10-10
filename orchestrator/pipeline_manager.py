"""
orchestrator.pipeline_manager
================================
§3.1's "قاعدة صارمة: لا يجوز للـ Orchestrator تشغيل مرحلة تعتمد على مرحلة
فاشلة إلا إذا كان لها fallback معلن صراحة" is enforced here at the state
machine level: PipelineManager.transition() only allows moves present in
core.enums.PIPELINE_TRANSITIONS. There's no way for the orchestrator to
"just continue" from a state that has no legal edge forward — the illegal
transition raises instead of silently proceeding.
"""

from __future__ import annotations

from core.enums import PIPELINE_TRANSITIONS, PipelineState


class IllegalTransitionError(ValueError):
    pass


class PipelineManager:
    def __init__(self):
        self.state = PipelineState.CREATED
        self.history: list[PipelineState] = [PipelineState.CREATED]

    def transition(self, to: PipelineState) -> PipelineState:
        allowed = PIPELINE_TRANSITIONS.get(self.state, set())
        if to not in allowed:
            raise IllegalTransitionError(
                f"illegal transition {self.state.value} -> {to.value}; "
                f"allowed from {self.state.value}: {sorted(s.value for s in allowed)}"
            )
        self.state = to
        self.history.append(to)
        return self.state

    def is_terminal(self) -> bool:
        return not PIPELINE_TRANSITIONS.get(self.state, set())
