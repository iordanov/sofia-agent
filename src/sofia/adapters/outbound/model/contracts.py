"""Provider-neutral proposal contract. All pricing is integer micro-USD."""
from dataclasses import dataclass
from typing import Protocol
import json
from sofia.domain import Action, ActionId, ActionKind, PathPayload, ProfilePayload, Plan, ProjectId, PolicyVersion
from sofia.application.errors import ModelError
from sofia.application.security.rules import safe_path


def require(ok):
    if not ok:
        raise ValueError('Invalid model configuration')


def strict_json(raw: bytes):
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ValueError('Duplicate JSON member')
            result[k] = v
        return result
    def reject(_):
        raise ValueError('Non-finite JSON value')
    if type(raw) is not bytes or len(raw) > 1_048_576:
        raise ValueError('Invalid JSON size')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs, parse_constant=reject)


@dataclass(frozen=True, slots=True)
class Pricing:
    # full, undiscounted rate in micro-USD per million tokens
    input_rate: int
    output_rate: int
    max_input_tokens: int
    max_output_tokens: int
    def __post_init__(self):
        require(all(type(x) is int and 0 < x <= 10**12 for x in (self.input_rate, self.output_rate)))
        require(all(type(x) is int and 0 < x <= 10**7 for x in (self.max_input_tokens, self.max_output_tokens)))
    def cost(self, input_tokens, output_tokens):
        require(all(type(x) is int and 0 <= x <= 10**9 for x in (input_tokens, output_tokens)))
        return (input_tokens*self.input_rate + output_tokens*self.output_rate + 999_999)//1_000_000
    @property
    def reservation(self):
        return self.cost(self.max_input_tokens, self.max_output_tokens)


@dataclass(frozen=True, slots=True)
class Template:
    kind: ActionKind
    payload: PathPayload | ProfilePayload
    def __post_init__(self):
        require(type(self.kind) is ActionKind and self.kind not in (ActionKind.MODEL_CONTEXT, ActionKind.GIT_PUSH))
        if self.kind in (ActionKind.READ_FILE, ActionKind.APPLY_PATCH, ActionKind.DELETE):
            require(type(self.payload) is PathPayload and safe_path(self.payload.path))
            require(self.kind is ActionKind.READ_FILE or self.payload.expected_digest is not None)
            require((self.payload.patch_digest is not None) == (self.kind is ActionKind.APPLY_PATCH))
        else:
            require(type(self.payload) is ProfilePayload)


@dataclass(frozen=True, slots=True)
class ModelProfile:
    project: ProjectId
    version: PolicyVersion
    request_profile: str
    templates: tuple[Template, ...]
    pricing: Pricing
    model: str
    max_actions: int = 32
    def __post_init__(self):
        import re
        require(type(self.project) is ProjectId and type(self.version) is PolicyVersion)
        require(type(self.request_profile) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,128}', self.request_profile))
        require(type(self.model) is str and re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', self.model))
        require(type(self.templates) is tuple and 0 < len(self.templates) <= 64 and all(type(t) is Template for t in self.templates))
        require(type(self.pricing) is Pricing and type(self.max_actions) is int and 1 <= self.max_actions <= 256)


@dataclass(frozen=True, slots=True)
class BackendReply:
    proposal: bytes | None  # None: refusal, incomplete, or invalid content; usage still recorded
    input_tokens: int
    output_tokens: int
    def __post_init__(self):
        require(self.proposal is None or type(self.proposal) is bytes)
        require(all(type(x) is int and 0 <= x <= 10**9 for x in (self.input_tokens,self.output_tokens)))


class Backend(Protocol):
    def propose(self, profile: ModelProfile, context: bytes, timeout: int) -> BackendReply: ...


def parse_plan(raw, profile, task, ids):
    """Only a catalog index and backward dependency indices may cross the model boundary."""
    try:
        data = strict_json(raw)
        require(type(data) is dict and set(data) == {'actions'})
        rows = data['actions']
        require(type(rows) is list and 0 < len(rows) <= profile.max_actions)
        actions = []
        for i, row in enumerate(rows):
            require(type(row) is dict and set(row) == {'template','depends_on'})
            index, deps = row['template'], row['depends_on']
            require(type(index) is int and 0 <= index < len(profile.templates))
            require(type(deps) is list and len(deps) <= i and all(type(d) is int and 0 <= d < i for d in deps))
            require(len(set(deps)) == len(deps))
            template = profile.templates[index]
            actions.append(Action(ActionId(ids.new()), task.id, task.project_id, template.kind, template.payload,
                                  tuple(actions[d].id for d in deps)))
        require(len({a.id for a in actions}) == len(actions))
        require(not task.plan or not ({a.id for a in actions} & {a.id for a in task.plan.actions}))
        return Plan(task.id, task.project_id, task.plan.revision+1 if task.plan else 1, tuple(actions))
    except Exception:
        raise ModelError('Invalid structured model proposal') from None
