"""Pure DTO contracts and architecture dependency checks."""
import ast
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID
import pytest
from sofia.application.dto import Scope, AuditEvent, AuthorizedAction, StopReport, ModelReply
from sofia.domain import *
from sofia.domain.errors import InvariantViolation
from sofia.application.services.tasks import check_plan_size
from sofia.domain.errors import InvalidPlan

S=Scope(ActorId(UUID(int=1)),ProjectId(UUID(int=2)))
T=TaskId(UUID(int=3)); D=Digest.of(b'x')
A=Action(ActionId(UUID(int=4)),T,S.project,ActionKind.TEST,ProfilePayload('test',D))
P=Plan(T,S.project,1,(A,)); L=ResourceLimits(1,1,1)
NOW=datetime(2026,12,13,tzinfo=timezone.utc)

@pytest.mark.parametrize('bad',[None,'actor',UUID(int=1)])
def test_scope_requires_typed_identity(bad):
    with pytest.raises(InvariantViolation): Scope(bad,S.project)

@pytest.mark.parametrize('kwargs',[{'revision':-1},{'kind':'raw secret text'},{'at':datetime(2026,1,1)},{'action':'bad'},{'evidence':'bad'}])
def test_audit_contract(kwargs):
    args=dict(scope=S,task=T,revision=1,kind='created',at=NOW)
    with pytest.raises(InvariantViolation): AuditEvent(**(args|kwargs))

@pytest.mark.parametrize('args',[(True,None),(False,'bad'),(1,D),(True,D,'bad')])
def test_stop_contract(args):
    with pytest.raises(InvariantViolation): StopReport(*args)

@pytest.mark.parametrize('plan,usage',[(None,1),(P,-1),(P,True)])
def test_model_reply_contract(plan,usage):
    with pytest.raises(InvariantViolation): ModelReply(plan,usage)

@pytest.mark.parametrize('scope,policy,evidence,limits,approval',[(Scope(S.actor,ProjectId(UUID(int=99))),PolicyVersion(1),D,L,None),(S,1,D,L,None),(S,PolicyVersion(1),'bad',L,None),(S,PolicyVersion(1),D,None,None),(S,PolicyVersion(1),D,L,'bad')])
def test_authorization_contract(scope,policy,evidence,limits,approval):
    with pytest.raises(InvariantViolation): AuthorizedAction(scope,A,policy,evidence,limits,approval)

def test_valid_dtos():
    assert StopReport(True,D).stopped
    assert ModelReply(P,0).plan==P
    assert AuthorizedAction(S,A,PolicyVersion(1),D,L).action==A
    assert AuditEvent(S,T,0,'created',NOW).at==NOW
    with pytest.raises(InvalidPlan): check_plan_size(None)

def test_core_import_direction():
    root=Path(__file__).resolve().parents[2]/'src'/'sofia'
    for layer, forbidden in [('domain',{'application','adapters','bootstrap','infrastructure'}),('application',{'adapters','bootstrap','infrastructure'})]:
        for path in (root/layer).rglob('*.py'):
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node,ast.Import):
                    for alias in node.names:
                        assert not any(alias.name.startswith('sofia.'+name) for name in forbidden)
                if isinstance(node,ast.ImportFrom):
                    mod=node.module or ''
                    assert not any(mod.startswith('sofia.'+name) for name in forbidden)
                    assert not (node.level and mod.split('.')[0] in forbidden)
