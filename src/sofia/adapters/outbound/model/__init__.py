"""Experimental model integration. No live startup or execution wiring."""
from .contracts import Backend, BackendReply, ModelProfile, Pricing, Template
from .openai import OpenAIBackend, OpenAITransport, EnvironmentKey
from .provider import ControlledModelProvider
