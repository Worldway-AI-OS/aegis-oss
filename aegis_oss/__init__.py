"""Standalone, deterministic policy checks for trusted AI tool gateways."""
from .policy import Decision, evaluate, argument_digest

__all__ = ['Decision', 'evaluate', 'argument_digest']
__version__ = '0.1.0'
