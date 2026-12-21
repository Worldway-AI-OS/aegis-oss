"""Pure authorization evaluator. No network, execution, persistence or authentication."""
from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any

_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', re.ASCII)

@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def _id(value: Any) -> bool:
    return type(value) is str and _ID.fullmatch(value) is not None


def _keys(value: Any, required: set[str], optional: set[str] = frozenset()) -> bool:
    return type(value) is dict and required <= value.keys() <= required | optional


_MAX_ARGUMENT_BYTES = 65536


def _bounded_json_size(value: Any, budget: int, depth: int = 0) -> int:
    """Count canonical ASCII JSON bytes, stopping before budget exhaustion."""
    if depth > 32 or budget < 0:
        raise ValueError('invalid or oversized arguments')

    def fit(size: int) -> int:
        if size > budget:
            raise ValueError('arguments exceed 64 KiB')
        return size

    kind = type(value)
    if value is None:
        return fit(4)
    if kind is bool:
        return fit(4 if value else 5)
    if kind is int:
        # Conservative bound before converting potentially enormous integers.
        if value.bit_length() > 4 * budget:
            raise ValueError('integer exceeds argument budget')
        return fit(len(str(value)))
    if kind is str:
        if len(value) + 2 > budget:
            raise ValueError('string exceeds argument budget')
        size = 2
        for char in value:
            code = ord(char)
            if 0xD800 <= code <= 0xDFFF:
                raise ValueError('surrogate code points are not supported')
            if char in ('"', '\\') or code in (8, 9, 10, 12, 13):
                size += 2
            elif code < 32 or 127 <= code <= 65535:
                size += 6
            elif code > 65535:
                size += 12
            else:
                size += 1
            fit(size)
        return size
    if kind in (list, dict):
        size = fit(2)
        if len(value) > budget:
            raise ValueError('container exceeds argument budget')
        entries = value.items() if kind is dict else enumerate(value)
        for index, (key, item) in enumerate(entries):
            if index:
                size = fit(size + 1)
            if kind is dict:
                if type(key) is not str:
                    raise ValueError('JSON object keys must be strings')
                size = fit(size + _bounded_json_size(key, budget - size, depth + 1) + 1)
            size = fit(size + _bounded_json_size(item, budget - size, depth + 1))
        return size
    raise ValueError('unsupported JSON value')


def argument_digest(arguments: dict) -> str:
    """Digest exact canonical arguments; not a signature or credential."""
    if type(arguments) is not dict:
        raise ValueError('arguments must be a bounded JSON object without floats')
    _bounded_json_size(arguments, _MAX_ARGUMENT_BYTES)
    encoded = json.dumps(arguments, sort_keys=True, separators=(',', ':'),
                         ensure_ascii=True, allow_nan=False).encode('ascii')
    if len(encoded) > _MAX_ARGUMENT_BYTES:
        raise ValueError('arguments exceed 64 KiB')
    return hashlib.sha256(encoded).hexdigest()


def evaluate(policy: dict, context: dict, request: dict, *, now: int,
             approval: dict | None = None) -> Decision:
    """Evaluate trusted policy/context/time and optional host-verified approval.

    Request is untrusted. Host MUST authenticate actor, resolve resource tenant,
    verify and consume approvals, and execute exactly the checked arguments.
    This function is not an execution gateway or replay protection mechanism.
    """
    deny = lambda reason: Decision(False, reason)
    try:
        if type(now) is not int or now < 0:
            return deny('invalid_time')
        if not _keys(policy, {'tools'} ) or type(policy['tools']) is not dict:
            return deny('invalid_policy')
        for name, rule in policy['tools'].items():
            if (not _id(name) or not _keys(rule, {'action', 'roles'})
                or rule['action'] not in ('read', 'write')
                or type(rule['roles']) is not list or not rule['roles']
                or not all(_id(r) for r in rule['roles'])):
                return deny('invalid_policy')
        if (not _keys(context, {'actor', 'tenant', 'resource_tenant', 'roles'})
            or not all(_id(context[k]) for k in ('actor', 'tenant', 'resource_tenant'))
            or type(context['roles']) is not list
            or not all(_id(r) for r in context['roles'])):
            return deny('invalid_context')
        if (not _keys(request, {'id', 'tool', 'arguments'})
            or not _id(request['id']) or not _id(request['tool'])):
            return deny('invalid_request')
        digest = argument_digest(request['arguments'])
        if context['tenant'] != context['resource_tenant']:
            return deny('tenant_mismatch')
        rule = policy['tools'].get(request['tool'])
        if rule is None:
            return deny('tool_not_allowed')
        if not set(context['roles']).intersection(rule['roles']):
            return deny('role_not_allowed')
        if rule['action'] == 'read':
            return Decision(True, 'read_allowed')
        expected = {'actor': context['actor'], 'tenant': context['tenant'],
                    'request_id': request['id'], 'tool': request['tool'],
                    'arguments_sha256': digest}
        if not _keys(approval, set(expected) | {'issued_at', 'expires_at'}):
            return deny('approval_required')
        if any(type(approval[k]) is not str or approval[k] != v for k, v in expected.items()):
            return deny('approval_binding_mismatch')
        issued, expires = approval['issued_at'], approval['expires_at']
        if (type(issued) is not int or type(expires) is not int or issued < 0
            or not issued <= now < expires or expires - issued > 300):
            return deny('approval_time_invalid')
        return Decision(True, 'write_approval_valid')
    except (ValueError, TypeError, OverflowError, RecursionError):
        return deny('invalid_input')
