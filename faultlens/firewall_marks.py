"""Bounded nftables mark expressions and ordered marking-chain evaluation."""

MAX_MARK = 0xffffffff


def mark_number(value):
    if isinstance(value, str) and len(value) <= 10:
        try:
            value = int(value, 16 if value.lower().startswith('0x') else 10)
        except ValueError:
            return None
    return value if type(value) is int and 0 <= value <= MAX_MARK else None


def mark_target(expression):
    if expression == {'meta': {'key': 'mark'}}:
        return 0
    if expression == {'ct': {'key': 'mark'}}:
        return 1
    return None


def mark_value(expression, marks):
    slot = mark_target(expression)
    if slot is not None:
        return marks[slot]
    if isinstance(expression, dict) and len(expression) == 1:
        op, operands = next(iter(expression.items()))
        if op in ('&', '|', '^') and isinstance(operands, list) and len(operands) == 2:
            left, right = (mark_value(value, marks) for value in operands)
            if left is not None and right is not None:
                return {'&': left & right, '|': left | right, '^': left ^ right}[op]
            if op == '&' and 0 in (left, right):
                return 0
            if op == '|' and MAX_MARK in (left, right):
                return MAX_MARK
    return mark_number(expression)


def mark_expression(expression):
    if not isinstance(expression, dict):
        return False
    if mark_target(expression) is not None:
        return True
    return bool({'&', '|', '^'} & expression.keys()) and any(
        mark_expression(item) for parts in expression.values() if isinstance(parts, list) for item in parts)


def run_mark_chains(chains, rules, bases, marks, predicate, visit, hook):
    """Track two marks through statically interpretable filter and route chains."""
    notes = set()

    def walk(key, values, active):
        if key in active or len(active) >= 24 or key not in chains:
            return (None, None), 'Unknown'
        for _, rule in rules.get(key, ()):
            if not visit():
                return (None, None), 'Unknown'
            expressions = rule['original']['expr']
            seen_write = False
            for expression in expressions:
                seen_write |= 'mangle' in expression
                if seen_write and ('match' in expression or 'limit' in expression or 'quota' in expression):
                    return (None, None), 'Unknown'
            matched, _ = predicate(rule, values)
            if matched is False:
                continue
            before = values
            acted = False
            for expression in expressions:
                kind, body = next(iter(expression.items()))
                if kind == 'match':
                    if acted:
                        return (None, None), 'Unknown'
                elif kind in ('counter', 'comment', 'log'):
                    continue
                elif kind in ('limit', 'quota') and not acted:
                    matched = None
                elif kind == 'mangle' and isinstance(body, dict) and (slot := mark_target(body.get('key'))) is not None:
                    updated = list(values)
                    updated[slot] = mark_value(body.get('value'), values)
                    values = tuple(updated)
                    acted = True
                    if values[slot] is None:
                        notes.add('A mark assignment uses an unresolved value.')
                elif kind in ('accept', 'drop', 'reject', 'return', 'jump', 'goto'):
                    if kind in ('jump', 'goto'):
                        if not isinstance(body, dict) or not isinstance(body.get('target'), str):
                            return (None, None), 'Unknown'
                        values, outcome = walk((*key[:2], body['target']), values, active | {key})
                        if kind == 'goto' or outcome != 'return':
                            return (values, outcome) if matched is True else ((None, None), 'Unknown')
                    else:
                        return (values, kind) if matched is True else ((None, None), 'Unknown')
                    acted = True
                else:
                    return (None, None), 'Unknown'
            if matched is None:
                if before != values:
                    notes.add('A mark assignment may match this packet.')
                values = tuple(old if old == new else None for old, new in zip(before, values))
        return values, 'return'

    for key in bases:
        marks, outcome = walk(key, marks, set())
        if outcome == 'return':
            outcome = chains[key]['policy'] or 'accept'
        if outcome in ('drop', 'reject'):
            return marks, 'Blocked', f'A {hook.upper()} chain blocks the packet.'
        if outcome != 'accept':
            return (None, None), 'Unknown', f'{hook.upper()} mark or filter control flow is unresolved.'
    return marks, 'Evaluated', ' '.join(sorted(notes))
