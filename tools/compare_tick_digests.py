"""Locate the first divergent simulation boundary in two --tick-digest sidecars."""
import argparse
import csv
from collections import Counter
from itertools import zip_longest
from pathlib import Path


QUEUES = ('contacts', 'pending', 'published')
FIELDS = ('poses', 'state', 'targets', 'commands', 'rng', 'predicate', 'orders', 'avoidance', *QUEUES)
UNIT_FIELDS = ('+da4', '+da8', '+d9e', '+194', 'orders', 'avoidance')


def rows(path):
    with path.open(newline='', encoding='ascii') as stream:
        reader = csv.reader(stream)
        header = next(reader, None)
        if header not in (['tick', 'site', *FIELDS[:n]] for n in (5, 8, len(FIELDS))):
            raise ValueError(f'{path}: not a tick digest')
        seen = {}
        draws = {}
        units, idle, orders = {}, Counter(), Counter()
        installs, routes, decisions = Counter(), Counter(), []
        queues = {}
        remaining = 0
        previous = None
        for row in reader:
            if remaining:
                if len(row) != 7 or row[:3] != ['entry', str(unit), kind]:
                    raise ValueError(f'{path}:{reader.line_num}: missing {kind} entry for unit {unit}')
                queues[unit, kind].append(tuple(map(int, row[3:])))
                remaining -= 1
                continue
            if row and row[0] == 'queue' and len(row) == 4 and row[2] in QUEUES:
                unit, kind, remaining = int(row[1]), row[2], int(row[3])
                if remaining < 0:
                    raise ValueError(f'{path}:{reader.line_num}: negative queue length')
                queues[unit, kind] = []
                continue
            if row and row[0] == 'draw' and len(row) == 6:
                _, role, va, caller, seed, count = row
                key = seed, role, va, caller
                draws[key] = draws.get(key, 0) + int(count)
                continue
            if row and row[0] == 'unit' and len(row) == 8:
                units[int(row[1])] = tuple(row[2:])
                continue
            if row and row[0] == 'idle' and len(row) == 4:
                idle[int(row[1]), row[2]] += int(row[3])
                continue
            if row and row[0] == 'install' and len(row) == 17:
                installs[(int(row[1]), int(row[2]), *row[3:])] += 1
                continue
            if row and row[0] == 'route' and len(row) == 4:
                routes[int(row[1]), row[2]] += int(row[3])
                continue
            if row and row[0] == 'decision' and len(row) >= 5:
                decisions.append(tuple(row[1:]))
                continue
            if row and row[0] == 'order' and len(row) == 7:
                orders[(int(row[1]), int(row[2]), *row[3:])] += 1
                continue
            if len(row) != len(header) or any(len(h) != 16 for h in row[2:]):
                raise ValueError(f'{path}:{reader.line_num}: incomplete or failed digest: {row}')
            tick, site = map(int, row[:2])
            if tick != previous:
                seen.clear()
                previous = tick
            seen[site] = seen.get(site, 0) + 1
            label = f'site {site} #{seen[site]}' if site else 'tick end'
            yield (f'tick {tick}, {label}', tuple(int(h, 16) for h in row[2:]), draws, units.copy(),
                   idle, orders, installs, routes, decisions, queues.copy())
            installs, routes, decisions = Counter(), Counter(), []
            draws, idle, orders = {}, Counter(), Counter()
            if not site:
                seen.clear()
        if draws or idle or orders or installs or routes or decisions or remaining:
            raise ValueError(f'{path}: truncated draw interval')
        if previous is None:
            raise ValueError(f'{path}: no simulation records')


def census(a, b):
    keys = a.keys() | b.keys()
    if not keys:
        print('  No draw rows in this interval')
        return
    print('  seed       role    draw VA   return    left    right')
    for key in sorted(keys):
        seed, role, va, caller = key
        print(f'  {seed:10} {role:7} {va}  {caller} {a.get(key, 0):7} {b.get(key, 0):7}')


def detail(a, b):
    census(a[2], b[2])
    for key in sorted(a[9].keys() | b[9].keys()):
        left, right = a[9].get(key, []), b[9].get(key, [])
        if left == right:
            continue
        unit, kind = key
        mode = 'order only (same multiset)' if Counter(left) == Counter(right) else 'different entries'
        fields = 'target,kind,age,flag' if kind == 'contacts' else 'formation,target,count,age'
        print(f'  unit {unit} {kind}: {mode} ({fields}) {left} vs {right}')
    for side, row, other in (('left', a, b), ('right', b, a)):
        groups = {}
        for key, count in sorted((row[6]-other[6]).items()):
            unit, slot, role, source, parent, up1, up2, up3, old, new, target, target_slot, mode, *_ = key
            group = unit, role, source, parent, up1, up2, up3, old, new, target, mode
            groups.setdefault(group, []).extend([(slot, target_slot)]*count)
        for key, entries in groups.items():
            unit, role, source, parent, up1, up2, up3, old, new, target, mode = key
            slot, target_slot = entries[0]
            target_slot = '*' if target_slot == '4294967295' else target_slot
            print(f'  {side} +{len(entries)} installs: {role} unit {unit} first slot {slot}, '
                  f'{source} <- {parent} (older candidates {up1} {up2} {up3}), '
                  f'{old}->{new} mode {mode}, target {target}:{target_slot}')
        for unit in sorted({k[0] for k in row[7]}):
            print(f'  {side} unit {unit} routes: ' + ' '.join(
                f'{name}={n}' for (u, name), n in sorted(row[7].items()) if u == unit))
    for x, y in zip_longest(a[8], b[8]):
        if x != y:
            print('  decision left: ', ' '.join(x or ('-',)))
            print('  decision right:', ' '.join(y or ('-',)))
    for unit in sorted(a[3].keys() | b[3].keys()):
        left, right = a[3].get(unit, (None,)*6), b[3].get(unit, (None,)*6)
        if left != right:
            changed = [f'{name} {x} vs {y}' for name, x, y in zip(UNIT_FIELDS, left, right) if x != y]
            print(f'  unit {unit}: ' + '; '.join(changed))
    for side, extra in (('left', a[5]-b[5]), ('right', b[5]-a[5])):
        groups = {}
        for (unit, slot, source, before, after, seed), count in sorted(extra.items()):
            groups.setdefault((unit, source, before, after, seed), []).extend([slot]*count)
        for (unit, source, before, after, seed), slots in groups.items():
            print(f'  {side} +{len(slots)} transitions: unit {unit}, {source} {before}->{after} '
                  f'{seed}, first slot {slots[0]}')
    for index, side in ((a, 'left'), (b, 'right')):
        totals = Counter()
        for (_, route), count in index[4].items():
            totals[route] += count
        if totals:
            print(f'  {side} idle: {dict(totals)}')
    for key in sorted(a[4].keys() | b[4].keys()):
        unit, route = key
        if route not in ('worker', 'caller') and a[4][key] != b[4][key]:
            print(f'  unit {unit} idle {route}: {a[4][key]} vs {b[4][key]}')


def compare(left, right):
    for i, (a, b) in enumerate(zip_longest(rows(left), rows(right)), 1):
        if a is None or b is None:
            print(f'Equal prefix through {i-1} records; only {right if a is None else left} has {(a or b)[0]}')
            return 2
        if a[0] != b[0]:
            print(f'First divergent boundary at record {i}: {a[0]} vs {b[0]}')
            detail(a, b)
            return 1
        if len(a[1]) != len(b[1]):
            raise ValueError('incompatible tick digest schemas')
        if a[1] != b[1]:
            print(f'First divergence: {a[0]} (record {i})')
            for field, x, y in zip(FIELDS, a[1], b[1]):
                if x != y:
                    print(f'  {field}: {x:016x} vs {y:016x}')
            detail(a, b)
            return 1
    print(f'Equal: {i} records through {a[0]}')
    return 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('left', type=Path)
    parser.add_argument('right', type=Path)
    args = parser.parse_args()
    try:
        raise SystemExit(compare(args.left, args.right))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
