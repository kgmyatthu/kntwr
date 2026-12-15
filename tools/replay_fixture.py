"""Inspect ABCE replay counts and create serialized-count test fixtures.

Counts are serialized setup values, NOT certified live soldiers or replay validity.
The existing external twtools/esf.py parser is supplied explicitly; it is not copied.
"""

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

FIXTURE_NOTE = (
    "Serialized setup count fixture only, not live soldier-count certification. "
    "Derived solely from the supplied source replay; replay compatibility, simulation "
    "determinism, mod limits and performance are unverified. Never overwrite or "
    "install over the source replay. Unit tests use separately labeled synthetic ESF data."
)

# Observed Borodino ABCE schema: only direct children 4 and 5 are counts.
UNIT_SCHEMA = (
    ("LAND_UNIT_RECORD::STATS", 3), ("UNIT_CAPABILITIES", 2), 14,
    ("COMMANDER_DETAILS", 4), 8, 8, 1, 12, 10, 10, 8, 8, 14, 14, 6, 1,
)


def unit_records(node, esf):
    """Depth-first original record/array order; never confuse nested stats counts."""
    if isinstance(node, esf.Record):
        if node.name == "BATTLE_SETUP_UNIT":
            schema = tuple(
                (child.name, child.version) if isinstance(child, esf.Record)
                else child[0] if isinstance(child, tuple) and len(child) == 2
                else None
                for child in node.children
            )
            if node.version != 3 or schema != UNIT_SCHEMA:
                raise ValueError("unsupported BATTLE_SETUP_UNIT schema")
            yield node
        for child in node.children:
            yield from unit_records(child, esf)
    elif isinstance(node, esf.RecordArray):
        if node.name == "BATTLE_SETUP_UNIT":
            raise ValueError("unsupported BATTLE_SETUP_UNIT array schema")
        for item in node.items:
            for child in item:
                yield from unit_records(child, esf)


def _read_setup(data, esf):
    document = esf.load(data)
    if esf.dump(document) != data:
        raise ValueError("input byte-for-byte roundtrip failed; refusing to edit")
    units = list(unit_records(document.root, esf))
    counts = [unit.children[4][1] for unit in units]
    second = [unit.children[5][1] for unit in units]
    if counts != second:
        raise ValueError("unequal first and second count fields")
    return document, units, counts


def inspect_bytes(data, esf, source_count=800):
    if type(source_count) is not int or not 1 <= source_count <= 0xFFFFFFFF:
        raise ValueError("source-count must be a positive uint32")
    _, units, counts = _read_setup(data, esf)
    selected = [i for i, count in enumerate(counts) if count == source_count]
    if not selected:
        raise ValueError("no selected BATTLE_SETUP_UNIT records")
    return {
        "original_record_count": len(units),
        "counts": counts,
        "serialized_total": sum(counts),
        "second_count_total": sum(counts),
        "selected_indices": selected,
        "selected_count": len(selected),
        "fixed_total": sum(count for count in counts if count != source_count),
        "input_roundtrip_exact": True,
    }


def scale_bytes(data, esf, target_total, source_count):
    """Scale selected direct count pairs; reverse-edit proves byte preservation."""
    report = inspect_bytes(data, esf, source_count)
    minimum = report["fixed_total"] + report["selected_count"]
    maximum = report["fixed_total"] + report["selected_count"] * 0xFFFFFFFF
    if type(target_total) is not int or not minimum <= target_total <= maximum:
        raise ValueError("target-total cannot yield positive uint32 selected counts")
    quotient, remainder = divmod(target_total - report["fixed_total"], report["selected_count"])
    document = esf.load(data)
    units = list(unit_records(document.root, esf))
    expected = report["counts"].copy()
    for rank, index in enumerate(report["selected_indices"]):
        count = quotient + (rank < remainder)
        units[index].children[4:6] = [(8, count), (8, count)]
        expected[index] = count
    output = esf.dump(document)
    reread = esf.load(output)
    checked = list(unit_records(reread.root, esf))
    first = [u.children[4][1] for u in checked]
    second = [u.children[5][1] for u in checked]
    if first != expected or second != expected or sum(first) != target_total:
        raise ValueError("output count verification failed")
    if esf.dump(reread) != output or len(output) != len(data):
        raise ValueError("output byte-for-byte roundtrip failed")
    for index in report["selected_indices"]:
        checked[index].children[4:6] = [(8, source_count), (8, source_count)]
    if esf.dump(reread) != data:
        raise ValueError("unrelated bytes changed")
    selected_counts = [first[i] for i in report["selected_indices"]]
    report.update(
        source_count=source_count, target_total=target_total,
        output_counts=first, output_serialized_total=sum(first),
        output_second_count_total=sum(second), quotient=quotient, remainder=remainder,
        selected_min=min(selected_counts), selected_max=max(selected_counts),
        output_min=min(first), output_max=max(first), other_bytes_preserved=True,
    )
    return output, report


# Only this source has been audited for queue references, repeated CPU donor
# payloads, deployment defaults and roster classes. Never infer these by prefix.
_FRONTEIR_SHA256 = "fccefc7cd431602b4af78e99c1e26db4221585e19a2635a0b1678b3e40098d6e"
_FRONTEIR_CLASSES = {
    "infantry_line": (
        "Inf_Line_British_Foot", "Inf_Line_British_Highland_Foot", "Inf_Line_British_KGL_Foot",
        "Inf_Line_French_Fusiliers", "Inf_Line_Polish_Legion", "Inf_Line_Swiss_Foot",
    ),
    "infantry_grenadiers": (
        "Inf_Elite_French_Old_Guard", "Inf_Elite_Italian_Velite_Grenadiers", "Inf_Gren_French_Grenadiers",
    ),
    "infantry_elite": (
        "Inf_Elite_British_Foot_Guards", "Inf_Elite_French_Young_Guard", "Inf_Line_French_Middle_Guard",
    ),
}


def _army_lists(document):
    info = document.root.child("BATTLE_REPLAY").child("BATTLE_SETUP").child("BATTLE_SETUP_INFO")
    return [army.child("UNIT_LIST") for alliance, in info.child("ALLIANCES").items
            for army, in alliance.child("ARMY_LIST").items]


def _expand_fronteir(data, esf):
    document, units, counts = _read_setup(data, esf)
    armies = _army_lists(document)
    sizes = [len(a.items) for a in armies]
    if sizes != [60, 20, 60, 20] or len(units) != sum(sizes):
        raise ValueError("unexpected Fronteir army layout")
    last = armies[-1]
    donor = last.items[9][0]
    if donor.children[2] != (14, "Inf_Line_British_Foot") or any(
            item != [donor] for item in last.items[9:13]):
        raise ValueError("expected four identical same-army British Foot donors")

    eligible = {key for keys in _FRONTEIR_CLASSES.values() for key in keys}
    selected = [i for i, u in enumerate(units) if u.children[2][1] in eligible]
    if not selected or any(counts[i] != 407 for i in selected):
        raise ValueError("unexpected Fronteir eligible unit counts")
    fixed = sum(counts) - sum(counts[i] for i in selected)
    # Keep additions distinguishable in a census without changing any original slot.
    added = 60 - len(last.items)
    base, remainder = divmod(120000 - fixed - added * 770, len(selected))
    if base < 750 or base + bool(remainder) > 790:
        raise ValueError("120000 cannot fit eligible units within 750–790")
    expected = counts.copy()
    for rank, i in enumerate(selected):
        expected[i] = base + (rank < remainder)
        units[i].children[4:6] = [(8, expected[i])] * 2
    extra = esf.Record(donor.name, donor.version, donor.children.copy())
    extra.children[4:6] = [(8, 770)] * 2
    last.items.extend([extra] for _ in range(added))
    expected.extend([770] * added)

    output = esf.dump(document)
    reread, checked, actual = _read_setup(output, esf)
    if actual != expected or sum(actual) != 120000:
        raise ValueError("Fronteir output count verification failed")
    summary = []
    start = 0
    for i, (army, size) in enumerate(zip(_army_lists(reread), sizes)):
        end = start + len(army.items)
        by_key = Counter((u.children[2][1], u.children[4][1]) for u, in army.items)
        summary.append({
            "alliance": i // 2, "army": i % 2,
            "original_indices": [start, start + size - 1],
            "added_indices": list(range(start + size, end)),
            "serialized_total": sum(actual[start:end]),
            "roster": [{"key": key, "men": men, "units": n} for (key, men), n in by_key.items()],
        })
        start = end

    # Undo only the allowed edits on a fresh parse, including every added subtree.
    for i in selected:
        checked[i].children[4:6] = [(8, counts[i])] * 2
    restored = _army_lists(reread)[-1]
    for unit, in restored.items[sizes[-1]:]:
        unit.children[4:6] = [(8, 407)] * 2
        if unit != restored.items[9][0]:
            raise ValueError("added unit differs from the original donor")
    del restored.items[sizes[-1]:]
    if esf.dump(reread) != data:
        raise ValueError("unrelated Fronteir bytes changed")
    return output, {
        "target_total": 120000, "original_record_count": len(counts), "counts": counts,
        "serialized_total": sum(counts), "fixed_total": fixed, "input_roundtrip_exact": True,
        "selected_keys_by_NER_Main_class": {k: list(v) for k, v in _FRONTEIR_CLASSES.items()},
        "NER_Main_units_table_sha256": "392bdae147755220e0e6247ab797ae57edd4ed6e3bb0a55cd3f3b8800f608494",
        "index_convention": "Zero-based global setup order; original ranges inclusive.",
        "original_selected_indices": selected, "donor_index": len(counts) - sizes[-1] + 9,
        "added_count": added, "added_men_per_unit": 770, "armies": summary,
        "alliance_totals": [sum(a["serialized_total"] for a in pair) for pair in (summary[:2], summary[2:])],
        "output_counts": actual, "output_serialized_total": sum(actual), "output_second_count_total": sum(actual),
        "selected_min": min(770, base), "selected_max": max(770, base + bool(remainder)),
        "other_bytes_preserved": True,
        "battle_results": "Unchanged historical results are stale; not population or workload evidence.",
        "command_evidence": "Unmodified queues: 191 selection vectors reference actors 1–60 only; "
                            "no recorded selections for CPU armies or added units.",
        "acceptance": "Unverified: loader, live population, deployment, AI orders and activity. "
                      "Track the 40 added CPU 3 units separately; do not assume they fight.",
    }


def _audited_fronteir(data, esf):
    if hashlib.sha256(data).hexdigest() != _FRONTEIR_SHA256:
        raise ValueError("expected the audited original fronteir_numbers.replay SHA-256")
    return _expand_fronteir(data, esf)


def load_esf(path):
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("--esf-module must be an absolute parser path")
    spec = importlib.util.spec_from_file_location("replay_fixture_external_esf", path)
    if spec is None or spec.loader is None:
        raise ValueError("cannot load ESF module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    previous = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True  # Inspection must not write parser __pycache__.
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


def create_fixture(source, output, esf, target_total, source_count):
    return _create_fixture(source, output, esf, scale_bytes, target_total, source_count)


def _create_fixture(source, output, esf, transform, *args):
    """Exclusive-create both files; reread the fixture before recording success."""
    source, output = Path(source), Path(output)
    manifest = Path(str(output) + ".manifest.json")
    for path in (output, manifest):
        if path.exists() or path.is_symlink():
            raise ValueError(f"output already exists: {path}")
    data = source.read_bytes()
    scaled, report = transform(data, esf, *args)
    created = []
    try:
        with output.open("xb") as stream:
            created.append(output)
            stream.write(scaled)
        reread = output.read_bytes()
        if reread != scaled:
            raise ValueError("disk reread bytes differ from verified output")
        units = list(unit_records(esf.load(reread).root, esf))
        if any([u.children[field][1] for u in units] != report["output_counts"]
               for field in (4, 5)):
            raise ValueError("disk reread counts differ from verified output")
        if source.read_bytes() != data:
            raise ValueError("source changed during fixture creation")
        report.update(
            source=str(source.resolve()), output=str(output.resolve()),
            source_sha256=hashlib.sha256(data).hexdigest(),
            output_sha256=hashlib.sha256(reread).hexdigest(),
            disk_reread_verified=True, fixture_note=FIXTURE_NOTE,
        )
        with manifest.open("x", encoding="utf-8", newline="\n") as stream:
            created.append(manifest)
            stream.write(json.dumps(report, indent=2) + "\n")
        if json.loads(manifest.read_text(encoding="utf-8")) != report:
            raise ValueError("manifest reread differs from verified report")
    except Exception:
        for path in reversed(created):
            path.unlink()
        raise
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect", help="Read-only count/schema/roundtrip report")
    create = commands.add_parser("create", help="Create a separate serialized-count fixture and manifest")
    fronteir = commands.add_parser("create-fronteir-120k", help="Expand the audited Fronteir CPU roster")
    for command in (inspect, create, fronteir):
        command.add_argument("source", type=Path)
        command.add_argument("--esf-module", required=True, type=Path)
    for command in (inspect, create):
        command.add_argument("--source-count", type=int, required=command is create, default=800)
    create.add_argument("--target-total", required=True, type=int)
    for command in (create, fronteir):
        command.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        esf = load_esf(args.esf_module)
        if args.command == "create":
            report = create_fixture(args.source, args.output, esf, args.target_total, args.source_count)
        elif args.command == "create-fronteir-120k":
            report = _create_fixture(args.source, args.output, esf, _audited_fronteir)
        else:
            data = args.source.read_bytes()
            report = inspect_bytes(data, esf, args.source_count)
            report.update(source=str(args.source.resolve()), source_sha256=hashlib.sha256(data).hexdigest(),
                          fixture_note=FIXTURE_NOTE)
    except (ValueError, OSError, struct.error, IndexError, KeyError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
