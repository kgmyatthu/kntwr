"""Synthetic ABCE fixtures only; no game/replay fixtures are bundled.

Run: python -B -m unittest discover -s tests -p test_replay_fixture.py -v
Set REPLAY_ESF_MODULE to an absolute existing twtools/esf.py if needed.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
PARSER = Path(os.environ.get("REPLAY_ESF_MODULE", str(REPO.parents[1] / "etw_map_port/twtools/esf.py")))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class ReplayFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not PARSER.is_file():
            raise unittest.SkipTest("Set REPLAY_ESF_MODULE to the existing ABCE parser")
        cls.esf = load_module("test_fixture_esf", PARSER)

    def tool(self):
        path = REPO / "tools/replay_fixture.py"
        self.assertTrue(path.is_file(), "Replay inspection tool is not implemented")
        return load_module("test_replay_fixture_tool", path)

    def unit(self, count):
        e = self.esf
        return e.Record("BATTLE_SETUP_UNIT", 3, [
            e.Record("LAND_UNIT_RECORD::STATS", 3, [(8, 800), (0x48, b"\x00\xff\x01\x80")]),
            e.Record("UNIT_CAPABILITIES", 2, [(8, 123)]),
            (14, "synthetic_unit"),
            e.Record("COMMANDER_DETAILS", 4, [(14, "synthetic commander")]),
            (8, count), (8, count), (1, False), (12, (0.0, -0.0)),
            (10, 1.5), (10, 2.5), (8, 800), (8, 17),
            (14, "unrelated"), (14, ""), (6, 9), (1, True),
        ])

    def fixture(self, counts=(800, 32, 800, 800)):
        e = self.esf
        return e.EsfFile(123, e.Record("root", children=[
            (0x48, b"\xff\x00\x80\x7f"),
            e.RecordArray("UNIT_LIST", items=[[self.unit(c)] for c in counts]),
            e.Record("UNRELATED", children=[(8, 800), (14, "synthetic only")]),
        ]), ["UNRELATED", "UNIT_LIST", "root", "BATTLE_SETUP_UNIT",
             "COMMANDER_DETAILS", "UNIT_CAPABILITIES", "LAND_UNIT_RECORD::STATS"])

    def test_inspect_reads_direct_counts_in_original_array_order(self):
        data = self.esf.dump(self.fixture())
        report = self.tool().inspect_bytes(data, self.esf, source_count=800)
        self.assertEqual(report["original_record_count"], 4)
        self.assertEqual(report["counts"], [800, 32, 800, 800])
        self.assertEqual(report["serialized_total"], 2432)
        self.assertEqual(report["second_count_total"], 2432)
        self.assertEqual(report["selected_indices"], [0, 2, 3])
        self.assertEqual(report["selected_count"], 3)
        self.assertEqual(report["fixed_total"], 32)
        self.assertTrue(report["input_roundtrip_exact"])

    def test_inspect_refuses_unsupported_unit_schema(self):
        tool = self.tool()
        for change in ("version", "count_type", "missing", "extra", "nested_version", "array_unit"):
            with self.subTest(change=change):
                document = self.fixture()
                unit = document.root.children[1].items[0][0]
                if change == "version":
                    unit.version = 4
                elif change == "count_type":
                    unit.children[4] = (4, 800)
                elif change == "missing":
                    unit.children.pop()
                elif change == "extra":
                    unit.children.append((8, 999))
                elif change == "nested_version":
                    unit.children[0].version = 4
                else:
                    document.root.children[1].items[0][0] = self.esf.RecordArray(
                        "BATTLE_SETUP_UNIT", 3, [unit.children])
                with self.assertRaisesRegex(ValueError, "unsupported.*schema"):
                    tool.inspect_bytes(self.esf.dump(document), self.esf)

    def test_inspect_refuses_lossy_roundtrip(self):
        data = bytearray(self.esf.dump(self.fixture()))
        data[4] = 1  # External parser normalizes the reserved header word.
        with self.assertRaisesRegex(ValueError, "roundtrip"):
            self.tool().inspect_bytes(bytes(data), self.esf)

    def test_inspect_refuses_unsafe_count_selection(self):
        tool = self.tool()
        for change, message in (("unequal", "unequal"), ("none", "no selected"),
                                ("empty", "no selected"), ("zero", "source-count"),
                                ("overflow", "source-count")):
            with self.subTest(change=change):
                document = self.fixture((32,) if change == "none" else () if change == "empty" else (800, 32))
                source_count = 0 if change == "zero" else 2**32 if change == "overflow" else 800
                if change == "unequal":
                    # Even a non-selected unit with unequal counts must be rejected.
                    document.root.children[1].items[1][0].children[5] = (8, 31)
                with self.assertRaisesRegex(ValueError, message):
                    tool.inspect_bytes(self.esf.dump(document), self.esf, source_count)

    def test_scale_distributes_remainder_preserving_every_other_byte(self):
        tool = self.tool()
        self.assertTrue(hasattr(tool, "scale_bytes"), "Count scaling is not implemented")
        source = self.esf.dump(self.fixture())
        output, report = tool.scale_bytes(source, self.esf, target_total=3034, source_count=800)
        document = self.esf.load(output)
        units = list(tool.unit_records(document.root, self.esf))
        self.assertEqual([u.children[4][1] for u in units], [1001, 32, 1001, 1000])
        self.assertEqual([u.children[5][1] for u in units], [1001, 32, 1001, 1000])
        self.assertEqual(report["output_counts"], [1001, 32, 1001, 1000])
        self.assertEqual(report["output_serialized_total"], 3034)
        self.assertEqual(report["output_second_count_total"], 3034)
        self.assertEqual((report["selected_min"], report["selected_max"]), (1000, 1001))
        self.assertEqual((report["output_min"], report["output_max"]), (32, 1001))
        self.assertEqual((report["quotient"], report["remainder"]), (1000, 2))
        for i in (0, 2, 3):
            units[i].children[4:6] = [(8, 800), (8, 800)]
        self.assertEqual(self.esf.dump(document), source)
        self.assertEqual(len(output), len(source))
        self.assertEqual(tool.scale_bytes(source, self.esf, 3034, 800)[0], output)
        self.assertTrue(report["other_bytes_preserved"])

    def test_scale_refuses_targets_outside_positive_uint32_distribution(self):
        tool = self.tool()
        data = self.esf.dump(self.fixture())
        for target in (0, -1, 32, 34, 32 + 3 * 0xFFFFFFFF + 1, 3034.5, True):
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "target-total"):
                tool.scale_bytes(data, self.esf, target, 800)

    def synthetic_armies(self):
        e = self.esf
        rosters = []
        keys = ("Inf_Line_French_Fusiliers", "Inf_Elite_French_Old_Guard", "Inf_Line_French_Middle_Guard")
        protected = ("Inf_Light_British_Light_Foot", "Inf_Militia_British_Fencibles",
                     "Inf_Skirm_British_Rifles", "Cav_Heavy_British_Dragoons", "Art_Horse_British_6_lber")
        for size in (60, 20, 60, 20):
            items = []
            for _ in range(size):
                i = sum(len(a.items) for a in rosters) + len(items)
                if i < 90:
                    key, men = keys[i % 3], 407
                elif 149 <= i <= 152:
                    key, men = "Inf_Line_British_Foot", 407
                else:
                    key, men = protected[i % 5], 407 if i == 90 else 240
                unit = self.unit(men)
                unit.children[2] = (14, key)
                items.append([unit])
            rosters.append(e.RecordArray("UNIT_LIST", items=items))
        sides = []
        for start in (0, 2):
            armies = [[e.Record("BATTLE_SETUP_ARMY", 7, [r])] for r in rosters[start:start + 2]]
            sides.append([e.Record("BATTLE_SETUP_ALLIANCE", 3, [e.RecordArray("ARMY_LIST", items=armies)])])
        info = e.Record("BATTLE_SETUP_INFO", 11, [e.RecordArray("ALLIANCES", items=sides)])
        replay = e.Record("BATTLE_REPLAY", 1, [
            e.Record("EMPIRE_REPLAY", 1, [(0x46, b"\x27\x9e\0\0\0")]),
            e.Record("BATTLE_SETUP", 1, [info]), e.Record("BATTLE_RESULTS", 1, [(8, 160)]),
        ])
        return e.EsfFile(123, e.Record("root", children=[replay])), rosters

    def test_fronteir_expansion_preserves_global_order_commands_and_protected_units(self):
        tool = self.tool()
        doc, _ = self.synthetic_armies()
        data = self.esf.dump(doc)
        output, report = tool._expand_fronteir(data, self.esf)
        result = self.esf.load(output)
        original = list(tool.unit_records(doc.root, self.esf))
        units = list(tool.unit_records(result.root, self.esf))
        self.assertEqual([len(a.items) for a in tool._army_lists(result)], [60, 20, 60, 60])
        self.assertEqual(sum(u.children[4][1] for u in units), 120000)
        self.assertEqual(sum(report["alliance_totals"]), 120000)
        self.assertEqual(report["armies"][-1]["added_indices"], list(range(160, 200)))
        for i, unit in enumerate(units):
            self.assertEqual(unit.children[4], unit.children[5])
            if i < 90 or 149 <= i <= 152:
                self.assertTrue(750 <= unit.children[4][1] <= 790)
                unit.children[4:6] = original[i].children[4:6]
            elif i >= 160:
                self.assertEqual(unit.children[4], (8, 770))
                unit.children[4:6] = original[149].children[4:6]
                self.assertEqual(unit, original[149])
            else:
                self.assertEqual(unit, original[i])
        del tool._army_lists(result)[-1].items[20:]
        self.assertEqual(self.esf.dump(result), data)

    def test_fronteir_refuses_unsafe_donor_layout_and_out_of_range_distribution(self):
        tool = self.tool()
        for error in ("donors", "layout", "unequal", "750"):
            with self.subTest(error=error):
                doc, armies = self.synthetic_armies()
                if error == "donors":
                    armies[-1].items[10][0].children[10] = (8, 999)
                elif error == "layout":
                    armies[-1].items.pop()
                elif error == "unequal":
                    armies[-1].items[0][0].children[5] = (8, 1)
                else:
                    for unit, in armies[0].items:
                        unit.children[2] = (14, "Inf_Militia_British_Fencibles")
                with self.assertRaisesRegex(ValueError, error):
                    tool._expand_fronteir(self.esf.dump(doc), self.esf)

    def test_fronteir_cli_refuses_unaudited_source_and_existing_destinations(self):
        with self.scratch() as directory:
            source = Path(directory) / "fronteir_numbers.replay"
            output = Path(directory) / "expanded.replay"
            source.write_bytes(self.esf.dump(self.synthetic_armies()[0]))
            for existing in (None, output, Path(str(output) + ".manifest.json")):
                if existing:
                    existing.write_bytes(b"keep")
                before = {p.name: p.read_bytes() for p in Path(directory).iterdir()}
                result = self.cli("create-fronteir-120k", source, "--esf-module", PARSER, "--output", output)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("already exists" if existing else "SHA-256", result.stderr)
                self.assertEqual(before, {p.name: p.read_bytes() for p in Path(directory).iterdir()})
                if existing:
                    existing.unlink()

    def scratch(self):
        return tempfile.TemporaryDirectory(dir=os.environ.get(
            "REPLAY_FIXTURE_SCRATCH", "F:/Hermes/cache/scratch"), prefix="replay-fixture-test-")

    def cli(self, *args):
        return subprocess.run([sys.executable, "-B", str(REPO / "tools/replay_fixture.py"),
                               *map(str, args)], capture_output=True, text=True, timeout=15)

    def test_cli_inspect_is_read_only_json(self):
        with self.scratch() as directory:
            source = Path(directory) / "synthetic.replay"
            data = self.esf.dump(self.fixture())
            source.write_bytes(data)
            result = self.cli("inspect", source, "--esf-module", PARSER)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stdout.strip(), "Inspect CLI must emit a JSON report")
            report = json.loads(result.stdout)
            self.assertEqual(report["serialized_total"], 2432)
            self.assertEqual(report["source_sha256"], hashlib.sha256(data).hexdigest())
            self.assertIn("not live", report["fixture_note"])
            self.assertEqual(list(Path(directory).iterdir()), [source])
            self.assertEqual(source.read_bytes(), data)

    def test_cli_create_writes_verified_fixture_with_manifest(self):
        with self.scratch() as directory:
            source = Path(directory) / "synthetic.replay"
            output = Path(directory) / "synthetic-scaled.replay"
            data = self.esf.dump(self.fixture())
            source.write_bytes(data)
            result = self.cli("create", source, "--esf-module", PARSER,
                              "--target-total", 3034, "--source-count", 800, "--output", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = json.loads(Path(str(output) + ".manifest.json").read_text())
            self.assertEqual(manifest, json.loads(result.stdout))
            self.assertEqual(manifest["source_sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(manifest["output_sha256"], hashlib.sha256(output.read_bytes()).hexdigest())
            self.assertEqual(manifest["output_serialized_total"], 3034)
            self.assertEqual(manifest["original_record_count"], 4)
            self.assertEqual(manifest["selected_count"], 3)
            self.assertEqual(manifest["source_count"], 800)
            self.assertEqual(manifest["target_total"], 3034)
            self.assertTrue(manifest["disk_reread_verified"])
            self.assertIn("not live", manifest["fixture_note"])
            units = list(self.tool().unit_records(self.esf.load(output.read_bytes()).root, self.esf))
            self.assertEqual([u.children[4][1] for u in units], [1001, 32, 1001, 1000])
            self.assertEqual(source.read_bytes(), data)

    def test_cli_create_refuses_existing_source_output_or_manifest(self):
        for collision in ("source", "output", "manifest"):
            with self.subTest(collision=collision), self.scratch() as directory:
                source = Path(directory) / "synthetic.replay"
                data = self.esf.dump(self.fixture())
                source.write_bytes(data)
                output = source if collision == "source" else Path(directory) / "scaled.replay"
                manifest = Path(str(output) + ".manifest.json")
                if collision == "output":
                    output.write_bytes(b"keep existing output")
                elif collision == "manifest":
                    manifest.write_bytes(b"keep existing manifest")
                before = {p.name: p.read_bytes() for p in Path(directory).iterdir()}
                result = self.cli("create", source, "--esf-module", PARSER, "--target-total", 3034,
                                  "--source-count", 800, "--output", output)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("already exists", result.stderr)
                self.assertEqual(before, {p.name: p.read_bytes() for p in Path(directory).iterdir()})

    def test_cli_rejects_relative_parser_path_without_writes(self):
        with self.scratch() as directory:
            source = Path(directory) / "synthetic.replay"
            data = self.esf.dump(self.fixture())
            source.write_bytes(data)
            relative_parser = os.path.relpath(PARSER, Path.cwd())
            result = self.cli("inspect", source, "--esf-module", relative_parser)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("absolute", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertEqual(list(Path(directory).iterdir()), [source])

    def test_cli_malformed_input_has_clear_error_without_writes(self):
        with self.scratch() as directory:
            source = Path(directory) / "synthetic-invalid.replay"
            source.write_bytes(b"not ESF")
            result = self.cli("inspect", source, "--esf-module", PARSER)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("error:", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertEqual(list(Path(directory).iterdir()), [source])

    def test_cli_create_requires_explicit_count_target_output_and_parser(self):
        with self.scratch() as directory:
            source = Path(directory) / "synthetic.replay"
            source.write_bytes(self.esf.dump(self.fixture()))
            options = {"--esf-module": PARSER, "--target-total": 3034,
                       "--source-count": 800, "--output": Path(directory) / "scaled.replay"}
            for missing in options:
                with self.subTest(missing=missing):
                    argv = [part for key, value in options.items() if key != missing for part in (key, value)]
                    result = self.cli("create", source, *argv)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(missing, result.stderr)
                    self.assertEqual(list(Path(directory).iterdir()), [source])

    def test_cli_create_validation_failures_leave_no_artifacts(self):
        for failure in ("roundtrip", "schema", "unequal", "none", "target"):
            with self.subTest(failure=failure), self.scratch() as directory:
                source = Path(directory) / "synthetic.replay"
                output = Path(directory) / "scaled.replay"
                document = self.fixture((32,) if failure == "none" else (800, 32))
                if failure == "schema":
                    document.root.children[1].items[0][0].version = 4
                elif failure == "unequal":
                    document.root.children[1].items[0][0].children[5] = (8, 799)
                data = bytearray(self.esf.dump(document))
                if failure == "roundtrip":
                    data[4] = 1
                source.write_bytes(data)
                result = self.cli("create", source, "--esf-module", PARSER, "--source-count", 800,
                                  "--target-total", 32 if failure == "target" else 3034, "--output", output)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(list(Path(directory).iterdir()), [source])
                self.assertEqual(source.read_bytes(), data)


if __name__ == "__main__":
    unittest.main()
