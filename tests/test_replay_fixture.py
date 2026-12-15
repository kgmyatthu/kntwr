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
