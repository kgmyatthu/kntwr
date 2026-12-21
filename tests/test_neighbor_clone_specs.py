"""Offline neighbor clone generation. Set KNTWR_TEST_IMAGE to the approved patched PE."""
import os
from pathlib import Path
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / 'tools'))
import generate_clone_specs as gen


class StackProofTests(unittest.TestCase):
    def test_rejects_unknown_stack_writes_and_unbalanced_paths(self):
        for code in ('8be0c3', '2be0c3', '740150c3', 'eb03c3'):
            with self.subTest(code=code):
                body = {i.address: i for i in gen.ENGINE.disasm(bytes.fromhex(code), 0x1000)}
                with self.assertRaises(gen.GenerationError):
                    gen.neighbor_stack_depths(0x1000, body)

    def test_rejects_list_overlapping_return_address(self):
        # SUB ESP,190h; LEA EAX,[ESP]; ADD ESP,190h; RET leaves no room for count.
        body = {i.address: i for i in gen.ENGINE.disasm(bytes.fromhex('81ec900100008d042481c490010000c3'), 0x1000)}
        with self.assertRaisesRegex(gen.GenerationError, 'out-of-frame'):
            gen.neighbor_frame(0x1000, body, (0x1006,), {0x1000: []}, {})

    def test_normal_generation_requires_external_census(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                gen.grid_metadata({}, [], Path(tmp) / 'missing.json')


class NeighborMetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        image = os.environ.get('KNTWR_TEST_IMAGE')
        if not image:
            raise unittest.SkipTest('set KNTWR_TEST_IMAGE to the pinned patched image')
        cls.image = gen.Image(image)
        source = REPO / 'src' / 'clones'
        cls.registry, cls.plans, cls.bindings, cls.clones = gen.build_all(cls.image, source / gen.HEADER_NAME)
        cls.prior = (source / gen.OUTPUT_NAME).read_text(encoding='utf-8')

    def emit(self, prior, *, registry=None, clones=None):
        return gen.emit_with_capacity_inputs(self.image, registry or self.registry, self.plans,
                                             self.bindings, clones or self.clones, prior)

    def test_reproduces_pinned_proofs_and_routes_the_crashing_owner(self):
        self.assertEqual(self.emit(self.prior), self.prior)
        bases = {name: 0x30000000 + k * 0x10000 for k, name in enumerate(self.clones)}
        bindings = {name: 0x40000000 + k * 0x100 for k, name in enumerate(self.bindings)}
        materializer = gen.Materializer(self.image, self.registry.items, self.plans, 0x200000, bases, bindings)
        owner = self.plans['NEIGHBOR_54C2B0']
        code = materializer.build(owner)

        def at(site):
            off = owner.mapping[site]
            return next(gen.ENGINE.disasm(code[off:off + 15], bases[owner.name] + off, 1))

        # Two independent stack lists. Both counts and the argument above them must move.
        self.assertEqual(at(0x54C350).disp, 0x88)
        self.assertEqual(at(0x54C395).disp, 0x2088)
        self.assertEqual(at(0x54C46A).disp, 0x208C)
        self.assertEqual(at(0x54C492).disp, 0x408C)
        self.assertEqual(at(0x54C4BB).disp, 0x4090)
        self.assertEqual(at(0x54C4CD).operands[1].imm, 0x4084)
        for site, target in ((0x54C345, '701310'), (0x54C372, '552620'),
                             (0x54C45F, '7011B0'), (0x54C488, '552620')):
            self.assertEqual(gen.branch_target(at(site)), bases['NEIGHBOR_' + target])

    def test_only_model_bitmap_birth_uses_the_typed_allocator(self):
        plan = self.plans['AVOID_506C00']
        base, delta, gate = 0x30000000, 0x200000, 0x40000000
        code = gen.Materializer(self.image, self.registry.items, self.plans, delta,
                                {plan.name: base}, {'AVOID_MODEL_ALLOC': gate}).build(plan)
        start = plan.source['va']
        native = self.image.read(start, plan.source['end'] - start)
        self.assertEqual(len(code), len(native))
        calls = {}
        for ins in gen.ENGINE.disasm(native, start):
            if ins.mnemonic == 'call' and gen.is_rel_branch(ins) and gen.branch_target(ins) == 0x10D3140:
                off = ins.address - start
                actual = next(gen.ENGINE.disasm(code[off:off + 5], base + off))
                self.assertEqual(actual.mnemonic, 'call')
                calls[ins.address] = gen.branch_target(actual)
        self.assertEqual(calls.pop(0x50748A), gate)
        self.assertEqual(set(calls.values()), {0x10D3140 + delta})

    def test_controller_and_observer_calls_resolve_inside_the_private_arena(self):
        bases = {name: 0x30000000 + k * 0x10000 for k, name in enumerate(self.clones)}
        bindings = {name: 0x40000000 + k * 0x100 for k, name in enumerate(self.bindings)}
        delta = 0x200000
        materializer = gen.Materializer(self.image, self.registry.items, self.plans, delta, bases, bindings)
        for name, calls in {
            'AI_CONTROLLER': {0x7C8C5A: 'AI_CTRL_REBUILD', 0x7C8C83: 'AI_CTRL_REBUILD'},
            'PS_6A95A0': {0x6A994F: 'PS_6C71D0'},
            'PS_6C71D0': {0x6C7316: 'PS_6CC730', 0x6C7410: 'PS_6CC730', 0x6C77E2: 'PS_6CC730',
                          0x6C79A8: 'PS_7FCA40'},
            'PS_7FCA90': {0x7FCC59: 'PS_808040', 0x7FCD47: 'PS_808040'},
            'PS_808040': {0x808492: 'PS_WALK'},
            'PS_WALK': {0x7F1E5A: 'PS_POLY'},
            'TICK': {0x57DFDF: 0x817D20 + delta},
            'ARMY_UNIT': {0x581FFB: 'ARMY_PREP', 0x58202E: 0x582530 + delta, 0x5820DE: 0x585D50 + delta},
        }.items():
            plan = self.plans[name]
            code = materializer.build(plan)
            for site, expected in calls.items():
                off = plan.mapping[site]
                call = next(gen.ENGINE.disasm(code[off:off + 5], bases[name] + off))
                self.assertEqual(call.mnemonic, 'call')
                self.assertEqual(gen.branch_target(call), bases.get(expected, bindings.get(expected, expected)), hex(site))

    def test_bounds_prefix_preserves_setup_and_resumes_native_preparation(self):
        plan = self.plans['ARMY_PREP_BOUNDS']
        base, prelude, delta, gate = 0x30000000, 0x31000000, 0x200000, 0x40000000
        code = gen.Materializer(self.image, self.registry.items, self.plans, delta,
                                {plan.name: base, 'ARMY_PREP_REGROUP': prelude}, {'ARMY_BOUNDS': gate}).build(plan)
        self.assertEqual(code[:10], self.image.read(0x57F070, 10))
        self.assertEqual(code[15:17], b'\x8b\xcb')
        self.assertEqual(len(code), 27)
        branches = [(i.address - base, i.mnemonic, gen.branch_target(i))
                    for i in gen.ENGINE.disasm(code, base) if i.mnemonic in ('call', 'jmp')]
        self.assertEqual(branches, [(10, 'call', prelude), (17, 'call', gate),
                                    (22, 'jmp', 0x57F086 + delta)])

    def test_regroup_only_redirects_the_conditional_call_and_first_discovery_pass(self):
        delta = 0x200000
        bases = {'ARMY_PREP_REGROUP': 0x30000000, 'ARMY_REGROUP': 0x31000000}
        bindings = {'ARMY_REGROUP': 0x40000000, 'ARMY_REGROUP_DISCOVERY': 0x40000100}
        materializer = gen.Materializer(self.image, self.registry.items, self.plans, delta, bases, bindings)
        gates = {0x56CC24: bindings['ARMY_REGROUP'], 0x57B4BB: bindings['ARMY_REGROUP_DISCOVERY']}
        for name, base in bases.items():
            plan = self.plans[name]
            start, end = plan.source['va'], plan.source['end']
            code = materializer.build(plan)
            self.assertEqual(len(code), end - start)
            # Native stack, TLS, local branches (including 57B755 -> 57B4C0) and returns stay byte-identical.
            for ins in gen.ENGINE.disasm(self.image.read(start, end - start), start):
                off = ins.address - start
                actual = code[off:off + ins.size]
                if ins.address in gates:
                    self.assertEqual(actual[0], 0xE8)
                    target = gates.pop(ins.address)
                elif gen.is_rel_branch(ins) and not start <= gen.branch_target(ins) < end:
                    self.assertEqual(actual[0], ins.bytes[0])
                    target = gen.branch_target(ins) + delta
                else:
                    self.assertEqual(actual, self.image.live(ins.address, ins.size, delta), hex(ins.address))
                    continue
                self.assertEqual(gen.branch_target(next(gen.ENGINE.disasm(actual, base + off))), target, hex(ins.address))
        self.assertFalse(gates)

    def test_rank_miss_reenters_the_scan_and_only_native_scans_reach_post(self):
        bases = {name: 0x30000000 + k * 0x10000 for k, name in enumerate(self.clones)}
        bindings = {name: 0x40000000 + k * 0x100 for k, name in enumerate(self.bindings)}
        scorer = self.plans['AI_CTRL_SCORER']
        code = gen.Materializer(self.image, self.registry.items, self.plans, 0x200000, bases, bindings).build(scorer)
        base = bases[scorer.name]
        start, post, resume = (scorer.mapping[va] for va in (0x7B146E, 0x7B150C, 0x7B1510))
        gate = list(gen.ENGINE.disasm(code[start:scorer.mapping[0x7B1471]], base + start))
        self.assertEqual(gen.branch_target(gate[0]), bindings['AI_CTRL_RANK_PRE'])
        miss = next(i for i in gate if i.mnemonic == 'je')
        hit = next(i for i in gate if i.mnemonic == 'jmp')
        self.assertEqual(gen.branch_target(hit), base + resume)
        # Decline must reload n and the original flags before loading U, not branch back to PRE.
        self.assertEqual(code[gen.branch_target(miss) - base:scorer.mapping[0x7B1471]],
                         bytes.fromhex('8b44241485c08b5508'))
        end = list(gen.ENGINE.disasm(code[post:resume], base + post))
        self.assertEqual(gen.branch_target(end[0]), bindings['AI_CTRL_RANK_POST'])
        self.assertEqual(code[post + end[0].size:resume], bytes.fromhex('8b7c2420'))
        empty = scorer.mapping[0x7B1468]
        self.assertEqual(gen.branch_target(next(gen.ENGINE.disasm(code[empty:start], base + empty))), base + resume)

    def test_rejects_corrupt_preserved_inputs(self):
        for case, prior in (
            ('malformed', 'not an emitted image\n'),
            ('truncated', self.prior[:-128] + '\n'),
            ('reader extent', self.prior.replace('0x53C060u, 0x53C180u', '0x53C060u, 0x53C181u', 1)),
            ('corrupted edge inventory', self.prior.replace('kntwr_grid_edge_count = ', 'kntwr_grid_edge_count = 0u; // ', 1)),
            ('wrong model allocator', self.prior.replace('KNTWR_BIND_AVOID_MODEL_ALLOC', 'KNTWR_BIND_AVOID_ALLOC', 1)),
        ):
            with self.subTest(case=case), self.assertRaises(gen.GenerationError):
                self.emit(prior)

    def test_rejects_remapped_enum_and_wrong_source_pin(self):
        for first, second in ((0, 1), (-4, -3), (-2, -1)):
            remapped = list(self.clones)
            remapped[first], remapped[second] = remapped[second], remapped[first]
            with self.assertRaisesRegex(gen.GenerationError, 'enum IDs'):
                self.emit(self.prior, clones=remapped)
        registry = gen.SourceRegistry(self.image)
        registry.items = list(self.registry.items)
        registry.items[0] = dict(registry.items[0], hash=registry.items[0]['hash'] ^ 1)
        with self.assertRaisesRegex(gen.GenerationError, 'legacy sources'):
            self.emit(self.prior, registry=registry)


if __name__ == '__main__':
    unittest.main()
