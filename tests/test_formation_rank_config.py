"""Launcher-only invalid configuration preflight; never starts a game process."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    launcher = sys.argv[1]
    policies = ("--experimental-formation-rank", "--experimental-formation-rank-limited")
    census = "--formation-rank-admission-census"
    conflicts = ("excludes memo, shadow, workers, battle-dod, army-parallel and FORMATION")
    cases = []
    for policy in policies:
        for observation in ([], [census]):
            cases.extend([
                (["--features", "batch64", policy, *observation], "need the manager-routed tick"),
                (["--features", "profile", policy, *observation, "--army-solver-memo"], conflicts),
                (["--features", "profile", policy, *observation, "--army-solver-shadow"], conflicts),
                (["--features", "profile", policy, *observation, "--army-solver-workers", "--workers", "1"], conflicts),
                (["--features", "profile", policy, *observation, "--battle-dod"], conflicts),
                (["--features", "profile", policy, *observation, "--army-parallel"], conflicts),
                (["--features", "profile,formation", policy, *observation], conflicts),
                (["--features", "all", policy, *observation], conflicts),
                (["--features", "profile", policy, *observation, "--no-activate"], "requires runtime activation"),
                (["--features", "profile", policy, *observation, "--gameplay-only"], "requires runtime activation"),
            ])
    for selection in (policies, policies[::-1]):
        for observation in ([], [census]):
            cases.append((["--features", "profile", *selection, *observation], "rank policies are exclusive"))
    for args in ([], ["--army-solver-memo"], ["--army-solver-shadow"],
                 ["--army-solver-workers", "--workers", "1"]):
        cases.append((["--features", "profile", census, *args], "requires exactly one formation rank policy"))
    for args, diagnostic in cases:
        result = subprocess.run([launcher, "--console", "--check", "--no-launch", *args],
                                capture_output=True, text=True, timeout=10)
        output = result.stdout + result.stderr
        assert result.returncode == 1, (args, result.returncode, output)
        assert diagnostic in output, (args, diagnostic, output)
    with tempfile.TemporaryDirectory() as directory:
        missing = str(Path(directory) / "missing-game")
        accepted = [[], *([option] for option in policies),
                    *([option, census] for option in policies),
                    *([census, option] for option in policies)]
        for policy in accepted:
            receipt = Path(directory) / "preflight-receipt.json"
            args = [launcher, "--console", "--check", "--features", "profile", "--game", missing,
                    "--receipt", str(receipt), *policy]
            result = subprocess.run(args, capture_output=True, text=True, timeout=10)
            output = result.stdout + result.stderr
            assert result.returncode == 2 and "does not exist" in output, (args, result.returncode, output)
            data = json.loads(receipt.read_text(encoding="utf-8-sig"))
            observed = data["formation_rank_admission_census"]
            assert observed["schema_version"] == 1 and observed["observed_schema_version"] == 0, observed
            assert observed["requested"] == (census in policy), observed
            assert not observed["effective"] and not observed["available"] and not observed["timing_arm"], observed
            assert all(value == 0 for value in observed["summary"].values()), observed
            assert observed["summary"]["unowned_samples"] == 0, observed
            assert "observed includes unowned_samples" in observed["field_meanings"]["accounting"], observed
            assert observed["fp_modes"] == [] and observed["tuples"] == [], observed
            assert tuple(observed["size_stats"]) == ("suffix", "members", "entries", "slots", "prefix"), observed
            for stats in observed["size_stats"].values():
                assert not stats["min_max_valid"] and stats["valid_samples"] == stats["missing_samples"] == 0, stats
            assert observed["validity_bits"] == dict(fp=1, suffix=2, members=4, entries=8, slots=16, prefix=32,
                                                    context0=64, context1=128, vtable=256, f4=512, a8=1024), observed
            assert observed["expected_preferred"] == dict(vtable_preferred=0x1333714,
                                                         f4_preferred=0x64FA80, a8_preferred=0x461180), observed
            assert "not an observed zero" in observed["field_meanings"]["invalid_fields"], observed
            assert "not a timing arm" in observed["field_meanings"]["timing"], observed
            assert data["formation_rank"]["requested_policy"] == (1 if policies[0] in policy else 2 if policies[1] in policy else 0)
            receipt.unlink()
    help_result = subprocess.run([launcher, "--console", "--help"], capture_output=True, text=True, timeout=10)
    assert help_result.returncode == 0
    for option in (*policies, census):
        assert f"{option}  default OFF" in help_result.stdout, help_result.stdout
    # Rank help uses separate say chunks; retain the complete following option groups too.
    for text in ("not a timing arm", "--army-solver-workers", "--alloc-census", "--help"):
        assert text in help_result.stdout, help_result.stdout
    print(f"formation rank launcher preflight: {len(cases)} invalid, {len(accepted)} parser-accepted, help passed")


if __name__ == "__main__":
    main()
