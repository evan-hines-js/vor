"""Run the vault crate's regular tests or one quarter of its simulation cases."""
import json
import os
import subprocess


CARGO = ["cargo", "test", "--locked", "-p", "vor-vault", "--all-features"]
SIMULATION = ["--test", "sim_world"]
SHARDS = 4


def regular_tests():
    metadata = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        text=True,
    )
    vault = next(p for p in json.loads(metadata)["packages"] if p["name"] == "vor-vault")
    targets = ["--lib", "--bins", "--examples"]
    for target in vault["targets"]:
        if target["kind"] == ["test"] and target["name"] != "sim_world":
            targets.extend(["--test", target["name"]])
    subprocess.run([*CARGO, *targets], check=True)
    subprocess.run([*CARGO, "--doc"], check=True)


def simulation_tests(shard):
    listing = subprocess.check_output([*CARGO, *SIMULATION, "--", "--list"], text=True)
    cases = sorted(line.removesuffix(": test") for line in listing.splitlines()
                   if line.endswith(": test"))
    # Spread the four longest cases across the runners. All other cases,
    # including new ones, follow them in name order.
    longest = [
        "churning_more_writers_than_a_clock_holds_preserves_vault_invariants",
        "seeded_copied_devices_fail_closed",
        "committed_copy_regressions_replay",
        "committed_regressions_replay",
    ]
    ordered = [case for case in longest if case in cases]
    ordered.extend(case for case in cases if case not in longest)
    selected = ordered[shard - 1::SHARDS]
    if not selected:
        raise SystemExit(f"No simulation tests found for shard {shard}/{SHARDS}")
    print(f"Running {len(selected)} of {len(cases)} vault simulations", flush=True)
    subprocess.run([*CARGO, *SIMULATION, "--", "--exact", *selected], check=True)


if __name__ == "__main__":
    shard = int(os.environ["VOR_VAULT_SHARD"])
    if shard == 0:
        regular_tests()
    elif 1 <= shard <= SHARDS:
        simulation_tests(shard)
    else:
        raise SystemExit(f"Invalid vault shard: {shard}")
