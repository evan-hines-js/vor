#!/usr/bin/env python3
"""Reopen a failed Kind fixture and verify its exact expected scenario state.

Only accepts the synthetic passwords used by run.py. Does not recreate,
reseed, resolve, or delete any vault or conflict.
"""
import argparse
import asyncio
import json
import re
from enum import Enum

from coordination import HOLDER, LOG
from faults import VAULT_COUNT
from run import SHARED, Peer, Vault, World, round_password


class RecoveryStage(Enum):
    INITIAL = "initial"
    CONFLICTS = "conflicts"

    @property
    def values(self):
        return {"initial"} if self is RecoveryStage.INITIAL else {"offline choice", "owner choice"}


async def recover(args):
    world = World(args)
    HOLDER.set(args.round)
    LOG.set(args.round)
    vault = Vault(world, args.round, args.members, None, round_password(args.run, args.round))
    try:
        await world.record_environment()
        for number in args.members:
            peer = Peer(vault, number)
            vault.peers.append(peer)
            await peer.attach()
            # A reopened vault starts offline; recovery takes it online.
            await peer.open(vault.password)
        for peer in vault.peers:
            await vault.until(f"reopened member {peer.number}", peer.ready)
        for peer in vault.peers:
            expected = args.stage.values
            row = await vault.until(f"retained {args.stage.value} state on member {peer.number}",
                                    lambda p=peer: p.row(f"group-{args.round}-secret", len(expected)))
            values = {(await peer.invoke("reveal", field="value", vault={"shared": SHARED}, revision=v["revision"]))["value"]
                      for v in row["versions"]}
            assert values == expected
    except Exception:
        await vault.report_failure()
        raise
    finally:
        await world.finish()
    print(json.dumps({"passed": "failed fixture recovered without reseeding",
                      "run": args.run, "members": args.members}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--round", type=int, choices=range(VAULT_COUNT[1]), required=True)
    parser.add_argument("--members", type=int, nargs=5, required=True)
    parser.add_argument("--timeout", type=int, default=90)
    parser.add_argument("--stage", type=RecoveryStage, choices=list(RecoveryStage), required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{32}", args.run):
        parser.error("run must be the synthetic run identifier printed by run.py")
    if len(set(args.members)) != 5 or not set(args.members) <= set(range(8)):
        parser.error("members must be five distinct client indices from 0 through 7")
    asyncio.run(recover(args))
