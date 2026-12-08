# runsimulation-testnet

A small, always-on **job simulator for the [CKB Service Runner](https://github.com/ckb-service-runner/ckb-service-runner) (CSR) network on the CKB testnet**.

It plays the *customer* side of CSR: it posts real CSR job cells at random times, any registered CSR runner can execute them, and it checks on chain that everything happened the way the contracts promise: who ran what, whether the tip arrived, whether failing jobs were left alone, and that unrun jobs come back as refunds. It does not run a CSR node and does not execute jobs itself.

If you operate a CSR runner on testnet, this gives your node real work and real tips to show on its dashboard. See [Take part as a runner](#take-part-as-a-runner).

## What it exercises

Every job is a real `csr-job-type` + `csr-job-lock` cell of the CSR contracts deployed on testnet (since runsim 0.3.0: the **CSR 0.7.1** contracts of 8 Dec 2026, `deployments/csr-testnet.json`), paid for by the simulator. The job cell *is* the escrow: its CKB can only leave as tip-plus-change to a registered runner on a valid run, or back to the simulator after expiry.

| Kind | Job | Expected outcome | CSR part under test |
|---|---|---|---|
| `ok` | on demand, service succeeds | settled by a runner | discovery, sandbox, storage, tip settlement |
| `timed` | `AtBlock(n)` | settled at or after block n, never before | `since`-proven triggers |
| `every` | `Every(k)`, 3 runs | 3 settlements, job recreated in between | recurring jobs, recreation at the job index |
| `fail` | service exits with an error | **never** settled, refunded after expiry | failed runs, retry limit, refund path |
| `crt` | [CKB Revocable Timelock](https://github.com/psawyerberlin/ckb-revocable-timelock) pattern: a switch cell, a release job at block T that only succeeds while the switch is live, a cleanup job that watches the switch | revoked switch: release refunded, cleanup settled. Live switch: release settled, then the switch is reclaimed and cleanup settles | node reads (`chain_read`), the `OnCellConsumed` watch convention |
| `crowdcell` | reads a live [CrowdCell](https://github.com/alesfer001/CrowdCell) campaign cell on testnet (at its deadline when it is close) and returns status, goal, total and verdict | settled while the campaign cell is live | node reads of a third-party app's cells |

A share of the jobs is **addressed to one registered runner** (`assign_fraction`). CSR has no on-chain assignment yet, so this is soft: the target is written into the payload and the simulator reports whether that runner or another one served it (`assigned_served_by_target` / `assigned_served_by_other`). Enforcing it would need a small CSR change (a runner-side rule or an optional runner lock hash in the job), which this data helps decide.

**Verification.** For every settlement the simulator checks: the runner wallet output grew by at least the tip; the recreated job (or the refund to the simulator) sits at the job input's index with at least capacity − tip − max fee; the run was not before its trigger block; a `fail` job never settled; a CRT release did not settle after its switch was revoked. Anything else is logged as `ANOMALY` and kept in the state file.

**Keeping track of its jobs.** Each tick follows the job cells up to the node's *indexer* tip (never past it), applies consumptions in chain order, and checks that every job it thinks is open still sits on a live cell; one that does not is scanned again from the block that created that cell (`job_reconciled`). A sent transaction the node does not know (`unknown`) is not given up: it is re-broadcast every 20 minutes while its inputs are live, and dropped only when an input was spent by another transaction or after 6 hours. Any live job cell that refunds to the simulator but is not tracked (for example a creation that landed after it was dropped) is tracked again (`job_adopted`) and refunded after expiry like any other. These events, and a job that landed already expired (`job_landed_expired`), are **warnings**: shown in `status` under `warnings`, logged as `WARNING`, not anomalies, because the contracts did nothing wrong. `status` also lists `open_jobs`.

Honest limits: CRT has no code yet, so `crt` simulates its on-chain pattern with the simulator's own switch cells, not CRT's key handling. `crowdcell` reads CrowdCell cells but does not finalize campaigns (CrowdCell's own bot does that).

## CSR versions

| runsim | Posts jobs on | Runners that can serve them |
|---|---|---|
| 0.1.0 – 0.2.0 | Oct 2026 contracts (registry type hash `0xcbde41dc…73f0`) | CSR before 0.7.1, registered there |
| 0.3.0 | CSR 0.7.1 contracts (registry type hash `0x8944c877…f4dd`) | CSR 0.7.1 or later, registered again after the 0.7.1 redeploy |

Every redeploy of the job lock comes with a new registry type hash, so a runner only sees the jobs of the deployment it is registered on. After a CSR contract redeploy, copy the new `deployments/testnet.json` of the CSR repository to `deployments/csr-testnet.json` and move the old file to `legacy_deployments`: jobs already posted there are still followed and refunded with that deployment's scripts and refund rule (`refund_style`).

Refunds follow the job lock of their deployment. On the 0.7.1 contracts the refund is the job input alone, with a plain cell of the simulator holding the job's capacity minus the fee (at most `max_fee`) at the job input's index; no signature is needed, so anybody may send it (counted as `refunded_by_other`). On the Oct 2026 contracts the simulator signs with one of its own cells.

## How it is built

- `sim.py`: one Python file, **standard library only** (Python 3.8+). It carries its own secp256k1 signing, molecule encoding and address code, and talks JSON-RPC to a testnet node with the Indexer module (default `https://testnet.ckb.dev/rpc`).
- `service/simsvc.elf`: the 2.6 KB RISC-V test service (source `simsvc.c`), published once as a code cell by the simulator.
- A systemd **timer** runs `sim.py tick` every 10 minutes: nothing stays resident. A tick costs a few RPC calls and well under a second of CPU; state is one small JSON file plus a size-capped event log.
- No database, no container, no web server, no dashboard. `sim.py status` prints everything as JSON.

## Money rules

- **Hard cap:** `monthly_cap_ckb` (100,000). Every CKB placed into a job cell, a switch cell or the service code cell counts toward the month; refunds coming back do not reset it. So the simulator can never distribute or lock more than the cap in a calendar month (UTC). Tips and fees, the CKB that really leaves, are a few hundred CKB a month at the defaults.
- **Pacing** spreads the cap over the month, so a busy first day cannot use it all.
- **Reserve:** no job is created that would leave the wallet below `reserve_ckb`.
- **Funding:** with `faucet = auto` the simulator asks the [testnet faucet](https://faucet.nervos.org/) for 100,000 CKB at most once a month, and only while its balance is below `faucet_below_ckb`. It uses the faucet's public claim endpoint, the one its web form posts to; the faucet allows 300,000 CKB per address and month. If the claim is refused, or with `faucet = manual`, it logs `funding_needed` with the address: send testnet CKB there from any wallet.

## Install (Linux, systemd)

```sh
git clone https://github.com/ckb-service-runner/runsimulation-testnet
cd runsimulation-testnet
sudo bash deploy/install.sh            # user runsim, /opt/runsim, /etc/runsim/runsim.ini, prints the address
# fund the address, or let the faucet do it:
sudo -u runsim python3 /opt/runsim/sim.py --config /etc/runsim/runsim.ini faucet
sudo -u runsim python3 /opt/runsim/sim.py --config /etc/runsim/runsim.ini deploy-service
sudo systemctl enable --now runsim.timer
sudo -u runsim python3 /opt/runsim/sim.py --config /etc/runsim/runsim.ini status
```

`tick --dry-run` checks the transactions of one tick with the node's `test_tx_pool_accept` and changes nothing; `tick --create KIND` creates a job of that kind now. Logs: `journalctl -u runsim` and `/var/lib/runsim/events.jsonl`. Keep `/var/lib/runsim/sim.key` (testnet only, but it owns the open jobs).

Configuration: `deploy/runsim.ini.example` (every key optional).

Update: `cd runsimulation-testnet && git pull && sudo bash deploy/install.sh` (keeps `/etc/runsim/runsim.ini`, the key and the state; the timer runs the new version at its next tick).

## Take part as a runner

On a CSR runner (0.7.1 or later, registered on the 0.7.1 testnet contracts, `runtime.enabled = true`):

```sh
csr service add-onchain --outpoint 0xbc779b173b86d9f1f737a70673e9ff04e0a12ce5ccf9d921a9c83725d04e1bf1:0
csr service approve <SERVICE CODE HASH>
```

or approve it on the dashboard's Services page. Approving adds the code hash to `runtime.allowed_services`.

Two things that keep a runner from picking the jobs:

- **The service runtime is off.** `runtime.enabled` is `false` by default; switch it on in the dashboard Settings.
- **CLI approval while `csr run` is running.** The daemon keeps its configuration in memory, so a `csr service approve`
  from the shell takes effect only after `sudo systemctl restart csr`. Approving on the dashboard applies at once.

`csr jobs plan --json` shows, for every job cell, whether the runner selects it or why it does not.

| | |
|---|---|
| Service code hash | `0xbe86725b9c2df8538871ac68e500686766cb49ae38c539ba1e3d7ad0f0f9c1b3` |
| Service code cell (testnet) | `0xbc779b173b86d9f1f737a70673e9ff04e0a12ce5ccf9d921a9c83725d04e1bf1:0` |

The code hash is the blake2b data hash of `service/simsvc.elf`; rebuild it with `make -C service` (clang with the RISC-V target, ckb-c-stdlib from the CSR repository) and compare. The service has no network, no file access and no key: it reads the job payload, keeps one counter in its sandbox storage and reads the cells named in the payload.

## Tests

- `python3 sim.py selftest`: offline (secp256k1 vectors, addresses, job encoding).
- `python3 -m unittest discover -s test -p 'test_*.py'`: offline job tracking against a fake chain (several Every runs in one scan, repair of a job left on a spent cell, indexer lag, slow transactions, adoption of a lost job cell).
- `test/devnet-e2e.mjs`: the full loop on a local CKB devnet with a real, registered CSR runner: every job kind, settlement, failure, refund, CRT revocation and release, budget ledger, runner wallet = tips seen. Run it from a `ckb-service-runner` checkout (instructions at the top of the file).

## License

MIT
