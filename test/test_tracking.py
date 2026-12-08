"""Offline tests of how the simulator follows its jobs, against a small fake chain (no node needed).

    python3 -m unittest discover -s test -p 'test_*.py'

Covers the two 0.1.0 bugs found on testnet in Nov 2026: an Every job whose next run happened in the
same scan as the previous one stayed "open" on a spent cell for good, and a slow job creation that the
node reported as "unknown" was forgotten and, once it landed, never refunded.
"""

import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import sim  # noqa: E402

SERVICE = "0x" + "be" * 32
WALLET = {"code_hash": sim.SECP_CODE_HASH, "hash_type": "type", "args": "0x" + "11" * 20}
CKB = sim.CKB


def h(n):
    return "0x%064x" % n


class FakeRpc(sim.Rpc):
    def __init__(self):
        super().__init__("http://fake")
        self.tip_n = 1000
        self.idx_tip = None  # indexer tip, None = chain tip
        self.txs = {}  # hash -> {"tx", "block", "status"}
        self.sent = []

    def add_tx(self, th, inputs, outputs, datas, block, status="committed"):
        tx = {"hash": th, "version": "0x0", "cell_deps": [], "header_deps": [],
              "inputs": [{"since": "0x0", "previous_output": {"tx_hash": a, "index": hex(i)}} for a, i in inputs],
              "outputs": outputs, "outputs_data": datas, "witnesses": []}
        self.txs[th] = {"tx": tx, "block": block, "status": status}
        return tx

    def spender(self, key):
        for th, t in self.txs.items():
            if t["status"] != "committed":
                continue
            for i in t["tx"]["inputs"]:
                if i["previous_output"]["tx_hash"] + ":" + i["previous_output"]["index"] == key:
                    return th
        return None

    def call(self, method, *p):
        if method == "get_tip_block_number":
            return hex(self.tip_n)
        if method == "get_indexer_tip":
            return {"block_number": hex(self.tip_n if self.idx_tip is None else self.idx_tip)}
        if method == "get_transaction":
            t = self.txs.get(p[0])
            if not t:
                return {"transaction": None, "tx_status": {"status": "unknown", "block_number": None}}
            st = {"status": t["status"], "block_number": hex(t["block"]) if t["status"] == "committed" else None}
            return {"transaction": t["tx"], "tx_status": st}
        if method == "get_live_cell":
            key = p[0]["tx_hash"] + ":" + p[0]["index"]
            t = self.txs.get(p[0]["tx_hash"])
            if not t or t["status"] != "committed":
                return {"status": "unknown", "cell": None}
            if self.spender(key):  # what a CKB node answers for a spent cell
                return {"status": "unknown", "cell": None}
            o = t["tx"]["outputs"][int(p[0]["index"], 16)]
            return {"status": "live", "cell": {"output": o}}
        if method == "get_transactions":
            key, top = p[0], self.tip_n if self.idx_tip is None else self.idx_tip
            lo, hi = (int(x, 16) for x in key["filter"]["block_range"])
            out = []
            for th, t in self.txs.items():
                if t["status"] != "committed" or not (lo <= t["block"] < hi) or t["block"] > top:
                    continue
                for k, i in enumerate(t["tx"]["inputs"]):
                    prev = self.txs.get(i["previous_output"]["tx_hash"])
                    o = prev and prev["tx"]["outputs"][int(i["previous_output"]["index"], 16)]
                    if o and o.get("type") and o["type"]["code_hash"] == key["script"]["code_hash"]:
                        out.append({"tx_hash": th, "block_number": hex(t["block"]), "io_type": "input",
                                    "io_index": hex(k), "tx_index": "0x1"})
            return {"objects": out, "last_cursor": "0x"}
        if method == "get_cells":
            key = p[0]
            out = []
            for th, t in self.txs.items():
                if t["status"] != "committed":
                    continue
                for k, o in enumerate(t["tx"]["outputs"]):
                    if key["script_type"] == "type" and o.get("type") and o["type"] == key["script"] \
                            and not self.spender(th + ":" + hex(k)):
                        out.append({"out_point": {"tx_hash": th, "index": hex(k)}, "output": o,
                                    "output_data": t["tx"]["outputs_data"][k], "block_number": hex(t["block"])})
            return {"objects": out, "last_cursor": "0x"}
        if method == "send_transaction":
            self.sent.append(p[0])
            return sim.b2h(sim.tx_hash(p[0]))
        raise AssertionError("unexpected RPC " + method)


class Tracking(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        cfg = sim.load_config(None)
        cfg["data_dir"] = self.dir
        self.s = sim.Sim(cfg)
        self.rpc = FakeRpc()
        self.s.rpc = self.rpc
        self.s.state.d["service"] = {"code_hash": SERVICE}
        self.jl, self.jt = self.s.job_lock(), self.s.job_type()

    def job_cell(self, cap, mode="ok", runs=3, trigger="every", tvalue=5, expiry=2000):
        data = sim.encode_job(trigger, tvalue, 2 * CKB, 100000, 1000000, sim.sim_payload(mode, b"n" * 8),
                              expiry, self.s.lock_hash, runs)
        return {"capacity": hex(cap), "lock": self.jl, "type": self.jt}, sim.b2h(data)

    def every_chain(self):
        """Job created at block 900 (3 runs), runs at blocks 905, 910, 915."""
        cap = 400 * CKB
        o, d = self.job_cell(cap)
        self.rpc.add_tx(h(1), [], [o], [d], 900)
        self.rpc.add_tx(h(100), [], [{"capacity": hex(500 * CKB), "lock": WALLET, "type": None}], ["0x"], 800)
        prev_job, prev_w, wcap = (h(1), 0), (h(100), 0), 500 * CKB
        for n, b in enumerate((905, 910, 915)):
            cap -= 2 * CKB + 1000
            wcap += 2 * CKB
            last = n == 2
            out1 = ({"capacity": hex(cap), "lock": self.s.lock, "type": None} if last
                    else {"capacity": hex(cap), "lock": self.jl, "type": self.jt})
            self.rpc.add_tx(h(10 + n), [prev_w, prev_job],
                            [{"capacity": hex(wcap), "lock": WALLET, "type": None}, out1], ["0x", "0x" if last else d], b)
            prev_job, prev_w = (h(10 + n), 1), (h(10 + n), 0)
        self.s.state.d["jobs"]["j1"] = {
            "id": "j1", "kind": "every", "mode": "ok", "trigger": "every", "tvalue": 5, "runs": 3, "runs_done": 0,
            "tip": 2 * CKB, "max_fee": 100000, "capacity": 400 * CKB, "expiry": 2000, "outpoint": h(1) + ":0x0",
            "expect": "settle", "state": "open", "created": 0, "settlements": [], "fee": 0,
            "registry": self.s.dep["registry_type_hash"]}

    def test_every_runs_in_one_scan(self):
        self.every_chain()
        self.s.state.d["scan_from"] = 901
        self.s.follow(self.rpc.tip_n)
        j = self.s.state.d["jobs"]["j1"]
        self.assertEqual(j["state"], "settled")
        self.assertEqual(len(j["settlements"]), 3)
        self.assertEqual(self.s.state.d["stats"].get("settled_every"), 3)
        self.assertEqual(self.s.state.d["anomalies"], [])

    def test_reconcile_repairs_a_job_left_on_a_spent_cell(self):
        self.every_chain()
        j = self.s.state.d["jobs"]["j1"]
        # as 0.1.0 left it: run 1 applied, runs 2 and 3 (same scan) missed, scanned past them
        j["outpoint"], j["capacity"] = h(10) + ":0x1", int(self.rpc.txs[h(10)]["tx"]["outputs"][1]["capacity"], 16)
        j["settlements"] = [{"tx": h(10), "block": 905, "runner": "x", "tip": 1}]
        self.s.state.d["scan_from"] = 1001
        self.assertTrue(self.s.reconcile(self.rpc.tip_n))
        self.assertEqual(j["state"], "settled")
        self.assertEqual(len(j["settlements"]), 3)
        self.assertEqual(self.s.state.d["anomalies"], [])
        self.assertEqual(self.s.state.d["warnings"][-1]["kind"], "job_reconciled")

    def test_scan_stops_at_the_indexer_tip(self):
        self.every_chain()
        self.s.state.d["scan_from"] = 901
        self.rpc.idx_tip = 907
        self.s.follow(self.rpc.tip_n)
        self.assertEqual(self.s.state.d["scan_from"], 908)
        self.assertEqual(len(self.s.state.d["jobs"]["j1"]["settlements"]), 1)
        self.rpc.idx_tip = None
        self.s.follow(self.rpc.tip_n)
        self.assertEqual(self.s.state.d["jobs"]["j1"]["state"], "settled")

    def test_slow_creation_is_kept_resent_and_adopted_if_dropped(self):
        o, d = self.job_cell(300 * CKB, mode="fail", runs=1, trigger="on_demand", tvalue=0, expiry=950)
        self.rpc.add_tx(h(50), [], [{"capacity": hex(10000 * CKB), "lock": self.s.lock, "type": None}], ["0x"], 500)
        tx = self.rpc.add_tx(h(2), [(h(50), 0)], [o], [d], 0, status="unknown")
        now = time.time()
        self.s.state.d["pending"][h(2)] = {"inputs": [h(50) + ":0x0"], "label": "create_fail", "tx": tx,
                                          "at": now - 9600, "sent_at": now - 9600}
        self.s.state.d["jobs"]["f1"] = {"id": "f1", "kind": "fail", "outpoint": h(2) + ":0x0", "state": "open",
                                        "expiry": 950, "runs": 1, "settlements": [],
                                        "registry": self.s.dep["registry_type_hash"]}
        self.s.refresh_pending()  # 2 h 40 min, inputs live: kept and re-broadcast, not dropped
        self.assertIn(h(2), self.s.state.d["pending"])
        self.assertEqual(len(self.rpc.sent), 1)
        self.assertIn("f1", self.s.state.d["jobs"])
        # it was dropped anyway (6 h), then landed: the live cell is adopted and refunded on expiry
        self.s.state.d["pending"][h(2)]["at"] = now - 7 * 3600
        self.s.refresh_pending()
        self.assertNotIn("f1", self.s.state.d["jobs"])
        self.rpc.txs[h(2)].update(status="committed", block=960)
        self.s.adopt_orphans(self.rpc.tip_n)
        adopted = [j for j in self.s.state.d["jobs"].values() if j.get("adopted")]
        self.assertEqual(len(adopted), 1)
        a = adopted[0]
        self.assertEqual((a["kind"], a["expect"], a["expiry"], a["outpoint"]), ("fail", "never", 950, h(2) + ":0x0"))
        kinds = [w["kind"] for w in self.s.state.d["warnings"]]
        self.assertIn("tx_dropped", kinds)
        self.assertIn("job_adopted", kinds)
        self.s.adopt_orphans(self.rpc.tip_n)  # idempotent
        self.assertEqual(len([j for j in self.s.state.d["jobs"].values() if j.get("adopted")]), 1)

    def test_input_spent_elsewhere_drops_the_pending_tx(self):
        self.rpc.add_tx(h(50), [], [{"capacity": hex(100 * CKB), "lock": self.s.lock, "type": None}], ["0x"], 500)
        self.rpc.add_tx(h(51), [(h(50), 0)], [], [], 600)  # another tx spent the input
        self.s.state.d["pending"][h(3)] = {"inputs": [h(50) + ":0x0"], "label": "create_ok", "at": time.time() - 700}
        self.s.refresh_pending()
        self.assertNotIn(h(3), self.s.state.d["pending"])

    def test_landed_expired_is_a_warning(self):
        o, d = self.job_cell(300 * CKB, mode="fail", runs=1, trigger="on_demand", tvalue=0, expiry=950)
        self.rpc.add_tx(h(4), [], [o], [d], 960)
        self.s.state.d["pending"][h(4)] = {"inputs": [], "label": "create_fail", "at": time.time() - 100}
        self.s.state.d["jobs"]["f2"] = {"id": "f2", "kind": "fail", "outpoint": h(4) + ":0x0", "state": "open",
                                        "expiry": 950, "runs": 1, "settlements": []}
        self.s.refresh_pending()
        self.assertEqual(self.s.state.d["jobs"]["f2"]["block"], 960)
        self.assertEqual(self.s.state.d["warnings"][-1]["kind"], "job_landed_expired")


class Contracts071(unittest.TestCase):
    """CSR 0.7.1 redeployed the testnet contracts (8 Dec 2026). New jobs go to the new deployment; a refund there is
    the job input alone with the refund at the job input's index; jobs on the Oct 2026 contracts are still followed
    and refunded the old way."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        cfg = sim.load_config(None)
        cfg["data_dir"] = self.dir
        self.s = sim.Sim(cfg)
        self.rpc = FakeRpc()
        self.s.rpc = self.rpc
        self.s.state.d["service"] = {"code_hash": SERVICE}
        self.s.state.d["secp_dep"] = {"tx_hash": h(999), "index": "0x0"}
        self.new = self.s.dep
        self.old = self.s.legacy[0]

    def test_deployments(self):
        self.assertEqual(self.new["registry_type_hash"],
                         "0x8944c8771aa8e69148ac9e52accf9b1507d460a468ce09562cd77e149bcbf4dd")
        self.assertEqual(self.new["scripts"]["job_lock"]["code_hash"],
                         "0x53acb984728884282457ac353173bb806a96e14e26a58d0af6ad23565b5fae2b")
        self.assertEqual(self.old["registry_type_hash"],
                         "0xcbde41dc5ccedda96c6ceaa441317817eb35630859a50f4c8b5fc4a2226173f0")
        self.assertEqual(self.s.job_lock()["args"], self.new["registry_type_hash"])

    def job(self, dep, n, expiry=950, mode="fail"):
        data = sim.encode_job("on_demand", 0, 2 * CKB, 100000, 1000000, sim.sim_payload(mode, b"n" * 8),
                              expiry, self.s.lock_hash, 1)
        cap = 300 * CKB
        o = {"capacity": hex(cap), "lock": self.s.job_lock(dep), "type": self.s.job_type(dep)}
        self.rpc.add_tx(h(n), [], [o], [sim.b2h(data)], 900)
        j = {"id": "j%d" % n, "kind": mode, "mode": mode, "trigger": "on_demand", "tvalue": 0, "runs": 1,
             "runs_done": 0, "tip": 2 * CKB, "max_fee": 100000, "capacity": cap, "expiry": expiry,
             "outpoint": h(n) + ":0x0", "expect": "never" if mode == "fail" else "settle", "state": "open",
             "created": 0, "settlements": [], "fee": 0}
        if dep is self.new:
            j["registry"] = dep["registry_type_hash"]
        self.s.state.d["jobs"][j["id"]] = j
        return j

    def test_refund_on_the_new_contracts(self):
        j = self.job(self.new, 5)
        self.s.refunds(1000)
        self.assertEqual(len(self.rpc.sent), 1)
        tx = self.rpc.sent[0]
        self.assertEqual(len(tx["inputs"]), 1)
        self.assertEqual(tx["inputs"][0], {"since": hex(950), "previous_output": {"tx_hash": h(5), "index": "0x0"}})
        out = tx["outputs"][0]
        fee = j["capacity"] - int(out["capacity"], 16)
        self.assertEqual((out["lock"], out["type"], tx["outputs_data"]), (self.s.lock, None, ["0x"]))
        self.assertTrue(0 < fee <= j["max_fee"])
        self.assertEqual([d["out_point"]["tx_hash"] for d in tx["cell_deps"]],
                         [self.new["scripts"]["job_lock"]["tx_hash"], self.new["scripts"]["job_type"]["tx_hash"]])
        self.assertEqual(j["state"], "refunding")
        # committed: followed as our refund
        th = sim.b2h(sim.tx_hash(tx))
        tx["hash"] = th
        self.rpc.txs[th] = {"tx": tx, "block": 1001, "status": "committed"}
        self.s.state.d["scan_from"] = 1001
        self.rpc.tip_n = 1002
        self.s.follow(1002)
        self.assertEqual(j["state"], "refunded")
        self.assertNotIn("refunded_by_other", self.s.state.d["stats"])
        self.assertEqual(self.s.state.d["anomalies"], [])

    def test_legacy_job_is_refunded_the_old_way(self):
        self.rpc.add_tx(h(50), [], [{"capacity": hex(10000 * CKB), "lock": self.s.lock, "type": None}], ["0x"], 500)
        self.s.free_cells = lambda: [{"out_point": {"tx_hash": h(50), "index": "0x0"}, "capacity": 10000 * CKB}]
        j = self.job(self.old, 6)
        self.assertNotIn("registry", j)  # as runsim <= 0.2.0 stored it
        self.s.refunds(1000)
        tx = self.rpc.sent[0]
        self.assertEqual(len(tx["inputs"]), 2)
        self.assertEqual(tx["inputs"][1]["previous_output"], {"tx_hash": h(6), "index": "0x0"})
        deps = [d["out_point"]["tx_hash"] for d in tx["cell_deps"]]
        self.assertIn(self.old["scripts"]["job_lock"]["tx_hash"], deps)
        self.assertNotIn(self.new["scripts"]["job_lock"]["tx_hash"], deps)

    def test_refund_by_somebody_else(self):
        j = self.job(self.new, 7)
        out = {"capacity": hex(j["capacity"] - 500), "lock": self.s.lock, "type": None}
        tx = self.rpc.add_tx(h(8), [(h(7), 0)], [out], ["0x"], 1001)
        tx["inputs"][0]["since"] = hex(950)
        self.s.state.d["scan_from"] = 1001
        self.rpc.tip_n = 1002
        self.s.follow(1002)
        self.assertEqual(j["state"], "refunded")
        self.assertEqual(self.s.state.d["stats"].get("refunded_by_other"), 1)
        self.assertEqual(self.s.state.d["anomalies"], [])

    def test_old_and_new_jobs_followed_together(self):
        a, b = self.job(self.old, 9, mode="ok"), self.job(self.new, 10, mode="ok")
        for n, dep in ((11, self.old), (12, self.new)):
            self.rpc.add_tx(h(n), [(h(9 if dep is self.old else 10), 0)],
                            [{"capacity": hex(400 * CKB), "lock": self.s.lock, "type": None}], ["0x"], 1001)
            self.rpc.txs[h(n)]["tx"]["inputs"][0]["since"] = hex(950)
        self.s.state.d["scan_from"] = 1001
        self.rpc.tip_n = 1002
        self.s.follow(1002)
        self.assertEqual((a["state"], b["state"]), ("refunded", "refunded"))

    def test_orphan_on_the_old_deployment_keeps_its_deployment(self):
        self.job(self.old, 13)
        del self.s.state.d["jobs"]["j13"]
        self.s.adopt_orphans(1000)
        adopted = [j for j in self.s.state.d["jobs"].values() if j.get("adopted")]
        self.assertEqual(len(adopted), 1)
        self.assertEqual(adopted[0]["registry"], self.old["registry_type_hash"])

    def test_new_jobs_use_the_new_deployment(self):
        self.s.balance = lambda: 100000 * CKB
        self.s.budget_left = lambda: 100000 * CKB
        self.s.build = lambda outs, datas, deps=(): (
            {"version": "0x0", "cell_deps": list(deps), "header_deps": [], "inputs": [], "outputs": outs,
             "outputs_data": datas, "witnesses": []}, [], 1000)
        job, _ = self.s.create_job("ok", "ok", "on_demand", 0, 1, sim.sim_payload("ok", b"n" * 8), 2500, "settle")
        tx = self.rpc.sent[0]
        self.assertEqual(tx["outputs"][0]["lock"]["code_hash"], self.new["scripts"]["job_lock"]["code_hash"])
        self.assertEqual(tx["outputs"][0]["lock"]["args"], self.new["registry_type_hash"])
        self.assertEqual(tx["outputs"][0]["type"]["code_hash"], self.new["scripts"]["job_type"]["code_hash"])
        self.assertEqual(job["registry"], self.new["registry_type_hash"])


if __name__ == "__main__":
    unittest.main()
