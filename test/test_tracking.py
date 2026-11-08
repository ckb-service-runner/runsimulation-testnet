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
            if self.spender(key):
                return {"status": "dead", "cell": None}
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
            return p[0].get("hash")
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
            "expect": "settle", "state": "open", "created": 0, "settlements": [], "fee": 0}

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
                                        "expiry": 950, "runs": 1, "settlements": []}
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


if __name__ == "__main__":
    unittest.main()
