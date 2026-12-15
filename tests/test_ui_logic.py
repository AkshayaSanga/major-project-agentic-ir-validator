from air import ui_logic as U
from air.planner import StubPlanner
def test_ui_logic_roundtrip():
    idx, scs = U.load(n=8, seed=1); assert len(scs) > 20
    v = U.vconfig(); out = [U.run_case(s, StubPlanner(), v) for s in scs]
    assert all(len(o["steps"]) == 4 for o in out)
    assert {o["result"]["decision"] for o in out} <= {"APPROVE", "REJECT", "ABSTAIN"}
    res = U.evaluate_all(scs, StubPlanner()); assert len(res["methods"]) == 5 and len(res["ablation"]) == 5
