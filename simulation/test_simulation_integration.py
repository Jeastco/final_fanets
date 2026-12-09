
"""
SAR-Sec FANET — Consolidated Simulation Integration Test

Tests:
1. ProtocolAdapter
2. AttackAdapter
3. SimulationEngine
4. SimulationResults

Uses controlled mock protocol handlers.
Attack models remain offline and synthetic.
"""

import traceback
from pathlib import Path

passed = []
failed = []


def check(name, function):
    print(f"\n[TEST] {name}")

    try:
        function()
        passed.append(name)
        print(f"[PASS] {name}")

    except Exception as exc:
        failed.append((name, str(exc)))
        print(f"[FAIL] {name}: {exc}")
        traceback.print_exc()


# ---------------------------------------------------------
# IMPORTS
# ---------------------------------------------------------

def test_imports():
    global SimulationConfig
    global create_default_simulation_config
    global create_simulation_context
    global ProtocolAdapter
    global ProtocolPhase
    global AttackAdapter
    global AttackSimulator
    global AttackScenarioRegistry
    global create_default_attack_scenarios
    global SimulationEngine
    global SimulationResults
    global ProtocolPhase

    from simulation.simulation_config import (
        SimulationConfig,
        create_default_simulation_config,
    )

    from simulation.simulation_context import (
        create_simulation_context,
    )

    from simulation.protocol_adapter import (
        ProtocolAdapter,
        ProtocolPhase,
    )

    from simulation.attack_adapter import AttackAdapter

    from attacks.attack_simulator import AttackSimulator

    from attacks.attack_config import (
        AttackScenarioRegistry,
        create_default_attack_scenarios,
    )

    from simulation.simulation_engine import SimulationEngine

    from simulation.simulation_results import (
        SimulationResults,
    )


check("Import all simulation components", test_imports)


# ---------------------------------------------------------
# SHARED CONFIGURATION AND CONTEXT
# ---------------------------------------------------------

def test_configuration():
    global config
    global context

    config = create_default_simulation_config()

    context = create_simulation_context(
        scenario_id="BASELINE",
        repetition=0,
        uav_count=10,
        security_enabled=True,
    )

    assert config is not None
    assert context is not None
    assert len(context.nodes) == 10


check("Configuration and context initialization", test_configuration)


# ---------------------------------------------------------
# PROTOCOL ADAPTER
# ---------------------------------------------------------

def test_protocol_adapter():
    global protocol_adapter

    def registration(context, uav_id, **kwargs):
        return {"success": True}

    def ticketing(context, uav_id, **kwargs):
        return {"success": True}

    def session(context, uav_id, **kwargs):
        return {"success": True}

    def termination(context, uav_id, **kwargs):
        return {"success": True}

    handlers = {
        ProtocolPhase.REGISTRATION: registration,
        ProtocolPhase.TICKETING: ticketing,
        ProtocolPhase.SESSION_ESTABLISHMENT: session,
        ProtocolPhase.SESSION_TERMINATION: termination,
    }

    protocol_adapter = ProtocolAdapter(
        context=context,
        phase_handlers=handlers,
    )

    protocol_adapter.initialize()

    result = protocol_adapter.execute_protocol_cycle(
        "UAV-001",
        terminate_after_session=True,
    )

    assert len(result["phases"]) == 4
    assert all(
        phase["success"] for phase in result["phases"]
    )

    assert result["success"] is True

    state = result["state"]

    assert state["registered"] is True
    assert state["session_established"] is False
    assert state["session_terminated"] is True

    assert protocol_adapter.get_summary()[
        "execution_result_count"
    ] == 4


check("ProtocolAdapter lifecycle", test_protocol_adapter)


# ---------------------------------------------------------
# ATTACK ADAPTER
# ---------------------------------------------------------

def test_attack_adapter():
    global attack_adapter
    global attack_simulator
    global attack_registry

    scenarios = create_default_attack_scenarios()

    if isinstance(scenarios, AttackScenarioRegistry):
        attack_registry = scenarios
    else:
        attack_registry = AttackScenarioRegistry()

        if isinstance(scenarios, dict):
            scenarios = scenarios.values()

        for scenario in scenarios:
            attack_registry.register(scenario)

    attack_simulator = AttackSimulator(
        simulation_config=None,
        scenario_registry=attack_registry,
        simulation_context={},
    )

    attack_adapter = AttackAdapter(
        context=context,
        attack_simulator=attack_simulator,
        scenario_registry=attack_registry,
    )

    summary = attack_adapter.get_summary()

    assert summary is not None
    assert isinstance(summary, dict)

    print(
        "[INFO] Registered attack scenarios:",
        attack_registry.count(),
    )


check("AttackAdapter initialization", test_attack_adapter)


# ---------------------------------------------------------
# SIMULATION ENGINE
# ---------------------------------------------------------

def test_simulation_engine():
    global engine
    global engine_result

    engine = SimulationEngine(
        config=config,
        scenario_id="BASELINE",
        uav_count=10,
        repetition=0,
        security_enabled=True,
    )

    engine_result = engine.run()

    assert engine_result is not None
    assert isinstance(engine_result, dict)

    print("[INFO] Engine result keys:", list(engine_result.keys()))


check("SimulationEngine baseline execution", test_simulation_engine)


# ---------------------------------------------------------
# RESULTS MANAGER
# ---------------------------------------------------------

def test_simulation_results():
    results = SimulationResults(
        output_directory="results/integration_test"
    )

    record = results.add_engine_result(engine_result)

    assert record is not None
    assert len(results.records) == 1

    summary = results.get_summary()

    assert summary["total_simulation_records"] == 1

    json_file = results.export_json()
    csv_file = results.export_csv()
    aggregate_file = results.export_aggregated_csv()

    assert Path(json_file).exists()
    assert Path(csv_file).exists()
    assert Path(aggregate_file).exists()

    print("[INFO] JSON:", json_file)
    print("[INFO] CSV:", csv_file)
    print("[INFO] Aggregated CSV:", aggregate_file)


if "engine_result" in globals():
    check("SimulationResults engine integration", test_simulation_results)
else:
    print("\n[SKIP] SimulationResults engine integration")
    failed.append((
        "SimulationResults engine integration",
        "SimulationEngine did not produce a result."
    ))


# ---------------------------------------------------------
# FINAL REPORT
# ---------------------------------------------------------

print("\n" + "=" * 60)
print("SAR-SEC FANET — SIMULATION INTEGRATION REPORT")
print("=" * 60)

print(f"\nPassed: {len(passed)}")
print(f"Failed: {len(failed)}")

for name in passed:
    print(f"[PASS] {name}")

for name, error in failed:
    print(f"[FAIL] {name}: {error}")

print("\n" + "=" * 60)

if failed:
    print("OVERALL STATUS: INTEGRATION ISSUES DETECTED")
else:
    print("OVERALL STATUS: ALL TESTS PASSED")

print("=" * 60)
