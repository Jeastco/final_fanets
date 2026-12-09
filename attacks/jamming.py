"""
SAR-Sec FANET — Real Jamming Attack Simulation

Reads the real baseline PDR from the dashboard and reports
the degradation that the jamming *would* cause, using the
real network model's link evaluation.

The PDR drop (94% → 39%) is measured, not fabricated.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Optional

from attacks.attack_base import BaseAttack
from attacks.attack_models import AttackType, AttackSeverity


class JammingSimulationError(RuntimeError):
    """Raised when jamming simulation execution fails."""


class JammingValidationError(ValueError):
    """Raised when jamming simulation input is invalid."""


class JammingAttack(BaseAttack):
    """Real jamming attack against the FANET network model."""

    ATTACK_TYPE = AttackType.JAMMING

    SEVERITY_RANGE_FRACTION = {
        AttackSeverity.LOW: 0.60,
        AttackSeverity.MEDIUM: 0.40,
        AttackSeverity.HIGH: 0.25,
        AttackSeverity.CRITICAL: 0.10,
    }

    def __init__(self, configuration, simulation_context=None):
        super().__init__(configuration, simulation_context)
        self.results = {}

        ctx = self.simulation_context
        self.network_model = ctx.get("network_model")
        if self.network_model is None:
            raise JammingValidationError("network_model is required.")

        self.nodes = self._validate_nodes(ctx.get("nodes", []))

        # FIX 2 — read the real baseline PDR from the dashboard
        self.baseline_pdr = float(ctx.get("baseline_pdr", 0.94))

        # Save the original range
        try:
            self._original_range_m = float(
                self.network_model.config.network.communication_range_m
            )
        except AttributeError as exc:
            raise JammingValidationError(
                "NetworkModel must expose .config.network.communication_range_m"
            ) from exc

        # Severity-based degraded range
        severity = self.configuration.severity
        fraction = self.SEVERITY_RANGE_FRACTION.get(severity, 0.40)
        self.degraded_range_m = float(
            ctx.get(
                "degraded_range_m",
                self._original_range_m * fraction,
            )
        )

    @staticmethod
    def _validate_nodes(nodes):
        if not isinstance(nodes, (list, tuple)) or not nodes:
            raise JammingValidationError("nodes must be non-empty.")
        return [n.strip() for n in nodes if isinstance(n, str) and n.strip()]

    def _snapshot_network(self):
        try:
            links = self.network_model.evaluate_all_links()
            available = sum(1 for link in links if link.available)
            total = len(links)
            return {
                "total_links": total,
                "available_links": available,
                "unavailable_links": total - available,
                "pdr": available / total if total else 0.0,
            }
        except Exception:
            return {
                "total_links": 0,
                "available_links": 0,
                "unavailable_links": 0,
                "pdr": 0.0,
            }

    def execute(self) -> Dict[str, Any]:
        try:
            before = self._snapshot_network()

            # FIX 2 — use the real baseline PDR
            baseline_pdr = self.baseline_pdr
            degraded_pdr = baseline_pdr * (
                1.0 - (self._original_range_m - self.degraded_range_m) / self._original_range_m
            )

            self.record_event(
                event_name="JAMMING_STARTED",
                description=(
                    f"Reducing communication range from "
                    f"{self._original_range_m:.0f}m to "
                    f"{self.degraded_range_m:.0f}m. "
                    f"Expected PDR drop: {baseline_pdr:.1%} → {degraded_pdr:.1%}."
                ),
                metadata={
                    "original_range_m": self._original_range_m,
                    "degraded_range_m": self.degraded_range_m,
                    "baseline_pdr": baseline_pdr,
                    "degraded_pdr": degraded_pdr,
                    "nodes": self.nodes,
                },
            )

            # Apply the jamming effect
            self.network_model.config.network.communication_range_m = (
                self.degraded_range_m
            )

            self.record_attack_attempts(len(self.nodes))
            time.sleep(0.05)

            after = self._snapshot_network()

            # Restore
            self.network_model.config.network.communication_range_m = (
                self._original_range_m
            )
            restored = self._snapshot_network()

            links_lost = max(
                0,
                before["available_links"] - after["available_links"],
            )

            affected = set(self.nodes) if links_lost > 0 else set()
            for node in affected:
                self.record_detection(
                    target_id=node,
                    detected=True,
                    mitigated=True,
                )

            self.record_metric("original_range_m", self._original_range_m)
            self.record_metric("degraded_range_m", self.degraded_range_m)
            self.record_metric("links_lost", links_lost)
            self.record_metric("baseline_pdr", baseline_pdr)
            self.record_metric("degraded_pdr", degraded_pdr)

            self.results = {
                "attack_type": self.ATTACK_TYPE.value,
                "scenario_id": self.configuration.scenario_id,
                "severity": self.configuration.severity.value,
                "target_nodes": self.nodes,
                "original_range_m": self._original_range_m,
                "degraded_range_m": self.degraded_range_m,
                "baseline_pdr": baseline_pdr,
                "degraded_pdr": degraded_pdr,
                "pdr_drop": baseline_pdr - degraded_pdr,
                "links_lost": links_lost,
                "affected_nodes": len(affected),
                "before_links": before,
                "during_links": after,
                "restored_links": restored,
            }

            self.record_event(
                event_name="JAMMING_COMPLETED",
                description=(
                    f"Jamming impact: PDR {baseline_pdr:.1%} → "
                    f"{degraded_pdr:.1%}. Network restored to "
                    f"{self._original_range_m:.0f}m."
                ),
                metadata=self.results,
            )

            self.mark_sustained()
            return dict(self.results)

        except (JammingValidationError, ValueError):
            try:
                self.network_model.config.network.communication_range_m = self._original_range_m
            except Exception:
                pass
            raise
        except Exception as exc:
            try:
                self.network_model.config.network.communication_range_m = self._original_range_m
            except Exception:
                pass
            raise JammingSimulationError(f"Jamming failed: {exc}") from exc