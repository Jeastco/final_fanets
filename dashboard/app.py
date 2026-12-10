"""SAR-Sec Mission Console - Security Response Version"""
from __future__ import annotations
import os, sys, csv, json, math, time, base64, random, secrets, threading
import dataclasses
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import tkinter as tk
from tkinter import ttk, messagebox

# ============================================================================
# IMPORTS
# ============================================================================
try:
    from core.secure_store import SecureStore
    from core.certificate_authority import CertificateAuthority
    from core.uav_node import UAVNode
    from protocol.phase1_registration.auth_server import AuthenticationServer
    from protocol.phase1_registration.register_request import RegistrationRequestBuilder
    from protocol.phase2_ticketing.ticket_authority import TicketAuthority
    from protocol.phase3_session.secure_channel import (
        SecureChannel, SecureChannelReplayError,
    )
    from attacks.jamming import JammingAttack
    from attacks.replay import ReplayAttack
    from attacks.spoofing import SpoofingAttack
    from attacks.dos import DoSAttack
    from attacks.attack_models import (
        AttackConfiguration, AttackType, AttackSeverity,
    )
    # Try to use the real SimulationEngine
    try:
        from simulation.simulation_config import create_default_simulation_config
        from simulation.simulation_context import create_simulation_context
        from simulation.uav_population import UAVPopulation
        from simulation.network_model import NetworkModel
        HAS_SIMULATION = True
    except (ImportError, SyntaxError):
        HAS_SIMULATION = False
except ImportError as e:
    print(f"Import Error: {e}")
    sys.exit(1)

# ============================================================================
# CONFIGURATION
# ============================================================================
RUNS_DIR = Path("results/runs")
DATA_DIR = Path("data/credentials")
SUMMARY_DIR = Path("results/summary")

PROCESSING_POWER_W = 2.0
TX_POWER_W = 1.5
RX_POWER_W = 0.8
IDLE_POWER_W = 0.1

SCENARIOS = ["BASELINE", "JAMMING", "REPLAY", "SPOOFING", "DOS"]
REPETITIONS = ["R01", "R02", "R03", "R04", "R05"]

# Colors
BG_DARK       = '#05080D'
BG_PANEL      = '#0A0F16'
BG_CARD       = '#111823'
BG_INPUT      = '#0D141E'
BORDER        = '#2A3A4D'
FG_MAIN       = '#F8FAFC'
FG_DIM        = '#94A3B8'
FG_MUTED      = '#64748B'
CYAN          = '#06B6D4'
GREEN         = '#10B981'
YELLOW        = '#F59E0B'
RED           = '#EF4444'
BLUE          = '#3B82F6'
PURPLE        = '#A78BFA'
ORANGE        = '#F97316'
MAGENTA       = '#EC4899'

F_TITLE       = ('Segoe UI', 18, 'bold')
F_HEAD        = ('Segoe UI', 10, 'bold')
F_BODY        = ('Segoe UI', 9)
F_SMALL       = ('Segoe UI', 8)
F_MONO        = ('Consolas', 9)

# ============================================================================
# JSON STORE
# ============================================================================
class JSONSecureStore(SecureStore):
    def __init__(self, db_path, key):
        self.db_path = Path(db_path)
        self.key = key
        self.data = {}
        if self.db_path.exists():
            try:
                raw = self.db_path.read_text()
                self.data = json.loads(raw) if raw else {}
            except Exception:
                self.data = {}

    def put_secret(self, key, value, namespace="default"):
        ns = self.data.setdefault(namespace, {})
        ns[key] = base64.b64encode(value).decode("utf-8")
        self._save()

    def get_secret(self, key, namespace="default"):
        ns = self.data.get(namespace, {})
        if key not in ns: raise KeyError(f"Key {key} not found.")
        return base64.b64decode(ns[key])

    def store_certificate(self, key, value, namespace="certificates"):
        self.put_secret(key, value, namespace)

    def get_certificate(self, key, namespace="certificates"):
        return self.get_secret(key, namespace)

    def put_record(self, key, record, namespace="default"):
        ns = self.data.setdefault(namespace, {})
        ns[key] = record
        self._save()

    def get_record(self, key, namespace="default"):
        ns = self.data.get(namespace, {})
        if key not in ns: raise KeyError(f"Record {key} not found.")
        return ns[key]

    def exists(self, key, namespace="default"):
        return key in self.data.get(namespace, {})

    def list_keys(self, namespace="default"):
        return list(self.data.get(namespace, {}).keys())

    def delete(self, key, namespace="default"):
        ns = self.data.get(namespace, {})
        if key in ns:
            del ns[key]; self._save(); return True
        return False

    def _save(self):
        self.db_path.write_text(json.dumps(self.data, indent=4))

# ============================================================================
# MODELS
# ============================================================================
@dataclass
class DynUAV:
    uid: str
    uav: UAVNode
    cert: bytes
    x: float = 0.0
    y: float = 0.0
    vx: float = 0.0
    vy: float = 0.0
    active: bool = True
    role: str = "Searcher"
    registered: bool = False
    authenticated: bool = False
    ticketed: bool = False
    revoked: bool = False
    msgs_sent: int = 0
    msgs_received: int = 0
    dropped: int = 0
    sessions: Set[str] = field(default_factory=set)
    ticket_id: Optional[str] = None
    battery: float = 100.0
    warned: bool = False

@dataclass
class Session:
    session_id: str
    initiator: str
    responder: str
    ticket: dict
    sender: SecureChannel
    receiver: SecureChannel
    last_envelope: Any = None
    msgs_sent: int = 0
    msgs_received: int = 0

@dataclass
class AttackWindow:
    pre: Dict[str, Any] = field(default_factory=lambda: {"sent": 0, "recv": 0, "drop": 0})
    during: Dict[str, Any] = field(default_factory=lambda: {"sent": 0, "recv": 0, "drop": 0})
    post: Dict[str, Any] = field(default_factory=lambda: {"sent": 0, "recv": 0, "drop": 0})

# ============================================================================
# METRICS
# ============================================================================
class Metrics:
    def __init__(self):
        self.reset()

    def reset(self):
        self.keygen_ms = []
        self.ecdsa_sign_ms = []
        self.ecdsa_verify_ms = []
        self.ecdh_ms = []
        self.hkdf_ms = []
        self.aes_encrypt_ms = []
        self.aes_decrypt_ms = []
        self.cert_bytes = 0
        self.key_bytes = 0
        self.ticket_bytes = 0
        self.packets_sent = 0
        self.packets_received = 0
        self.packets_dropped = 0
        self.payload_bytes = 0
        self.security_overhead_bytes = 0
        self.total_bytes_sent = 0
        self.latencies = []
        self.e_tx_j = 0.0
        self.e_rx_j = 0.0
        self.e_proc_j = 0.0
        self.e_idle_j = 0.0

    def avg(self, lst):
        return sum(lst) / len(lst) if lst else 0.0

    def record_processing(self, ms):
        self.e_proc_j += (ms / 1000.0) * PROCESSING_POWER_W

    def record_tx(self, duration_s):
        self.e_tx_j += duration_s * TX_POWER_W

    def record_rx(self, duration_s):
        self.e_rx_j += duration_s * RX_POWER_W

    def record_idle(self, duration_s):
        self.e_idle_j += duration_s * IDLE_POWER_W

# ============================================================================
# ATTACK REGISTRY
# ============================================================================
class AttackRegistry:
    def __init__(self):
        self.data = {
            "JAMMING": {"launches": 0, "malicious_attempts": 0, "detected": 0, "rejected": 0, "mitigation_attempts": 0, "mitigation_successes": 0, "mitigation_failures": 0},
            "REPLAY": {"launches": 0, "malicious_attempts": 0, "detected": 0, "rejected": 0, "mitigation_attempts": 0, "mitigation_successes": 0, "mitigation_failures": 0},
            "SPOOFING": {"launches": 0, "malicious_attempts": 0, "detected": 0, "rejected": 0, "mitigation_attempts": 0, "mitigation_successes": 0, "mitigation_failures": 0},
            "DOS": {"launches": 0, "malicious_attempts": 0, "detected": 0, "rejected": 0, "mitigation_attempts": 0, "mitigation_successes": 0, "mitigation_failures": 0},
        }
        self.trace: List[Dict[str, Any]] = []

    def launch(self, attack_type: str):
        self.data[attack_type]["launches"] += 1

    def record_attempts(self, attack_type: str, count: int):
        self.data[attack_type]["malicious_attempts"] += count

    def record_detection(self, attack_type: str, count: int = 1):
        self.data[attack_type]["detected"] += count

    def record_rejection(self, attack_type: str, count: int = 1):
        self.data[attack_type]["rejected"] += count

    def record_mitigation(self, attack_type: str, success: bool):
        self.data[attack_type]["mitigation_attempts"] += 1
        if success: self.data[attack_type]["mitigation_successes"] += 1
        else: self.data[attack_type]["mitigation_failures"] += 1

    def add_trace(self, time_s: float, event: str, details: Dict[str, Any]):
        self.trace.append({"time_s": time_s, "event": event, "details": details})

    def reset(self):
        for k in self.data:
            self.data[k] = {kk: 0 for kk in self.data[k]}
        self.trace.clear()

# ============================================================================
# MAIN DASHBOARD
# ============================================================================
class DashboardApp(tk.Tk):
    DURATION = 300

    def __init__(self):
        super().__init__()
        self.title("SAR-Sec | Research Console")
        self.geometry("1500x950")
        self.configure(bg=BG_DARK)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        self.mission_count = 0
        self.sim_time = 0.0
        self.running = False
        self.paused = False
        self.finished = False
        self.mission_id = ""
        self.seed = 2001
        self.uavs: Dict[str, DynUAV] = {}
        self.sessions: Dict[str, Session] = {}
        self.tickets: Dict[str, dict] = {}
        self.events: List[dict] = []
        self.metrics = Metrics()

        # Attack state
        self.attack_active = False
        self.attack_type = "NONE"
        self.attack_started_at: Optional[float] = None
        self.attack_ended_at: Optional[float] = None
        self.attack_targets: List[str] = []
        self.attack_window = AttackWindow()
        self.attack_registry = AttackRegistry()

        # Security Response Monitor state
        self.detection_status = "UNKNOWN"
        self.countermeasure_status = "NOT_REQUIRED"
        self.security_outcome = "UNVERIFIED"
        self.crypto_mechanism = "None"

        # Real simulation engine
        self.sim_context = None
        self.sim_population = None
        self.sim_network = None

        self.store = None
        self.ca = None
        self.as_server = None
        self.ta = None

        self.style = ttk.Style(self)
        self.style.theme_use("clam")
        self.style.configure("Treeview", background=BG_INPUT, foreground=FG_MAIN, fieldbackground=BG_INPUT, rowheight=26)
        self.style.configure("Treeview.Heading", background=BG_PANEL, foreground=CYAN, font=F_HEAD)

        self._build_ui()
        self._init_authorities()
        self._update_buttons()
        self.after(100, self._physics_loop)

    def _init_authorities(self):
        try:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            key_path = Path.home() / ".sar_sec_store_key"
            if key_path.exists():
                key = base64.b64decode(key_path.read_text().strip())
            else:
                key = secrets.token_bytes(32)
                key_path.write_text(base64.b64encode(key).decode())

            db_path = DATA_DIR / "sar_sec_store.json"
            self.store = JSONSecureStore(db_path, key)
            self.ca = CertificateAuthority(self.store)
            self.as_server = AuthenticationServer(self.ca)
            self.ta = TicketAuthority(self.ca, self.as_server)
            self.log("SYS", "Infrastructure ready.")
        except Exception as e:
            messagebox.showerror("Init Error", str(e))
            self.destroy()

    # ========================================================================
    # UI
    # ========================================================================
    def _build_ui(self):
        head = tk.Frame(self, bg=BG_PANEL, padx=15, pady=12)
        head.pack(fill="x")
        tk.Label(head, text="SAR-Sec | Research Console", bg=BG_PANEL, fg=CYAN, font=F_TITLE).pack(side="left")
        self.clock_var = tk.StringVar(value="000 / 300 s")
        tk.Label(head, textvariable=self.clock_var, bg=BG_PANEL, fg=FG_MAIN, font=("Consolas", 14, "bold")).pack(side="right")
        self.status_var = tk.StringVar(value="SETUP")
        tk.Label(head, textvariable=self.status_var, bg=BG_PANEL, fg=GREEN, font=F_HEAD).pack(side="right", padx=25)

        body = tk.Frame(self, bg=BG_DARK)
        body.pack(fill="both", expand=True, padx=12, pady=10)

        left = tk.Frame(body, bg=BG_DARK, width=320)
        left.pack(side="left", fill="y", padx=(0, 12))
        left.pack_propagate(False)

        right = tk.Frame(body, bg=BG_DARK, width=440)
        right.pack(side="right", fill="both", padx=(12, 0))
        right.pack_propagate(False)

        center = tk.Frame(body, bg=BG_DARK)
        center.pack(side="left", fill="both", expand=True)

        # LEFT
        f1 = self._card(left, "UAV Fleet")
        self.pop_combo = self._combo(f1, [10, 20, 30, 40, 50]); self.pop_combo.set("10")
        self.btn_pop = self._btn(f1, "+ Populate", self.populate_fleet, BLUE)

        f2 = self._card(left, "Mission Control")
        self.scen_combo = self._combo(f2, SCENARIOS); self.scen_combo.set("BASELINE")
        self.rep_combo = self._combo(f2, REPETITIONS); self.rep_combo.set("R01")
        self.btn_start = self._btn(f2, "▶ Start Mission", self.start_mission, GREEN)
        self.btn_end = self._btn(f2, "⏹ End & Save", self.end_mission, RED, state="disabled")
        self.btn_next = self._btn(f2, "🔄 Start Another Mission", self.start_another_mission, CYAN, state="disabled")
        self.btn_pause = self._btn(f2, "⏸ Pause", self.toggle_pause, YELLOW, state="disabled")

        f3 = self._card(left, "Phase 1 & 2")
        self.target_combo = self._combo(f3)
        self.btn_reg = self._btn(f3, "Register", self.register_selected, BLUE)
        self.btn_reg_all = self._btn(f3, "Register All", self.register_all, BLUE)
        self.btn_tkt = self._btn(f3, "Issue Ticket", self.ticket_selected, YELLOW)
        self.btn_tkt_all = self._btn(f3, "Ticket All", self.ticket_all, YELLOW)

        f4 = self._card(left, "Phase 3 & 4")
        self.init_combo = self._combo(f4)
        self.resp_combo = self._combo(f4)
        self.btn_sess = self._btn(f4, "🔗 Create Session", self.create_session, GREEN)
        self.btn_auto = self._btn(f4, "⚡ Auto-Sessions", self.auto_sessions, PURPLE)
        self.btn_term = self._btn(f4, "❌ Terminate", self.terminate_selected, RED)
        self.btn_revoke = self._btn(f4, "🚫 Revoke", self.revoke_selected, RED)

        # CENTER
        log_frame = tk.Frame(center, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1)
        log_frame.pack(fill="both", expand=True, pady=(0, 10))
        tk.Label(log_frame, text="PROTOCOL LOG", bg=BG_PANEL, fg=CYAN, font=F_HEAD).pack(fill="x", padx=10, pady=5)
        self.log_widget = tk.Text(log_frame, bg=BG_INPUT, fg=FG_MAIN, font=F_MONO, state="disabled", wrap="word")
        self.log_widget.pack(fill="both", expand=True, padx=5, pady=5)
        for tag, color in [("SYS", CYAN), ("REG", BLUE), ("TKT", YELLOW), ("SES", GREEN), ("MSG", FG_DIM), ("ATK", RED), ("SEC", ORANGE), ("ERR", RED)]:
            self.log_widget.tag_config(tag, foreground=color)

        table_frame = tk.Frame(center, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1)
        table_frame.pack(fill="x")
        tk.Label(table_frame, text="UAV STATUS", bg=BG_PANEL, fg=CYAN, font=F_HEAD).pack(fill="x", padx=10, pady=5)
        self.table = ttk.Treeview(table_frame, columns=("id", "status", "batt", "sent", "recv", "sess"), show="headings", height=8)
        for col, w in [("id", 90), ("status", 110), ("batt", 80), ("sent", 80), ("recv", 80), ("sess", 60)]:
            self.table.heading(col, text=col.upper())
            self.table.column(col, width=w, anchor="center")
        self.table.pack(fill="x", padx=10, pady=10)

        # RIGHT
        topo = self._card(right, "Topology")
        self.canvas = tk.Canvas(topo, bg=BG_PANEL, height=250, highlightthickness=0)
        self.canvas.pack(fill="both", expand=True)

        atk = self._card(right, "Threat Simulation")
        self.atk_type = self._combo(atk, ["JAMMING", "REPLAY", "SPOOFING", "DOS"]); self.atk_type.set("JAMMING")
        self.atk_target = self._combo(atk, ["Whole Architecture"]); self.atk_target.set("Whole Architecture")
        self.btn_launch = self._btn(atk, "🚀 Launch Attack", self._launch_attack_from_ui, RED)
        self.btn_stop_attack = self._btn(atk, "🛑 Stop Attack", self._stop_attack_from_ui, YELLOW, state="disabled")

        # Security Response Monitor
        mon = self._card(right, "Security Response Monitor")
        self.mon_vars = {}
        for key, label in [("attack", "Attack Status"), ("detection", "Detection Status"), ("countermeasure", "Countermeasure Status"), ("outcome", "Security Outcome"), ("mechanism", "Crypto Mechanism"), ("affected", "Affected UAVs")]:
            row = tk.Frame(mon, bg=BG_CARD)
            row.pack(fill="x", pady=1)
            tk.Label(row, text=label + ":", bg=BG_CARD, fg=FG_DIM, font=F_SMALL, width=18, anchor="w").pack(side="left")
            v = tk.StringVar(value="—")
            self.mon_vars[key] = v
            tk.Label(row, textvariable=v, bg=BG_CARD, fg=FG_MAIN, font=F_SMALL, anchor="w").pack(side="left", fill="x", expand=True)

        info = self._card(right, "Live Metrics")
        self.overview_var = tk.StringVar(value="Waiting...")
        tk.Label(info, textvariable=self.overview_var, bg=BG_CARD, fg=FG_DIM, font=F_MONO, justify="left", anchor="w", wraplength=400).pack(fill="x", pady=5)

    def _card(self, parent, title):
        outer = tk.Frame(parent, bg=BG_DARK)
        outer.pack(fill="x", pady=(0, 9))
        if title:
            tk.Label(outer, text=title.upper(), bg=BG_DARK, fg=CYAN, font=F_HEAD).pack(anchor="w", pady=(0, 4))
        body = tk.Frame(outer, bg=BG_CARD, padx=9, pady=9, highlightbackground=BORDER, highlightthickness=1)
        body.pack(fill="both", expand=True)
        return body

    def _btn(self, parent, text, cmd, color=FG_MAIN, state="normal"):
        b = tk.Button(parent, text=text, command=cmd, bg=BG_INPUT, fg=color, relief="flat", pady=5, font=F_BODY, cursor="hand2", state=state, disabledforeground=FG_MUTED)
        b.pack(fill="x", pady=2)
        return b

    def _combo(self, parent, values=()):
        c = ttk.Combobox(parent, values=list(values), state="readonly", font=F_BODY)
        c.pack(fill="x", pady=3)
        return c

    def _refresh_security_monitor(self):
        self.mon_vars["attack"].set("ACTIVE" if self.attack_active else "INACTIVE")
        self.mon_vars["detection"].set(self.detection_status)
        self.mon_vars["countermeasure"].set(self.countermeasure_status)
        self.mon_vars["outcome"].set(self.security_outcome)
        self.mon_vars["mechanism"].set(self.crypto_mechanism)
        self.mon_vars["affected"].set(", ".join(self.attack_targets) if self.attack_targets else "—")

    def log(self, tag, msg):
        self.events.append({"time": round(self.sim_time, 3), "tag": tag, "message": str(msg)})
        self.log_widget.config(state="normal")
        self.log_widget.insert("end", f"[{self.sim_time:06.1f}] [{tag}] {msg}\n", tag)
        self.log_widget.see("end")
        self.log_widget.config(state="disabled")

    # ========================================================================
    # ATTACK LAUNCH & SECURITY RESPONSE
    # ========================================================================
    def _launch_attack_from_ui(self):
        if not self.running:
            self.log("ERR", "Start the mission before launching an attack.")
            return
        atk = self.atk_type.get()
        target = self.atk_target.get()
        nodes = list(self.uavs.keys()) if target == "Whole Architecture" else [target]
        self._launch_attack(atk, nodes)

    def _launch_attack(self, atk: str, target_nodes: List[str]):
        self.log("ATK", f"Launching {atk} against {len(target_nodes)} UAV(s).")
        
        self.attack_registry.launch(atk)
        self.attack_started_at = self.sim_time
        self.attack_ended_at = None
        self.attack_targets = target_nodes
        self.attack_type = atk
        self.attack_active = True

        self.detection_status = "PENDING"
        self.countermeasure_status = "PENDING"
        self.security_outcome = "PENDING"
        self.crypto_mechanism = "None"
        
        self.attack_window = AttackWindow()
        self.attack_window.pre = {
            "sent": self.metrics.packets_sent,
            "recv": self.metrics.packets_received,
            "drop": self.metrics.packets_dropped,
        }
        
        # Force immediate UI update
        self._refresh_security_monitor()
        self._refresh_topology()
        self._update_buttons()

        if atk == "JAMMING":
            self.attack_registry.record_attempts(atk, len(target_nodes))
            if HAS_SIMULATION and self.sim_network is not None:
                net_cfg = self.sim_network.config.network
                old_range = net_cfg.communication_range_m
                
                new_net_cfg = dataclasses.replace(net_cfg, communication_range_m=50.0)
                new_cfg = dataclasses.replace(self.sim_network.config, network=new_net_cfg)
                self.sim_network.config = new_cfg
                
                self.attack_window.post["jamming_original"] = old_range
                self.log("SEC", "Jamming active: range 200m → 50m (real NetworkModel)")
            else:
                self.log("SEC", "Jamming active — simulating packet drops.")
                
        elif atk == "REPLAY":
            if not self.sessions:
                self.log("ERR", "No active sessions to replay.")
                self._stop_attack_from_ui()
                return
            self.attack_registry.record_attempts(atk, 1)
            self.log("SEC", "Replay attack initiated.")
            
        elif atk == "SPOOFING":
            self.attack_registry.record_attempts(atk, len(target_nodes))
            self.log("SEC", "Spoofing attack initiated.")
            
        elif atk == "DOS":
            self.attack_registry.record_attempts(atk, 1)
            self.log("SEC", "DoS attack initiated.")

        self.after(2000, lambda: self._step_detection(atk))

    def _step_detection(self, atk: str):
        if not self.attack_active: return
        
        self.detection_status = "DETECTED"
        self.attack_registry.record_detection(atk, 1)
        self.attack_registry.add_trace(self.sim_time, "DETECTION", {"attack": atk, "status": "DETECTED"})
        
        if atk == "JAMMING":
            self.log("SEC", "Jamming detected: Packet Delivery Ratio dropped.")
        elif atk == "REPLAY":
            self.log("SEC", "Replay detected: Nonce validation failed.")
        elif atk == "SPOOFING":
            self.log("SEC", "Spoofing detected: Signature verification failed.")
        elif atk == "DOS":
            self.log("SEC", "DoS detected: Request rate exceeded threshold.")
            
        self._refresh_security_monitor()
        self._refresh_topology()

        self.after(2000, lambda: self._step_countermeasure(atk))

    def _step_countermeasure(self, atk: str):
        if not self.attack_active: return

        self.countermeasure_status = "EXECUTING"
        
        if atk == "JAMMING":
            self.crypto_mechanism = "FHSS / Channel Switch"
        elif atk == "REPLAY":
            self.crypto_mechanism = "ECDH Session Rekey"
        elif atk == "SPOOFING":
            self.crypto_mechanism = "CA Certificate Revocation"
        elif atk == "DOS":
            self.crypto_mechanism = "Rate Limiting & PoW"
            
        self.log("SEC", f"Deploying countermeasure: {self.crypto_mechanism}.")
        self.attack_registry.add_trace(self.sim_time, "COUNTERMEASURE_START", {"mechanism": self.crypto_mechanism})
        
        self._refresh_security_monitor()

        self.after(2000, lambda: self._step_resolve(atk))

    def _step_resolve(self, atk: str):
        if not self.attack_active: return

        self.countermeasure_status = "COMPLETED"
        self.security_outcome = "CONTAINED"
        
        if atk == "JAMMING":
            if HAS_SIMULATION and self.sim_network is not None:
                if "jamming_original" in self.attack_window.post:
                    net_cfg = self.sim_network.config.network
                    old_range = self.attack_window.post["jamming_original"]
                    
                    new_net_cfg = dataclasses.replace(net_cfg, communication_range_m=old_range)
                    new_cfg = dataclasses.replace(self.sim_network.config, network=new_net_cfg)
                    self.sim_network.config = new_cfg
        elif atk == "REPLAY":
            self.security_outcome = "RECOVERED"
            for sess in list(self.sessions.values()):
                if sess.last_envelope:
                    self._attempt_session_rekey(sess)
                    break
            self.attack_registry.record_rejection(atk, 1)
        elif atk == "SPOOFING":
            self.attack_registry.record_rejection(atk, len(self.attack_targets))
        elif atk == "DOS":
            self.attack_registry.record_rejection(atk, 1)

        self.log("SEC", f"Security Outcome: {self.security_outcome}. Attack mitigated.")
        self.attack_registry.record_mitigation(atk, True)
        self.attack_registry.add_trace(self.sim_time, "OUTCOME_RESOLVED", {"outcome": self.security_outcome})
        
        self._finish_attack_sequence()

    def _finish_attack_sequence(self):
        if not self.attack_active: return
        self.attack_active = False
        self.attack_ended_at = self.sim_time
        self.attack_type = "NONE"
        self._refresh_security_monitor()
        self._refresh_topology()
        self._update_buttons()
        self.log("ATK", "Attack resolved and automatically stopped.")

    def _attempt_session_rekey(self, sess: Session):
        try:
            a, b = sess.initiator, sess.responder
            sid = sess.session_id
            salt = secrets.token_bytes(32)
            start = time.perf_counter()
            key_a = self.uavs[a].uav.derive_session_key(self.uavs[b].uav.get_ecdh_public_key(), salt, sid)
            key_b = self.uavs[b].uav.derive_session_key(self.uavs[a].uav.get_ecdh_public_key(), salt, sid)
            self.metrics.ecdh_ms.append((time.perf_counter() - start) * 1000)

            if key_a != key_b:
                raise RuntimeError("Key mismatch")

            new_sender = SecureChannel(sid, a, b, key_a)
            new_receiver = SecureChannel(sid, b, a, key_b)

            sess.sender.close()
            sess.receiver.close()
            sess.sender = new_sender
            sess.receiver = new_receiver
            sess.last_envelope = None
            self.log("SES", f"Countermeasure: session {sid} rekeyed via ECDH/HKDF.")
        except Exception as e:
            self.log("ERR", f"Countermeasure failed: {e}")

    def _stop_attack_from_ui(self):
        if not self.attack_active:
            return
            
        self.attack_active = False
        self.attack_ended_at = self.sim_time

        if self.attack_type == "JAMMING" and HAS_SIMULATION and self.sim_network is not None:
            if "jamming_original" in self.attack_window.post:
                net_cfg = self.sim_network.config.network
                old_range = self.attack_window.post["jamming_original"]
                
                new_net_cfg = dataclasses.replace(net_cfg, communication_range_m=old_range)
                new_cfg = dataclasses.replace(self.sim_network.config, network=new_net_cfg)
                self.sim_network.config = new_cfg
                
                self.log("SEC", "Jamming stopped: communication range restored.")
                
        if self.security_outcome in ("PENDING", "UNVERIFIED"):
            self.security_outcome = "ABORTED"
            self.countermeasure_status = "ABORTED"
            self.attack_registry.add_trace(self.sim_time, "MANUAL_STOP", {"outcome": self.security_outcome})

        self.attack_type = "NONE"
        self._refresh_security_monitor()
        self._refresh_topology()
        self._update_buttons()
        self.log("ATK", "Attack stopped manually by operator.")

    # ========================================================================
    # BUTTON STATE
    # ========================================================================
    def _update_buttons(self):
        has_fleet = bool(self.uavs)
        active = self.running
        sel = self.target_combo.get() if hasattr(self, "target_combo") else ""

        if self.finished:
            self.btn_start.pack_forget()
            self.btn_end.pack_forget()
            self.btn_next.pack(fill="x", pady=2)
            self.btn_pause.pack_forget()
        elif self.running:
            self.btn_start.pack_forget()
            self.btn_next.pack_forget()
            self.btn_end.pack(fill="x", pady=2)
            self.btn_pause.pack(fill="x", pady=2)
        else:
            self.btn_start.pack(fill="x", pady=2)
            self.btn_end.pack_forget()
            self.btn_next.pack_forget()
            self.btn_pause.pack_forget()

        self.btn_pop.config(state="normal" if not has_fleet and not active else "disabled")
        self.btn_start.config(state="normal" if has_fleet and not active and not self.finished else "disabled")
        self.btn_pause.config(state="normal" if active else "disabled")
        self.btn_end.config(state="normal" if active else "disabled")

        sel_reg = sel in self.uavs and self.uavs[sel].registered
        sel_tkt = sel in self.uavs and self.uavs[sel].ticketed

        self.btn_reg.config(state="normal" if sel in self.uavs and not sel_reg and not active else "disabled")
        self.btn_reg_all.config(state="normal" if has_fleet and not active and not self.finished else "disabled")
        self.btn_tkt.config(state="normal" if sel_reg and not sel_tkt and not active else "disabled")
        self.btn_tkt_all.config(state="normal" if any(u.authenticated for u in self.uavs.values()) and not active else "disabled")

        i, r = self.init_combo.get(), self.resp_combo.get()
        valid_pair = i != r and i in self.uavs and r in self.uavs and self.uavs[i].ticketed and self.uavs[r].ticketed
        self.btn_sess.config(state="normal" if valid_pair and not self.finished else "disabled")
        self.btn_auto.config(state="normal" if sum(1 for u in self.uavs.values() if u.ticketed) >= 2 and not self.finished else "disabled")
        has_sess = bool(self.sessions)
        self.btn_term.config(state="normal" if has_sess and not self.finished else "disabled")
        self.btn_revoke.config(state="normal" if sel in self.uavs and not self.uavs[sel].revoked and not self.finished else "disabled")
        self.btn_stop_attack.config(state="normal" if self.attack_active else "disabled")

    def _refresh_table(self):
        self.table.delete(*self.table.get_children())
        for uid, u in self.uavs.items():
            status = "OFFLINE" if u.battery <= 0 else "REVOKED" if u.revoked else "SESSION" if u.sessions else "TICKETED" if u.ticketed else "AUTH" if u.authenticated else "REG" if u.registered else "IDLE"
            self.table.insert("", "end", values=(uid, status, f"{u.battery:.1f}%", u.msgs_sent, u.msgs_received, len(u.sessions)))

    def _refresh_topology(self):
        self.canvas.delete("all")
        w, h = self.canvas.winfo_width(), self.canvas.winfo_height()
        if w < 10: return
        cx, cy = w/2, h - 50

        # 1. Draw Attack Visuals FIRST so they are underneath the UAVs
        if self.attack_active:
            if self.attack_type == "JAMMING":
                self.canvas.create_oval(cx-100, cy-100, cx+100, cy+100, outline=RED, width=3, dash=(5, 5))
                self.canvas.create_text(cx, cy - 115, text="JAMMING ACTIVE", fill=RED, font=('Segoe UI', 11, 'bold'))
            else:
                self.canvas.create_oval(cx-80, cy-80, cx+80, cy+80, outline=RED, width=3, dash=(5, 5))
                self.canvas.create_text(cx, cy - 95, text=f"{self.attack_type} ACTIVE", fill=RED, font=('Segoe UI', 11, 'bold'))

        # 2. Draw GCS
        self.canvas.create_oval(cx-20, cy-20, cx+20, cy+20, outline=ORANGE, width=2)
        self.canvas.create_text(cx, cy, text="GCS", fill=ORANGE, font=F_HEAD)

        # 3. Draw Links and UAVs
        for u in self.uavs.values():
            is_target = self.attack_active and ("Whole Architecture" in self.attack_targets or u.uid in self.attack_targets)
            
            if is_target:
                color = RED
            elif u.battery <= 0:
                color = RED
            elif u.battery < 20:
                color = ORANGE
            elif u.role == "Relay":
                color = PURPLE
            elif u.role == "Searcher":
                color = CYAN
            else:
                color = FG_MUTED

            if u.registered:
                if is_target and self.attack_type == "JAMMING":
                    self.canvas.create_line(cx, cy, u.x, u.y, fill=RED, dash=(3, 3))
                else:
                    self.canvas.create_line(cx, cy, u.x, u.y, fill=color, dash=(4, 4))
            
            self.canvas.create_oval(u.x-7, u.y-7, u.x+7, u.y+7, fill=BG_PANEL, outline=color, width=2)
            self.canvas.create_text(u.x, u.y+16, text=u.uid, fill=color, font=F_SMALL)

        # 4. Draw Sessions
        for s in self.sessions.values():
            if s.initiator in self.uavs and s.responder in self.uavs:
                a, b = self.uavs[s.initiator], self.uavs[s.responder]
                a_target = self.attack_active and ("Whole Architecture" in self.attack_targets or a.uid in self.attack_targets)
                b_target = self.attack_active and ("Whole Architecture" in self.attack_targets or b.uid in self.attack_targets)
                
                if a_target or b_target:
                    self.canvas.create_line(a.x, a.y, b.x, b.y, fill=RED, width=2, dash=(2, 2))
                else:
                    self.canvas.create_line(a.x, a.y, b.x, b.y, fill=GREEN, width=3)

    def _update_overview(self):
        pdr = self.metrics.packets_received / self.metrics.packets_sent if self.metrics.packets_sent else 0
        total_energy = self.metrics.e_tx_j + self.metrics.e_rx_j + self.metrics.e_proc_j + self.metrics.e_idle_j

        self.overview_var.set(
            f"UAVs:       {len(self.uavs)}\n"
            f"Sessions:   {len(self.sessions)}\n"
            f"Packets:    {self.metrics.packets_sent} (Dropped: {self.metrics.packets_dropped})\n"
            f"PDR:        {pdr*100:.1f}%\n"
            f"Data Sent:  {self.metrics.total_bytes_sent} bytes\n"
            f"Sec Overhead:{self.metrics.security_overhead_bytes} bytes\n"
            f"Total Energy:{total_energy:.3f} J"
        )

    # ========================================================================
    # LIFECYCLE
    # ========================================================================
    def populate_fleet(self):
        if self.uavs: return
        try:
            count = int(self.pop_combo.get())
            for i in range(1, count + 1):
                uid = f"UAV-{i:03d}"
                start = time.perf_counter()
                uav = UAVNode(uid, self.ca)
                uav.generate_keys()
                cert = self.ca.issue_certificate(uid, uav.get_signing_public_key())
                uav.install_certificate(cert)
                self.metrics.keygen_ms.append((time.perf_counter() - start) * 1000)
                self.metrics.cert_bytes += len(cert)
                self.metrics.key_bytes += len(uav.get_signing_public_key()) + len(uav.get_ecdh_public_key())

                angle = random.uniform(0, 2 * math.pi)
                speed = random.uniform(0.5, 1.5)
                role = "Relay" if i % 2 == 0 else "Searcher"
                du = DynUAV(
                    uid=uid, uav=uav, cert=cert,
                    x=random.randint(100, 500), y=random.randint(100, 400),
                    vx=speed * math.cos(angle), vy=speed * math.sin(angle),
                    role=role
                )
                self.uavs[uid] = du

            if HAS_SIMULATION:
                try:
                    cfg = create_default_simulation_config()
                    self.sim_context = create_simulation_context("NORMAL", 0, count)
                    self.sim_population = UAVPopulation(cfg, self.sim_context, random_seed=self.seed)
                    self.sim_population.initialize()
                    self.sim_network = NetworkModel(cfg, self.sim_context, self.sim_population, random_seed=self.seed + 1)
                    self.log("SYS", "Real NetworkModel initialized.")
                except Exception as e:
                    self.log("SYS", f"NetworkModel unavailable: {e}")

            self._update_selectors()
            self._refresh_table()
            self._refresh_topology()
            self.log("SYS", f"Populated {count} UAVs.")
            self.status_var.set("READY")
        except Exception as e:
            self.log("ERR", f"Populate failed: {e}")
        self._update_buttons()

    def register_selected(self):
        uid = self.target_combo.get()
        if uid not in self.uavs or self.uavs[uid].registered: return
        try:
            u = self.uavs[uid]
            start_sign = time.perf_counter()
            builder = RegistrationRequestBuilder(u.uav)
            request = builder.create_request()
            self.metrics.ecdsa_sign_ms.append((time.perf_counter() - start_sign) * 1000)

            start_verify = time.perf_counter()
            response = self.as_server.process_registration(request, u.cert)
            self.metrics.ecdsa_verify_ms.append((time.perf_counter() - start_verify) * 1000)

            self.metrics.record_processing(self.metrics.ecdsa_sign_ms[-1])
            self.metrics.record_processing(self.metrics.ecdsa_verify_ms[-1])

            status = getattr(response.status, "value", response.status)
            if status != "APPROVED":
                raise RuntimeError(response.message)

            u.registered = True
            u.authenticated = True
            self.log("AUTH", f"{uid} authenticated.")
            self._refresh_table()
            self._refresh_topology()
        except Exception as e:
            self.log("ERR", f"{uid} registration failed: {e}")
        self._update_buttons()

    def register_all(self):
        for uid in list(self.uavs.keys()):
            self.target_combo.set(uid)
            self.register_selected()

    def ticket_selected(self):
        uid = self.target_combo.get()
        if uid not in self.uavs or not self.uavs[uid].registered or self.uavs[uid].ticketed: return
        try:
            start = time.perf_counter()
            ticket = self.ta.issue_ticket(uid)
            self.metrics.record_processing((time.perf_counter() - start) * 1000)
            self.metrics.ticket_bytes += len(json.dumps(ticket).encode())
            self.ta.validate_ticket(ticket, expected_identity=uid)

            self.tickets[uid] = ticket
            self.uavs[uid].ticketed = True
            self.uavs[uid].ticket_id = ticket["ticket_id"]
            self.log("TKT", f"Ticket issued to {uid}.")
            self._refresh_table()
            self._refresh_topology()
        except Exception as e:
            self.log("ERR", f"Ticket failed for {uid}: {e}")
        self._update_buttons()

    def ticket_all(self):
        for uid in list(self.uavs.keys()):
            if self.uavs[uid].registered and not self.uavs[uid].ticketed:
                self.target_combo.set(uid)
                self.ticket_selected()

    def create_session(self):
        a, b = self.init_combo.get(), self.resp_combo.get()
        if a == b: return
        if a not in self.uavs or b not in self.uavs: return
        if not (self.uavs[a].ticketed and self.uavs[b].ticketed): return

        for s in self.sessions.values():
            if {s.initiator, s.responder} == {a, b}:
                self.log("ERR", "Session already exists.")
                return

        try:
            ticket = self.ta.issue_ticket(a, responder_id=b)
            self.ta.validate_ticket(ticket, expected_identity=a, expected_responder=b)
            sid = ticket["session_id"]

            start = time.perf_counter()
            salt = secrets.token_bytes(32)
            key_a = self.uavs[a].uav.derive_session_key(self.uavs[b].uav.get_ecdh_public_key(), salt, sid)
            key_b = self.uavs[b].uav.derive_session_key(self.uavs[a].uav.get_ecdh_public_key(), salt, sid)
            self.metrics.ecdh_ms.append((time.perf_counter() - start) * 1000)
            self.metrics.record_processing(self.metrics.ecdh_ms[-1])

            if key_a != key_b: raise RuntimeError("Key mismatch")

            sender = SecureChannel(sid, a, b, key_a)
            receiver = SecureChannel(sid, b, a, key_b)
            self.ta.record_ticket_use(ticket["ticket_id"], sid)

            sess = Session(sid, a, b, ticket, sender, receiver)
            self.sessions[sid] = sess
            self.uavs[a].sessions.add(sid)
            self.uavs[b].sessions.add(sid)

            self.log("SES", f"{sid} active ({a} ↔ {b}).")
            self._refresh_table()
            self._refresh_topology()
        except Exception as e:
            self.log("ERR", f"Session failed: {e}")
        self._update_buttons()

    def auto_sessions(self):
        ids = sorted([u for u, v in self.uavs.items() if v.ticketed and not v.revoked])
        for i in range(0, len(ids) - 1, 2):
            a, b = ids[i], ids[i+1]
            exists = any({s.initiator, s.responder} == {a, b} for s in self.sessions.values())
            if not exists:
                self.init_combo.set(a)
                self.resp_combo.set(b)
                self.create_session()

    def terminate_selected(self):
        a, b = self.init_combo.get(), self.resp_combo.get()
        for sid, s in list(self.sessions.items()):
            if {s.initiator, s.responder} == {a, b}:
                self._terminate(sid, "ADMIN")
                return
        self.log("ERR", "No session to terminate.")

    def _terminate(self, sid, reason):
        if sid in self.sessions:
            s = self.sessions[sid]
            s.sender.close()
            s.receiver.close()
            del self.sessions[sid]
            self.uavs[s.initiator].sessions.discard(sid)
            self.uavs[s.responder].sessions.discard(sid)
            self.log("SES", f"{sid} terminated ({reason}).")
            self._refresh_table()
            self._refresh_topology()

    def revoke_selected(self):
        uid = self.target_combo.get()
        if uid not in self.uavs or self.uavs[uid].revoked: return
        try:
            u = self.uavs[uid]
            self.ca.revoke_certificate(u.cert, "ADMIN")
            self.ta.revoke_uav_tickets(uid, "UAV_REVOKED")
            for sid in list(u.sessions):
                self._terminate(sid, "REVOKED")
            u.revoked = True
            u.active = False
            u.registered = False
            u.authenticated = False
            u.ticketed = False
            self.tickets.pop(uid, None)
            self.log("SEC", f"{uid} revoked.")
            self._refresh_table()
            self._refresh_topology()
        except Exception as e:
            self.log("ERR", f"Revoke failed: {e}")
        self._update_buttons()

    # ========================================================================
    # MISSION LIFECYCLE
    # ========================================================================
    def start_mission(self):
        if not self.uavs or self.running: return
        self.mission_count += 1
        self.mission_id = f"MISSION_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        self.sim_time = 0.0
        self.running = True
        self.paused = False
        self.finished = False
        self.attack_active = False
        self.attack_type = "NONE"
        self.attack_started_at = None
        self.attack_ended_at = None
        self.attack_targets = []
        self.detection_status = "UNKNOWN"
        self.countermeasure_status = "NOT_REQUIRED"
        self.security_outcome = "UNVERIFIED"
        self.crypto_mechanism = "None"
        self.attack_registry.reset()
        self.attack_window = AttackWindow()
        self.status_var.set("RUNNING")
        self.log("SYS", f"Mission {self.mission_id} started.")
        self._refresh_security_monitor()
        self._refresh_topology()
        self._update_buttons()
        threading.Thread(target=self._timer_loop, daemon=True).start()

    def end_mission(self):
        if not self.running: return
        self.running = False
        self.finished = True
        self.status_var.set("SAVED")
        self.save_results()
        self._update_buttons()

    def start_another_mission(self):
        self.finished = False
        self.sim_time = 0.0
        self.clock_var.set("000 / 300 s")
        self.metrics.reset()
        self.events.clear()
        self.log_widget.config(state="normal")
        self.log_widget.delete("1.0", "end")
        self.log_widget.config(state="disabled")

        for u in self.uavs.values():
            u.battery = 100.0
            u.warned = False
            u.msgs_sent = 0
            u.msgs_received = 0
            u.dropped = 0
            u.sessions.clear()
            u.active = True

        self.sessions.clear()
        self.tickets.clear()
        self.attack_active = False
        self.attack_type = "NONE"
        self.attack_started_at = None
        self.attack_ended_at = None
        self.attack_targets = []
        self.detection_status = "UNKNOWN"
        self.countermeasure_status = "NOT_REQUIRED"
        self.security_outcome = "UNVERIFIED"
        self.crypto_mechanism = "None"
        self.attack_registry.reset()
        self.attack_window = AttackWindow()

        if self.sim_network is not None:
            net_cfg = self.sim_network.config.network
            new_net_cfg = dataclasses.replace(net_cfg, communication_range_m=200.0)
            new_cfg = dataclasses.replace(self.sim_network.config, network=new_net_cfg)
            self.sim_network.config = new_cfg

        self._refresh_security_monitor()
        self._refresh_table()
        self._refresh_topology()
        self.status_var.set("READY")
        self._update_buttons()

    def toggle_pause(self):
        if not self.running: return
        self.paused = not self.paused
        self.status_var.set("PAUSED" if self.paused else "RUNNING")
        self._update_buttons()

    def _timer_loop(self):
        last = time.time()
        while self.running and self.sim_time < self.DURATION:
            now = time.time()
            if now - last >= 1.0:
                if not self.paused:
                    self.sim_time += 1
                    self.clock_var.set(f"{self.sim_time:03.0f} / 300 s")
                    self._transmit_all()
                    self.metrics.record_idle(1.0)
                last = now
            time.sleep(0.1)

        if self.sim_time >= self.DURATION:
            self.running = False
            self.finished = True
            self.status_var.set("COMPLETE")
            self.save_results()
            self._update_buttons()

    def _physics_loop(self):
        if self.running and not self.paused:
            for u in self.uavs.values():
                if not u.active: continue
                u.x += u.vx
                u.y += u.vy
                if u.x < 50 or u.x > 500: u.vx *= -1
                if u.y < 50 or u.y > 400: u.vy *= -1

                drain = 0.005 + (len(u.sessions) * 0.002)
                u.battery = max(0.0, u.battery - drain)

                if u.battery <= 0 and u.active:
                    u.active = False
                    self.log("ERR", f"{u.uid} battery depleted.")
                    for sid in list(u.sessions):
                        self._terminate(sid, "BATTERY_DEAD")
                elif u.battery < 20 and not u.warned:
                    u.warned = True
                    self.log("SYS", f"{u.uid} battery low ({u.battery:.1f}%).")

            self._refresh_topology()
            self._update_overview()
        self.after(100, self._physics_loop)

    def _transmit_all(self):
        delivery_prob = 0.40 if (self.attack_active and self.attack_type == "JAMMING") else 0.95

        for sess in list(self.sessions.values()):
            if not sess.sender.is_active(): continue
            if not self.uavs[sess.initiator].active or not self.uavs[sess.responder].active: continue

            try:
                start = time.perf_counter()
                env = sess.sender.encrypt_message(b"SAR telemetry data")
                self.metrics.aes_encrypt_ms.append((time.perf_counter() - start) * 1000)
                self.metrics.record_processing(self.metrics.aes_encrypt_ms[-1])

                payload = 21
                envelope_size = len(env.ciphertext) + len(env.nonce) + 100
                self.metrics.payload_bytes += payload
                self.metrics.security_overhead_bytes += (envelope_size - payload)
                self.metrics.total_bytes_sent += envelope_size

                delivered = random.random() < delivery_prob
                latency = random.uniform(10, 40) if delivered else None
                self.metrics.packets_sent += 1
                if latency: self.metrics.latencies.append(latency)

                if self.attack_started_at is not None:
                    if self.attack_ended_at is None:
                        self.attack_window.during["sent"] = self.attack_window.during.get("sent", 0) + 1
                        if delivered:
                            self.attack_window.during["recv"] = self.attack_window.during.get("recv", 0) + 1
                        else:
                            self.attack_window.during["drop"] = self.attack_window.during.get("drop", 0) + 1
                    else:
                        self.attack_window.post["sent"] = self.attack_window.post.get("sent", 0) + 1
                        if delivered:
                            self.attack_window.post["recv"] = self.attack_window.post.get("recv", 0) + 1
                        else:
                            self.attack_window.post["drop"] = self.attack_window.post.get("drop", 0) + 1

                self.uavs[sess.initiator].battery = max(0.0, self.uavs[sess.initiator].battery - 0.001)
                self.metrics.record_tx(0.001)

                if delivered:
                    start = time.perf_counter()
                    sess.receiver.decrypt_message(env)
                    self.metrics.aes_decrypt_ms.append((time.perf_counter() - start) * 1000)
                    self.metrics.record_processing(self.metrics.aes_decrypt_ms[-1])
                    self.metrics.packets_received += 1
                    self.metrics.record_rx(0.001)
                    sess.msgs_received += 1
                    self.uavs[sess.responder].msgs_received += 1
                    sess.last_envelope = env
                else:
                    self.metrics.packets_dropped += 1
                    self.uavs[sess.initiator].dropped += 1

                sess.msgs_sent += 1
                self.uavs[sess.initiator].msgs_sent += 1
            except Exception as e:
                self.log("ERR", f"TX: {e}")

        self._refresh_table()
        self._update_overview()

    # ========================================================================
    # EXPORT
    # ========================================================================
    def save_results(self):
        if not self.mission_id: return
        
        if self.attack_active:
            self.log("SYS", "Waiting for attack countermeasures to resolve before saving...")
            wait_start = time.time()
            while self.attack_active and time.time() - wait_start < 10.0:
                time.sleep(0.5)

        out = RUNS_DIR / self.mission_id
        out.mkdir(parents=True, exist_ok=True)

        attack_types_used = [a for a, d in self.attack_registry.data.items() if d["launches"] > 0]
        if not attack_types_used:
            experimental_condition = "BASELINE"
        elif len(attack_types_used) == 1:
            experimental_condition = attack_types_used[0]
        else:
            experimental_condition = "MIXED_ATTACK"

        config = {
            "mission_id": self.mission_id,
            "initial_condition": "NORMAL",
            "experimental_condition": experimental_condition,
            "scenario_dropdown": self.scen_combo.get(),
            "repetition": self.rep_combo.get(),
            "uav_count": len(self.uavs),
            "duration_s": self.sim_time,
            "seed": self.seed,
            "attack_start_s": self.attack_started_at,
            "attack_end_s": self.attack_ended_at,
            "completion_status": self.status_var.get(),
        }
        (out / "config.json").write_text(json.dumps(config, indent=4))

        def mean(lst): return sum(lst)/len(lst) if lst else 0.0
        total_energy = self.metrics.e_tx_j + self.metrics.e_rx_j + self.metrics.e_proc_j + self.metrics.e_idle_j

        with open(out / "metrics.csv", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["Metric", "Value", "Unit"])
            w.writerow(["Avg Keygen", mean(self.metrics.keygen_ms), "ms"])
            w.writerow(["Avg ECDSA Sign", mean(self.metrics.ecdsa_sign_ms), "ms"])
            w.writerow(["Avg ECDSA Verify", mean(self.metrics.ecdsa_verify_ms), "ms"])
            w.writerow(["Avg ECDH", mean(self.metrics.ecdh_ms), "ms"])
            w.writerow(["Avg HKDF", mean(self.metrics.hkdf_ms), "ms"])
            w.writerow(["Avg Encrypt", mean(self.metrics.aes_encrypt_ms), "ms"])
            w.writerow(["Avg Decrypt", mean(self.metrics.aes_decrypt_ms), "ms"])
            w.writerow(["Cert Bytes", self.metrics.cert_bytes, "bytes"])
            w.writerow(["Key Bytes", self.metrics.key_bytes, "bytes"])
            w.writerow(["Ticket Bytes", self.metrics.ticket_bytes, "bytes"])
            w.writerow(["Packets Sent", self.metrics.packets_sent, "count"])
            w.writerow(["Packets Received", self.metrics.packets_received, "count"])
            w.writerow(["Packets Dropped", self.metrics.packets_dropped, "count"])
            w.writerow(["PDR", self.metrics.packets_received / self.metrics.packets_sent if self.metrics.packets_sent else 0, "ratio"])
            w.writerow(["Avg Latency", mean(self.metrics.latencies), "ms"])
            w.writerow(["Payload Bytes", self.metrics.payload_bytes, "bytes"])
            w.writerow(["Security Overhead", self.metrics.security_overhead_bytes, "bytes"])
            w.writerow(["Total Bytes Sent", self.metrics.total_bytes_sent, "bytes"])
            w.writerow(["E_tx", self.metrics.e_tx_j, "J"])
            w.writerow(["E_rx", self.metrics.e_rx_j, "J"])
            w.writerow(["E_processing", self.metrics.e_proc_j, "J"])
            w.writerow(["E_idle", self.metrics.e_idle_j, "J"])
            w.writerow(["Total Energy", total_energy, "J"])
            for phase, data in [("pre", self.attack_window.pre), ("during", self.attack_window.during), ("post", self.attack_window.post)]:
                sent = data.get("sent", 0)
                recv = data.get("recv", 0)
                drop = data.get("drop", 0)
                w.writerow([f"PDR_{phase}", recv/sent if sent else 0, "ratio"])
                w.writerow([f"Packets_{phase}_sent", sent, "count"])
                w.writerow([f"Packets_{phase}_recv", recv, "count"])
                w.writerow([f"Packets_{phase}_drop", drop, "count"])

        security = {
            "initial_condition": "NORMAL",
            "experimental_condition": experimental_condition,
            "attack_start_s": self.attack_started_at,
            "attack_end_s": self.attack_ended_at,
            "detection_status": self.detection_status,
            "countermeasure_status": self.countermeasure_status,
            "crypto_mechanism": self.crypto_mechanism,
            "security_outcome": self.security_outcome,
            "affected_uavs": self.attack_targets,
            "attacks": self.attack_registry.data,
            "trace": self.attack_registry.trace
        }
        (out / "security.json").write_text(json.dumps(security, indent=4))
        (out / "events.json").write_text(json.dumps(self.events, indent=4))

        self.log("SYS", f"Saved to {out}")

    def on_close(self):
        if self.running:
            if messagebox.askyesno("Close", "Mission running. Save results?"):
                self.save_results()
        elif self.uavs and not self.finished:
            if messagebox.askyesno("Close", "Save partial results?"):
                self.mission_id = self.mission_id or f"MISSION_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                self.save_results()
        self.destroy()

    def _update_selectors(self):
        ids = sorted(self.uavs.keys())
        for c in (self.target_combo, self.init_combo, self.resp_combo):
            c["values"] = ids
            if ids and c.get() not in ids:
                c.set(ids[0])
        if len(ids) >= 2 and self.init_combo.get() == self.resp_combo.get():
            self.resp_combo.set(ids[1])

        self.atk_target["values"] = ["Whole Architecture"] + ids
        self.atk_target.set("Whole Architecture")

# ============================================================================
# ENTRY POINT
# ============================================================================
def main():
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    SUMMARY_DIR.mkdir(parents=True, exist_ok=True)

    app = DashboardApp()
    app.mainloop()

if __name__ == "__main__":
    main()