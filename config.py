"""SAR-Sec FANET central configuration.

Single source of truth for project paths, cryptographic settings,
mission parameters, and the 125-run experiment matrix.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent
DATA_DIR = PROJECT_ROOT / 'data'
CERTIFICATES_DIR = DATA_DIR / 'certificates'
CREDENTIALS_DIR = DATA_DIR / 'credentials'
RESULTS_DIR = PROJECT_ROOT / 'results'
RUNS_DIR = RESULTS_DIR / 'runs'
SUMMARY_DIR = RESULTS_DIR / 'summary'
FIGURES_DIR = RESULTS_DIR / 'figures'

# Compatibility with existing core/crypto_utils.py and GUI/app.py.
ECC_CURVE = 'secp256r1'
AES_KEY_SIZE_BITS = 256
AES_KEY_SIZE_BYTES = 32
AES_GCM_NONCE_BYTES = 12
AES_GCM_TAG_BYTES = 16
HKDF_HASH = 'SHA256'
HKDF_OUTPUT_BYTES = 32
HKDF_INFO = b'SAR-Sec Session Key'
HMAC_HASH = 'SHA256'
NONCE_SIZE_BYTES = 16
MAX_CLOCK_SKEW_SECONDS = 5.0
TICKET_LIFETIME_SECONDS = 300.0
INITIAL_UAV_ENERGY_J = 10000.0
PROCESSING_POWER_W = 5.0
RATE_LIMIT_WINDOW_SECONDS = 1.0
RATE_LIMIT_MAX_REQUESTS = 100
RATE_LIMIT_BLOCK_SECONDS = 5.0
UAV_COUNTS = (10, 20, 30, 40, 50)
SCENARIOS = ('normal', 'jamming', 'replay', 'spoofing', 'dos')
REPETITIONS = 5
SIMULATION_DURATION_SECONDS = 300
BASE_RANDOM_SEED = 2000
PACKET_SIZE_BYTES = 512

@dataclass(frozen=True)
class ProjectConfig:
    name: str = 'SAR-Sec FANET'
    version: str = '1.0.0'
    root: Path = PROJECT_ROOT
    core_dir: Path = PROJECT_ROOT / 'core'
    protocol_dir: Path = PROJECT_ROOT / 'protocol'
    attacks_dir: Path = PROJECT_ROOT / 'attacks'
    simulation_dir: Path = PROJECT_ROOT / 'simulation'
    metrics_dir: Path = PROJECT_ROOT / 'metrics'
    experiments_dir: Path = PROJECT_ROOT / 'experiments'
    analysis_dir: Path = PROJECT_ROOT / 'analysis'
    gui_dir: Path = PROJECT_ROOT / 'GUI'
    tests_dir: Path = PROJECT_ROOT / 'tests'
    data_dir: Path = DATA_DIR
    certificate_dir: Path = CERTIFICATES_DIR
    credential_dir: Path = CREDENTIALS_DIR
    results_dir: Path = RESULTS_DIR
    runs_dir: Path = RUNS_DIR
    summary_dir: Path = SUMMARY_DIR
    figures_dir: Path = FIGURES_DIR
    log_level: str = 'INFO'

@dataclass(frozen=True)
class CryptoConfig:
    signature_algorithm: str = 'ECDSA'
    signature_curve: str = ECC_CURVE
    key_exchange_algorithm: str = 'ECDH'
    key_exchange_curve: str = ECC_CURVE
    key_derivation_algorithm: str = 'HKDF-SHA256'
    encryption_algorithm: str = 'AES-256-GCM'
    encryption_key_size: int = AES_KEY_SIZE_BYTES
    encryption_nonce_size: int = AES_GCM_NONCE_BYTES
    authentication_tag_size: int = AES_GCM_TAG_BYTES
    mac_algorithm: str = 'HMAC-SHA256'
    hash_algorithm: str = 'SHA256'
    hkdf_length: int = HKDF_OUTPUT_BYTES
    certificate_signature_algorithm: str = 'ECDSA-SHA256'
    require_certificate_validation: bool = True
    require_mutual_authentication: bool = True
    require_forward_secrecy: bool = True

@dataclass(frozen=True)
class ProtocolConfig:
    protocol_name: str = 'SAR-Sec'
    protocol_version: str = '1.0'
    phases: Tuple[str, ...] = ('registration', 'ticketing', 'session_establishment', 'termination')
    registration_enabled: bool = True
    ticketing_enabled: bool = True
    session_establishment_enabled: bool = True
    termination_enabled: bool = True
    ticket_validity_seconds: int = 300
    session_timeout_seconds: int = 600
    ticket_renewal_enabled: bool = True
    key_revocation_enabled: bool = True
    session_rekey_enabled: bool = True
    replay_protection_enabled: bool = True

@dataclass(frozen=True)
class AuthenticationConfig:
    certificate_required: bool = True
    mutual_authentication: bool = True
    certificate_validation_enabled: bool = True
    identity_verification_enabled: bool = True
    timestamp_validation_enabled: bool = True
    sequence_number_validation_enabled: bool = True
    maximum_clock_skew_seconds: int = 5
    nonce_length_bytes: int = NONCE_SIZE_BYTES

@dataclass(frozen=True)
class KeyManagementConfig:
    key_rotation_enabled: bool = True
    automatic_revocation_enabled: bool = True
    session_key_length_bytes: int = 32
    key_expiration_seconds: int = 3600
    secure_key_storage_enabled: bool = True
    ephemeral_key_exchange_enabled: bool = True

@dataclass(frozen=True)
class NetworkConfig:
    area_length_m: int = 1500
    area_width_m: int = 1500
    area_height_m: int = 500
    uav_counts: Tuple[int, ...] = UAV_COUNTS
    minimum_speed_mps: float = 10.0
    maximum_speed_mps: float = 40.0
    communication_range_min_m: int = 150
    communication_range_max_m: int = 300
    packet_size_bytes: int = PACKET_SIZE_BYTES
    transmission_rate_packets_per_second: int = 1
    wireless_standard: str = 'IEEE 802.11'
    routing_protocols: Tuple[str, ...] = ('OLSR', 'AODV')
    mobility_models: Tuple[str, ...] = ('Gauss-Markov', 'Random Waypoint')
    propagation_models: Tuple[str, ...] = ('Nakagami', 'Log-Distance')

@dataclass(frozen=True)
class MobilityConfig:
    default_model: str = 'Gauss-Markov'
    minimum_speed_mps: float = 10.0
    maximum_speed_mps: float = 40.0
    area_length_m: int = 1500
    area_width_m: int = 1500
    area_height_m: int = 500
    random_waypoint_pause_seconds: float = 2.0
    gauss_markov_alpha: float = 0.85

@dataclass(frozen=True)
class ChannelConfig:
    default_propagation_model: str = 'Log-Distance'
    communication_range_m: int = 200
    frequency_mhz: int = 2400
    path_loss_model: str = 'Log-Distance'
    packet_error_tracking_enabled: bool = True

@dataclass(frozen=True)
class EnergyConfig:
    battery_capacity_joules: float = INITIAL_UAV_ENERGY_J
    processing_power_w: float = PROCESSING_POWER_W
    transmission_energy_enabled: bool = True
    reception_energy_enabled: bool = True
    processing_energy_enabled: bool = True
    idle_energy_enabled: bool = True
    energy_measurement_unit: str = 'Joules'

@dataclass(frozen=True)
class AttackConfig:
    enabled: bool = True
    attack_types: Tuple[str, ...] = SCENARIOS
    jamming_enabled: bool = True
    replay_enabled: bool = True
    spoofing_enabled: bool = True
    dos_enabled: bool = True
    record_attack_events: bool = True
    collect_security_metrics: bool = True

@dataclass(frozen=True)
class MetricsConfig:
    computational_overhead_enabled: bool = True
    storage_overhead_enabled: bool = True
    communication_overhead_enabled: bool = True
    energy_consumption_enabled: bool = True
    collect_execution_time: bool = True
    collect_memory_usage: bool = True
    collect_packet_statistics: bool = True
    collect_energy_statistics: bool = True
    export_csv: bool = True
    export_json: bool = True

@dataclass(frozen=True)
class ExperimentConfig:
    simulation_duration_seconds: int = SIMULATION_DURATION_SECONDS
    repetitions_per_scenario: int = REPETITIONS
    random_seeds: Tuple[int, ...] = (101, 202, 303, 404, 505)
    confidence_level: float = 0.95
    uav_counts: Tuple[int, ...] = UAV_COUNTS
    conditions: Tuple[str, ...] = SCENARIOS

    @property
    def total_scenarios(self) -> int:
        return len(self.uav_counts) * len(self.conditions)

    @property
    def total_runs(self) -> int:
        return self.total_scenarios * self.repetitions_per_scenario

@dataclass(frozen=True)
class AnalysisConfig:
    confidence_level: float = 0.95
    significance_level: float = 0.05
    independent_samples_t_test: bool = True
    one_way_anova: bool = True
    generate_confidence_intervals: bool = True
    generate_comparative_figures: bool = True
    figure_format: str = 'png'
    figure_dpi: int = 300

@dataclass
class Config:
    project: ProjectConfig = field(default_factory=ProjectConfig)
    crypto: CryptoConfig = field(default_factory=CryptoConfig)
    protocol: ProtocolConfig = field(default_factory=ProtocolConfig)
    authentication: AuthenticationConfig = field(default_factory=AuthenticationConfig)
    key_management: KeyManagementConfig = field(default_factory=KeyManagementConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    mobility: MobilityConfig = field(default_factory=MobilityConfig)
    channel: ChannelConfig = field(default_factory=ChannelConfig)
    energy: EnergyConfig = field(default_factory=EnergyConfig)
    attacks: AttackConfig = field(default_factory=AttackConfig)
    metrics: MetricsConfig = field(default_factory=MetricsConfig)
    experiments: ExperimentConfig = field(default_factory=ExperimentConfig)
    analysis: AnalysisConfig = field(default_factory=AnalysisConfig)

    def validate(self) -> bool:
        if not self.network.uav_counts or any(type(n) is not int or n <= 0 for n in self.network.uav_counts):
            raise ValueError('UAV counts must be positive integers.')
        if self.experiments.simulation_duration_seconds <= 0 or self.experiments.repetitions_per_scenario <= 0:
            raise ValueError('Duration and repetitions must be positive.')
        if len(self.experiments.random_seeds) != self.experiments.repetitions_per_scenario:
            raise ValueError('Random seed count must match repetitions.')
        if len(set(self.experiments.random_seeds)) != len(self.experiments.random_seeds):
            raise ValueError('Random seeds must be distinct.')
        if self.crypto.encryption_key_size != 32 or self.crypto.encryption_nonce_size != 12:
            raise ValueError('AES-256-GCM requires a 32-byte key and 12-byte nonce.')
        if not 0 < self.analysis.significance_level < 1:
            raise ValueError('Invalid significance level.')
        if self.experiments.total_runs != 125:
            raise ValueError('Final thesis experiment must contain 125 runs.')
        return True

    def create_output_directories(self) -> None:
        for directory in (self.project.runs_dir, self.project.summary_dir, self.project.figures_dir,
                          self.project.certificate_dir, self.project.credential_dir):
            directory.mkdir(parents=True, exist_ok=True)

    def summary(self) -> Dict:
        return {'project':self.project.name,'version':self.project.version,
                'protocol':self.protocol.protocol_name,
                'cryptography':{'signature':self.crypto.signature_algorithm,
                                'key_exchange':self.crypto.key_exchange_algorithm,
                                'encryption':self.crypto.encryption_algorithm,
                                'mac':self.crypto.mac_algorithm},
                'uav_counts':self.experiments.uav_counts,
                'conditions':self.experiments.conditions,
                'simulation_duration_seconds':self.experiments.simulation_duration_seconds,
                'repetitions':self.experiments.repetitions_per_scenario,
                'total_scenarios':self.experiments.total_scenarios,
                'total_runs':self.experiments.total_runs}

DEFAULT_CONFIG = Config()

def ensure_project_directories() -> None:
    DEFAULT_CONFIG.create_output_directories()

def build_run_id(uav_nodes: int, scenario: str, repetition: int) -> str:
    if uav_nodes not in UAV_COUNTS or scenario.lower() not in SCENARIOS or not 1 <= repetition <= REPETITIONS:
        raise ValueError('Invalid run identity.')
    return f'{uav_nodes}UAV_{scenario.upper()}_R{repetition:02d}'

def get_run_directory(uav_nodes: int, scenario: str, repetition: int) -> Path:
    return RUNS_DIR / build_run_id(uav_nodes, scenario, repetition)

if __name__ == '__main__':
    DEFAULT_CONFIG.validate()
    ensure_project_directories()
    print('SAR-Sec configuration: PASS')
    print('Planned runs:', DEFAULT_CONFIG.experiments.total_runs)
    print('Results:', RUNS_DIR)
