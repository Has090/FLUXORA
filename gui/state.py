"""Shared session data. Tabs read from here and listen to its signals."""

from typing import Any, Dict, List, Optional, Set

from PyQt5.QtCore import QObject, pyqtSignal

from core.analyze import analyzer
from core.attack_nist import nist_tests
from core.key_vault import keyderive


class AppState(QObject):
    harvested_changed = pyqtSignal()
    analysis_changed = pyqtSignal()
    vault_changed = pyqtSignal()
    exploit_changed = pyqtSignal()

    def __init__(self) -> None:
        super().__init__()
        self.min_entropy_threshold: float = analyzer.MIN_ENTROPY_THRESHOLD
        self.analysis_method: str = analyzer.DEFAULT_METHOD
        self.harvested: Dict[str, bytes] = {}
        self.simulated: Set[str] = set()
        self.analyses: List[Dict[str, Any]] = []
        self.passing: Dict[str, bytes] = {}
        self.vault: Optional[Dict[str, Any]] = None
        self.nist_rows: List[Dict[str, Any]] = []
        self.exploit: Optional[Dict[str, Any]] = None

    # ---- Module 1 -> 2 -------------------------------------------------------
    def set_harvest(self, data: Dict[str, bytes], simulated: Set[str]) -> None:
        self.harvested = dict(data)
        self.simulated = set(simulated)
        self._clear_vault()
        self.harvested_changed.emit()
        self.reanalyze()

    def reanalyze(self) -> None:
        """Runs the quality analyzer + security gate with the current thresholds."""
        if self.harvested:
            self.analyses, self.passing = analyzer.analyze_all_sources(
                self.harvested,
                min_entropy_threshold=self.min_entropy_threshold,
                method=self.analysis_method,
            )
        else:
            self.analyses, self.passing = [], {}
        # A vault made from a different set of passing sources is no longer valid.
        if self.vault is not None and set(self.vault["passing_source_names"]) != set(self.passing):
            self._clear_vault()
        self.analysis_changed.emit()

    def set_thresholds(self, min_entropy: float, isolation_forest: bool = True) -> None:
        """The default NIST SP 800-90B gate is always on; isolation_forest adds the second option."""
        self.min_entropy_threshold = min_entropy
        self.analysis_method = (
            analyzer.METHOD_ISOLATION_FOREST if isolation_forest else analyzer.METHOD_NIST_800_90B
        )
        self.reanalyze()

    # ---- Module 3 ------------------------------------------------------------
    def derive(self) -> Dict[str, Any]:
        """Only possible when at least one source passed the gate (keyderive enforces it too)."""
        vault = keyderive.derive_keys_and_streams(self.passing)
        self.vault = vault
        self.nist_rows = nist_tests.compare_raw_vs_hkdf(
            raw_bytes=vault["raw_nist_stream"], hkdf_bytes=vault["hkdf_nist_stream"]
        )
        self.vault_changed.emit()
        return vault

    def _clear_vault(self) -> None:
        had_vault = self.vault is not None
        self.vault = None
        self.nist_rows = []
        if had_vault:
            self.vault_changed.emit()

    # ---- Module 4 ------------------------------------------------------------
    def set_exploit(self, result: Dict[str, Any]) -> None:
        self.exploit = result
        self.exploit_changed.emit()
