"""
Abstract base class every analyser must implement.
Each analyser is responsible for one concern only (SRP).
"""
from abc import ABC, abstractmethod
from typing import List
from models.results import Signal


class BaseAnalyzer(ABC):
    """
    Contract:  analyze(**kwargs) -> List[Signal]
    Each concrete analyser collects signals for its own domain and returns
    them; score accumulation and verdict mapping live in the orchestrator.
    """

    @abstractmethod
    def analyze(self, **kwargs) -> List[Signal]:
        """
        Run the analysis.
        Keyword arguments vary per analyser; see each concrete class.
        Must never raise — catch internally and return an empty list on error.
        """
        ...

    def _safe_run(self, fn, *args, **kwargs) -> List[Signal]:
        """Helper: wrap any callable so analysers never crash the pipeline."""
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            print(f"[{self.__class__.__name__}] error: {exc}")
            return []
