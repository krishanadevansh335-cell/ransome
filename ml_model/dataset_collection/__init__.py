"""
Dataset collection utilities for the Layer 2 ransomware detection pipeline.

This package contains:
- Dataset writing utilities
- Benign controlled workloads
- Safe ransomware-like behavioral simulations

No real malware is executed by this package.
"""

from .dataset_writer import DatasetWriter

__all__ = [
    "DatasetWriter",
]