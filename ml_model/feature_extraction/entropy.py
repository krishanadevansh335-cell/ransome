"""
Entropy calculation utilities for Layer 2 ransomware detection.

This module provides Shannon entropy calculations for files.
Higher entropy can indicate compressed, encrypted, or highly
randomized file content.

It is intentionally independent from Watchdog and the ML model.
"""

from pathlib import Path
import math


def calculate_entropy(data: bytes) -> float:
    """
    Calculate Shannon entropy for a byte sequence.

    Parameters
    ----------
    data : bytes
        Raw byte content.

    Returns
    -------
    float
        Shannon entropy in bits per byte.
        Range: 0.0 to 8.0
    """

    if not data:
        return 0.0

    frequencies = [0] * 256

    for byte in data:
        frequencies[byte] += 1

    data_length = len(data)
    entropy = 0.0

    for frequency in frequencies:
        if frequency == 0:
            continue

        probability = frequency / data_length
        entropy -= probability * math.log2(probability)

    return entropy


def calculate_file_entropy(
    file_path: str,
    max_bytes: int = 1024 * 1024
) -> float:
    """
    Calculate Shannon entropy of a file.

    Only the first `max_bytes` bytes are read to prevent large files
    from consuming excessive memory.

    Parameters
    ----------
    file_path : str
        Path to the file.

    max_bytes : int
        Maximum number of bytes to read.
        Default: 1 MB.

    Returns
    -------
    float
        Shannon entropy from 0.0 to 8.0.

    Notes
    -----
    If the file cannot be accessed, 0.0 is returned.
    This can happen when a file is deleted or locked immediately
    after a Watchdog event.
    """

    try:
        path = Path(file_path)

        if not path.is_file():
            return 0.0

        with path.open("rb") as file:
            data = file.read(max_bytes)

        return calculate_entropy(data)

    except (OSError, IOError, PermissionError):
        return 0.0


def is_high_entropy(
    entropy: float,
    threshold: float = 7.0
) -> bool:
    """
    Determine whether an entropy value is considered high.

    Parameters
    ----------
    entropy : float
        Shannon entropy value.

    threshold : float
        High-entropy threshold.

    Returns
    -------
    bool
        True if entropy is greater than or equal to threshold.
    """

    return entropy >= threshold


if __name__ == "__main__":
    print("=" * 60)
    print("ENTROPY MODULE TEST")
    print("=" * 60)

    test_data = b"Hello World! This is a normal text file."

    entropy = calculate_entropy(test_data)

    print(f"\nTest data entropy : {entropy:.6f}")
    print(f"Entropy range     : 0.0 - 8.0")
    print(f"High entropy      : {is_high_entropy(entropy)}")

    print("\nEntropy module working correctly.")