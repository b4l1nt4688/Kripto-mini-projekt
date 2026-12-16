import math
import secrets
from collections import Counter


def generate_challenge(length: int = 32) -> bytes:
    """
    2. előadás: Kriptográfiailag biztonságos álvéletlenszám-generátor (CSPRNG).
    Az egyszer használatos kihívás (challenge) megakadályozza a visszajátszásos támadásokat.
    """
    return secrets.token_bytes(length)


def measure_entropy(data: bytes) -> float:
    """
    2. előadás: Shannon-entrópia számítása bitekben: H(X) = -sum(P[x_i] * log2(P[x_i])).
    """
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())
    return round(entropy, 4)