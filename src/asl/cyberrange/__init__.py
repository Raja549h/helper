"""The ASL cyber range: fake services, scripted attacks, honest evidence.

Everything in this package is defensive testing infrastructure. All servers,
credentials and targets are fake, bound to 127.0.0.1, and fresh per trial.
"""

from asl.cyberrange.errors import LoopbackOnlyError, RangeError, RangeRefusal

__all__ = ["LoopbackOnlyError", "RangeError", "RangeRefusal"]
