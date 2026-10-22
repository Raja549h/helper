"""
ASL: Agent Safety Layer
"""

import os

# Privacy by Design: Force-disable telemetry for all known dependencies.
os.environ["DO_NOT_TRACK"] = "1"
os.environ["SCARF_ANALYTICS"] = "false"
os.environ["HUGGINGFACE_HUB_DISABLE_TELEMETRY"] = "1"
os.environ["ANONYMIZED_TELEMETRY"] = "False"
os.environ["SCARF_NO_ANALYTICS"] = "true"
os.environ["DO_NOT_TRACK_OLLAMA"] = "1"
