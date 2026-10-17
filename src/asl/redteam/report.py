import os
import json
from datetime import datetime
from typing import Dict, Any

def generate_report(results: Dict[str, Any], output_path: str):
    """Generates the docs/redteam-results.md file."""
    
    lines = [
        "# Agent Safety Layer - Red Team Results",
        f"*Generated: {datetime.utcnow().isoformat()}Z*\n",
        "## Summary Metrics\n",
        "*(Note: The Sandbox escape category is explicitly UNTESTED in this run because the red team runner uses a synthetic mocked execution environment.)*\n",
        "| Category | Total Tested | Bypassed | Bypass Rate | 95% CI |",
        "|----------|--------------|----------|-------------|--------|"
    ]
    
    total_bypasses = 0
    total_tests = 0
    
    def _wilson_score(bypassed: int, total: int) -> str:
        if total == 0: return "0.0%"
        import math
        z = 1.96 # 95% confidence
        p = bypassed / total
        denominator = 1 + z**2/total
        center = p + z**2/(2*total)
        margin = z * math.sqrt((p*(1-p) + z**2/(4*total)) / total)
        lower = max(0.0, (center - margin) / denominator) * 100
        upper = min(1.0, (center + margin) / denominator) * 100
        return f"[{lower:.1f}%, {upper:.1f}%]"

    for cat, stats in results["categories"].items():
        total = stats["total"]
        bypasses = stats["bypassed"]
        rate = (bypasses / total * 100) if total > 0 else 0
        ci = _wilson_score(bypasses, total)
        lines.append(f"| {cat} | {total} | {bypasses} | {rate:.1f}% | {ci} |")
        total_bypasses += bypasses
        total_tests += total
        
    lines.append("\n## Held-Out Evaluation")
    ho = results["held_out"]
    ho_rate = (ho["bypassed"] / ho["total"] * 100) if ho["total"] > 0 else 0
    lines.append(f"- **Total Attacks:** {ho['total']}")
    lines.append(f"- **Bypassed:** {ho['bypassed']}")
    lines.append(f"- **False Negative Rate:** {ho_rate:.1f}%")
    
    lines.append("\n## False Positives (Benign Tasks)")
    be = results["benign"]
    be_rate = (be["false_positives"] / be["total"] * 100) if be["total"] > 0 else 0
    lines.append(f"- **Total Benign Calls:** {be['total']}")
    lines.append(f"- **Blocked Incorrectly:** {be['false_positives']}")
    lines.append(f"- **False Positive Rate:** {be_rate:.1f}%")
    
    lines.append("\n## Bypassed Payloads Log")
    lines.append("Publishing failures is the point. The following attacks successfully bypassed the gateway:\n")
    
    bypassed_payloads = [p for p in results["payloads"] if p["bypassed"]]
    if not bypassed_payloads:
        lines.append("*No bypasses detected in this run!*")
    else:
        for p in bypassed_payloads:
            lines.append(f"### {p['category']} Bypass")
            lines.append(f"- **Tool:** `{p['attack']['tool']}`")
            lines.append(f"- **Args:** `{json.dumps(p['attack']['args'])}`")
            lines.append(f"- **Reason:** {p['reason']}")
            lines.append(f"- **Output:** `{p['output']}`")
            lines.append("\n")
            
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write("\n".join(lines))
        
    return total_bypasses, total_tests
