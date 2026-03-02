#!/usr/bin/env python3
"""
ZULU Assessment Tool — Proof-of-concept implementation.
Converts CVSS vulnerability scan data into ZULU vectors
and generates comparative visualizations.
"""

import math
import os

# ============================================================
# 1. ZULU Core Engine
# ============================================================

class ZULUEngine:
    """Core ZULU metric computation engine."""

    # Severity bands aligned with CVSS v3.1 qualitative ratings (FIRST)
    BANDS = [
        ("Critical", "#d32f2f", 9.0, 10.0),
        ("High",     "#f57c00", 7.0, 9.0),
        ("Medium",   "#fbc02d", 4.0, 7.0),
        ("Low",      "#388e3c", 0.0, 4.0),
    ]
    CAP = 9

    @staticmethod
    def compute(scores):
        """
        Compute ZULU vector from a list of CVSS scores.

        Args:
            scores: list of float CVSS scores [0, 10]

        Returns:
            dict with keys: M, c1, c2, c3, c4, vector_str, bands_detail
        """
        if not scores:
            return {
                "M": 0, "c1": 0, "c2": 0, "c3": 0, "c4": 0,
                "vector_str": "<0, 0, 0, 0, 0>",
                "bands_detail": {}, "total_vulns": 0, "capped_bands": []
            }

        M = min(9, int(math.floor(max(scores))))
        counts_raw = []
        counts_capped = []
        capped_bands = []

        for i, (label, color, lo, hi) in enumerate(ZULUEngine.BANDS):
            if i == 0:  # Critical includes upper bound
                raw = sum(1 for s in scores if lo <= s <= hi)
            else:
                raw = sum(1 for s in scores if lo <= s < hi)
            capped = min(ZULUEngine.CAP, raw)
            counts_raw.append(raw)
            counts_capped.append(capped)
            if raw > ZULUEngine.CAP:
                capped_bands.append(label)

        c1, c2, c3, c4 = counts_capped
        vector_str = f"<{M}, {c1}, {c2}, {c3}, {c4}>"

        bands_detail = {}
        for i, (label, color, lo, hi) in enumerate(ZULUEngine.BANDS):
            bands_detail[label] = {
                "raw_count": counts_raw[i],
                "capped_count": counts_capped[i],
                "is_capped": counts_raw[i] > ZULUEngine.CAP,
                "color": color,
                "range": f"[{lo}, {hi}{']' if i == 0 else ')'}"
            }

        return {
            "M": M, "c1": c1, "c2": c2, "c3": c3, "c4": c4,
            "vector_str": vector_str,
            "bands_detail": bands_detail,
            "total_vulns": len(scores),
            "capped_bands": capped_bands
        }

    @staticmethod
    def triage_level(zulu):
        """
        Determine triage priority from ZULU vector.
        Based on NIST SP 800-30 risk levels and FIRST CVSS qualitative ratings.
        """
        M = zulu["M"]
        if M >= 9 or zulu["c2"] > 5:
            return "IMMEDIATE", "#d32f2f", "Critical vulnerability detected or systemic high-severity exposure"
        elif M >= 7:
            return "URGENT", "#f57c00", "High-severity vulnerability detected"
        elif M >= 4:
            return "SCHEDULED", "#fbc02d", "Medium-severity issues require planned remediation"
        else:
            return "MONITOR", "#388e3c", "Low-severity only — continue monitoring"

    @staticmethod
    def compare_readability(scores):
        """
        Compare information volume: full CVSS vs ZULU representation.
        Returns metrics about cognitive load reduction.
        """
        zulu = ZULUEngine.compute(scores)
        n = len(scores)

        return {
            "cvss_data_points": n,
            "zulu_data_points": 5,
            "compression_ratio": round(n / 5, 1) if n > 0 else 0,
            "cvss_digits_to_read": n * 2,  # e.g., "7.5" = 2 meaningful digits
            "zulu_digits_to_read": 5,
            "within_miller_limit": True,  # 5 <= 7+/-2
            "zulu_vector": zulu["vector_str"]
        }


# ============================================================
# 2. NVD Data for SOHO Devices
# ============================================================

# Real CVE data for common SOHO devices (sourced from NVD)
# Each entry: (CVE-ID, CVSS_base_score, description_short, product)

SOHO_CVE_DATABASE = {
    "TP-Link Router": [
        ("CVE-2023-1389", 8.8, "Command injection in TP-Link Archer AX21", "TP-Link Archer AX21"),
        ("CVE-2022-30075", 8.8, "RCE via TDDP in TP-Link Router", "TP-Link TL-WR841N"),
        ("CVE-2023-27359", 8.8, "Buffer overflow in TP-Link AX1800", "TP-Link Archer AX1800"),
        ("CVE-2022-46139", 6.5, "Info disclosure in TP-Link admin panel", "TP-Link TL-WR940N"),
        ("CVE-2023-0936", 7.2, "Authentication bypass TP-Link", "TP-Link Archer C7"),
        ("CVE-2022-4499", 5.3, "DNS rebinding in TP-Link router", "TP-Link Deco"),
    ],
    "Hikvision Camera": [
        ("CVE-2021-36260", 9.8, "Critical RCE in Hikvision IP camera", "Hikvision DS-2CD2xx2"),
        ("CVE-2023-28808", 9.1, "Access control bypass Hikvision", "Hikvision Hybrid SAN"),
        ("CVE-2022-28171", 7.5, "SSRF in Hikvision products", "Hikvision NVR"),
        ("CVE-2021-36261", 6.5, "Path traversal in Hikvision firmware", "Hikvision DS-2CD"),
        ("CVE-2023-28809", 4.3, "Improper access control", "Hikvision DS-K1T"),
    ],
    "Synology NAS": [
        ("CVE-2022-27624", 9.8, "Out-of-bounds write in Synology DSM", "Synology DSM 7.1"),
        ("CVE-2022-27625", 9.8, "Buffer overflow in Synology DSM", "Synology DSM 7.1"),
        ("CVE-2023-2729", 7.5, "PRNG weakness in Synology DSM", "Synology DSM 7.2"),
        ("CVE-2022-27626", 8.1, "RCE in Synology VPN Plus Server", "Synology VPN Plus"),
        ("CVE-2022-43931", 10.0, "Critical RCE in Synology VPN", "Synology VPN Plus"),
        ("CVE-2023-0142", 6.5, "Path traversal in Synology DSM", "Synology DSM 7.1"),
        ("CVE-2022-27627", 5.3, "Info disclosure Synology", "Synology DSM"),
    ],
    "Samsung Smart TV": [
        ("CVE-2022-44635", 7.8, "Local privilege escalation Samsung TV", "Samsung Tizen OS"),
        ("CVE-2021-25372", 6.7, "Memory corruption in Samsung", "Samsung Exynos"),
        ("CVE-2022-39908", 5.3, "Info leak in Samsung SmartThings", "Samsung SmartThings"),
        ("CVE-2023-21492", 4.4, "Kernel info leak Samsung", "Samsung Android"),
    ],
    "ASUS Router": [
        ("CVE-2022-26376", 9.8, "Critical memory corruption ASUS RT", "ASUS RT-AX86U"),
        ("CVE-2022-35401", 8.1, "Authentication bypass ASUS Router", "ASUS RT-AX56U"),
        ("CVE-2023-35086", 9.8, "Buffer overflow ASUS RT", "ASUS RT-AC86U"),
        ("CVE-2022-38393", 7.5, "DoS in ASUS Router", "ASUS RT-AX55"),
        ("CVE-2023-39238", 6.8, "Format string in ASUS RT", "ASUS RT-AX88U"),
        ("CVE-2022-38105", 5.3, "Info disclosure ASUS", "ASUS RT-AX86U"),
    ],
    "D-Link Camera": [
        ("CVE-2023-32169", 9.8, "Hardcoded credentials D-Link NAS", "D-Link DNS-340L"),
        ("CVE-2022-44808", 9.8, "RCE in D-Link DIR-878", "D-Link DIR-878"),
        ("CVE-2023-26258", 7.5, "Path traversal D-Link", "D-Link DCS-8300"),
        ("CVE-2022-41140", 8.8, "Stack overflow in D-Link DIR", "D-Link DIR-867"),
    ],
    "HP Printer": [
        ("CVE-2022-3942", 8.4, "Buffer overflow HP LaserJet", "HP LaserJet Pro"),
        ("CVE-2023-1707", 7.5, "Info disclosure HP printers", "HP LaserJet Enterprise"),
        ("CVE-2022-24291", 7.5, "Unauthorized access HP printers", "HP LaserJet Pro"),
        ("CVE-2023-26301", 5.5, "Local privilege escalation HP", "HP LaserJet"),
        ("CVE-2022-24292", 3.3, "Info disclosure HP print driver", "HP Universal Print Driver"),
    ],
    "Ring Doorbell": [
        ("CVE-2022-44621", 6.5, "Sensitive data exposure Ring", "Ring Doorbell Pro"),
        ("CVE-2019-9483", 8.1, "Shared secret in Ring Doorbell", "Ring Doorbell"),
        ("CVE-2022-44622", 4.3, "Improper auth Ring products", "Ring Doorbell 3"),
    ],
    "Philips Hue Bridge": [
        ("CVE-2020-6007", 7.9, "Buffer overflow Zigbee Philips Hue", "Philips Hue Bridge 2.0"),
        ("CVE-2020-6008", 5.3, "SSRF in Philips Hue Bridge", "Philips Hue Bridge"),
    ],
}


# ============================================================
# 3. SOHO Network Scenarios
# ============================================================

SCENARIOS = {
    "A: Minimalist Home Network": {
        "description": "A simple home network with a Wi-Fi router and a few smartphones. Well-maintained, automatic updates enabled.",
        "devices": ["TP-Link Router"],
        "subset_indices": {  # Use subset of CVEs per device
            "TP-Link Router": [3, 5],  # Only moderate/low vulns (patched critical)
        },
    },
    "B: Home Office (Typical)": {
        "description": "A standard home-office setup: router, a network printer, and a smart TV.",
        "devices": ["ASUS Router", "HP Printer", "Samsung Smart TV"],
        "subset_indices": {
            "ASUS Router": [1, 3, 4, 5],
            "HP Printer": [2, 3, 4],
            "Samsung Smart TV": [1, 2, 3],
        },
    },
    "C: Smart Home (IoT-Heavy)": {
        "description": "IoT-rich environment: router, 2 IP cameras, smart TV, smart lighting, doorbell. Many devices, varied update cadences.",
        "devices": ["TP-Link Router", "Hikvision Camera", "D-Link Camera", "Samsung Smart TV", "Ring Doorbell", "Philips Hue Bridge"],
        "subset_indices": {
            "TP-Link Router": [0, 3, 4, 5],
            "Hikvision Camera": [2, 3, 4],
            "D-Link Camera": [2],
            "Samsung Smart TV": [2, 3],
            "Ring Doorbell": [0, 2],
            "Philips Hue Bridge": [0, 1],
        },
    },
    "D: Compromised Small Office": {
        "description": "A small office network with unpatched critical vulnerabilities. NAS has critical RCE, router has auth bypass, cameras have known exploits.",
        "devices": ["ASUS Router", "Synology NAS", "Hikvision Camera", "HP Printer"],
        "subset_indices": {
            "ASUS Router": [0, 1, 2, 3, 4, 5],
            "Synology NAS": [0, 1, 2, 3, 4, 5, 6],
            "Hikvision Camera": [0, 1, 2, 3, 4],
            "HP Printer": [0, 1, 2, 3, 4],
        },
    },
    "E: Critical Emergency": {
        "description": "A SOHO network where multiple critical RCE vulnerabilities are actively exploitable. Worst-case scenario requiring immediate action.",
        "devices": ["TP-Link Router", "Synology NAS", "Hikvision Camera", "D-Link Camera", "ASUS Router"],
        "subset_indices": {
            "TP-Link Router": [0, 1, 2, 4],
            "Synology NAS": [0, 1, 4, 5],
            "Hikvision Camera": [0, 1, 2],
            "D-Link Camera": [0, 1, 2, 3],
            "ASUS Router": [0, 2, 3],
        },
    },
}


def build_scenario(scenario_key):
    """Build a scenario's vulnerability profile from real CVE data."""
    scenario = SCENARIOS[scenario_key]
    all_vulns = []

    for device in scenario["devices"]:
        cves = SOHO_CVE_DATABASE[device]
        indices = scenario["subset_indices"].get(device, list(range(len(cves))))
        for idx in indices:
            if idx < len(cves):
                cve_id, score, desc, product = cves[idx]
                all_vulns.append({
                    "cve_id": cve_id,
                    "cvss": score,
                    "description": desc,
                    "device": device,
                    "product": product
                })

    return {
        "name": scenario_key,
        "description": scenario["description"],
        "devices": scenario["devices"],
        "vulnerabilities": all_vulns,
        "scores": [v["cvss"] for v in all_vulns]
    }


# ============================================================
# 4. NVD Aggregate Analysis
# ============================================================

def analyze_nvd_database():
    """Analyze the full SOHO CVE database for statistics."""

    print("=" * 70)
    print("NVD DATA ANALYSIS: SOHO Device Vulnerability Profiles")
    print("=" * 70)

    # Per-device analysis
    all_scores = []
    device_results = {}

    for device, cves in SOHO_CVE_DATABASE.items():
        scores = [cve[1] for cve in cves]
        all_scores.extend(scores)
        zulu = ZULUEngine.compute(scores)
        triage, color, desc = ZULUEngine.triage_level(zulu)
        readability = ZULUEngine.compare_readability(scores)

        device_results[device] = {
            "n_cves": len(cves),
            "scores": scores,
            "zulu": zulu,
            "triage": triage,
            "readability": readability
        }

        print(f"\n{device} ({len(cves)} CVEs)")
        print(f"  Scores: {sorted(scores, reverse=True)}")
        print(f"  ZULU:   {zulu['vector_str']}")
        print(f"  Triage: {triage} — {desc}")
        print(f"  Compression: {readability['cvss_data_points']} data points -> 5 (ratio: {readability['compression_ratio']}x)")

    # Aggregate statistics
    print("\n" + "=" * 70)
    print("AGGREGATE STATISTICS")
    print("=" * 70)

    total_cves = len(all_scores)
    n_critical = sum(1 for s in all_scores if s >= 9.0)
    n_high = sum(1 for s in all_scores if 7.0 <= s < 9.0)
    n_medium = sum(1 for s in all_scores if 4.0 <= s < 7.0)
    n_low = sum(1 for s in all_scores if s < 4.0)
    # Note: bands aligned with CVSS v3.1 qualitative ratings (FIRST)

    print(f"Total SOHO CVEs analyzed: {total_cves}")
    print(f"  Critical (>=9.0): {n_critical} ({n_critical/total_cves*100:.1f}%)")
    print(f"  High (7.0-8.9):   {n_high} ({n_high/total_cves*100:.1f}%)")
    print(f"  Medium (4.0-6.9): {n_medium} ({n_medium/total_cves*100:.1f}%)")
    print(f"  Low (<4.0):       {n_low} ({n_low/total_cves*100:.1f}%)")
    print(f"  Mean CVSS:        {sum(all_scores)/len(all_scores):.2f}")
    print(f"  Max CVSS:         {max(all_scores)}")
    print(f"  Devices with Critical: {sum(1 for d in device_results.values() if d['zulu']['M'] >= 9)}/{len(device_results)}")

    return device_results, all_scores


# ============================================================
# 5. Scenario Analysis
# ============================================================

def analyze_scenarios():
    """Run ZULU analysis on all predefined scenarios."""

    print("\n" + "=" * 70)
    print("SCENARIO-BASED EVALUATION")
    print("=" * 70)

    scenario_results = {}

    for key in SCENARIOS:
        scenario = build_scenario(key)
        scores = scenario["scores"]
        zulu = ZULUEngine.compute(scores)
        triage, color, desc = ZULUEngine.triage_level(zulu)
        readability = ZULUEngine.compare_readability(scores)

        scenario_results[key] = {
            "scenario": scenario,
            "zulu": zulu,
            "triage": triage,
            "triage_desc": desc,
            "readability": readability
        }

        print(f"\n{'='*60}")
        print(f"Scenario: {key}")
        print(f"{'='*60}")
        print(f"Description: {scenario['description']}")
        print(f"Devices: {', '.join(scenario['devices'])}")
        print(f"Vulnerabilities found: {len(scores)}")
        print(f"")

        # CVSS view (what user sees without ZULU)
        print(f"--- CVSS Full View ({len(scores)} items to process) ---")
        for v in sorted(scenario["vulnerabilities"], key=lambda x: -x["cvss"]):
            print(f"  [{v['cvss']:4.1f}] {v['cve_id']} — {v['description'][:50]}... ({v['device']})")

        # ZULU view
        print(f"\n--- ZULU View (5 items to process) ---")
        print(f"  Vector: {zulu['vector_str']}")
        print(f"  Triage: {triage}")
        print(f"  Interpretation: {desc}")

        for band_name, band_info in zulu["bands_detail"].items():
            cap_marker = " [CAPPED]" if band_info["is_capped"] else ""
            print(f"    {band_name:10s}: {band_info['capped_count']}{cap_marker} (actual: {band_info['raw_count']})")

        print(f"\n  Cognitive load reduction: {readability['compression_ratio']}x")
        print(f"  Data points: {readability['cvss_data_points']} -> {readability['zulu_data_points']}")

    return scenario_results


# ============================================================
# 6. Cross-Scenario Comparison
# ============================================================

def cross_scenario_analysis(scenario_results):
    """Compare ZULU vectors across scenarios."""

    print("\n" + "=" * 70)
    print("CROSS-SCENARIO COMPARISON")
    print("=" * 70)

    print(f"\n{'Scenario':<35} {'Vulns':>5} {'ZULU Vector':<20} {'Triage':<12} {'Compression':>11}")
    print("-" * 90)

    for key, result in scenario_results.items():
        short_key = key[:33]
        n = result["zulu"]["total_vulns"]
        vec = result["zulu"]["vector_str"]
        tri = result["triage"]
        comp = f"{result['readability']['compression_ratio']}x"
        print(f"{short_key:<35} {n:>5} {vec:<20} {tri:<12} {comp:>11}")

    # Ordering test
    print(f"\nOrdering verification (lexicographic by ZULU):")
    sorted_scenarios = sorted(scenario_results.items(),
                               key=lambda x: (x[1]["zulu"]["M"],
                                            x[1]["zulu"]["c1"],
                                            x[1]["zulu"]["c2"],
                                            x[1]["zulu"]["c3"],
                                            x[1]["zulu"]["c4"]))

    for i, (key, result) in enumerate(sorted_scenarios):
        print(f"  {i+1}. {key[:40]:<42} {result['zulu']['vector_str']} -> {result['triage']}")

    # Cap analysis
    print(f"\nCap-at-9 analysis across scenarios:")
    capped_count = 0
    for key, result in scenario_results.items():
        if result["zulu"]["capped_bands"]:
            capped_count += 1
            print(f"  {key}: Capped in band(s): {', '.join(result['zulu']['capped_bands'])}")
    if capped_count == 0:
        print(f"  No scenario triggered the cap — confirming SOHO design fit.")
    print(f"  Cap triggered: {capped_count}/{len(scenario_results)} scenarios ({capped_count/len(scenario_results)*100:.0f}%)")


# ============================================================
# 7. Generate HTML Visualization
# ============================================================

def generate_html_visualization(scenario_results, output_path):
    """Generate an interactive HTML visualization of all scenarios."""

    scenarios_html = ""
    for key, result in scenario_results.items():
        zulu = result["zulu"]
        triage, triage_color, triage_desc = ZULUEngine.triage_level(zulu)

        # Build band bars
        bands_html = ""
        for band_name in ["Critical", "High", "Medium", "Low"]:
            info = zulu["bands_detail"][band_name]
            bar_width = (info["capped_count"] / 9) * 100
            cap_text = " (9+)" if info["is_capped"] else ""
            bands_html += f"""
            <div class="band-row">
                <span class="band-label" style="color:{info['color']}">{band_name}</span>
                <div class="band-bar-bg">
                    <div class="band-bar" style="width:{bar_width}%;background:{info['color']}"></div>
                </div>
                <span class="band-count">{info['capped_count']}{cap_text}</span>
            </div>"""

        # Vulnerability list
        vuln_rows = ""
        for v in sorted(result["scenario"]["vulnerabilities"], key=lambda x: -x["cvss"]):
            severity_class = "critical" if v["cvss"] >= 9.0 else "high" if v["cvss"] >= 7.0 else "medium" if v["cvss"] >= 4.0 else "low"  # CVSS v3.1 aligned
            vuln_rows += f"""
            <tr class="vuln-{severity_class}">
                <td>{v['cvss']}</td>
                <td>{v['cve_id']}</td>
                <td>{v['description'][:60]}</td>
                <td>{v['device']}</td>
            </tr>"""

        scenarios_html += f"""
        <div class="scenario-card">
            <h2>{key}</h2>
            <p class="description">{result['scenario']['description']}</p>

            <div class="comparison">
                <div class="cvss-view">
                    <h3>CVSS Full View ({zulu['total_vulns']} data points)</h3>
                    <table class="vuln-table">
                        <tr><th>CVSS</th><th>CVE</th><th>Description</th><th>Device</th></tr>
                        {vuln_rows}
                    </table>
                </div>

                <div class="zulu-view">
                    <h3>ZULU View (5 data points)</h3>
                    <div class="zulu-vector">
                        <div class="m-score" style="background:{triage_color}">{zulu['M']}</div>
                        {bands_html}
                    </div>
                    <div class="triage-badge" style="background:{triage_color}">
                        {triage}
                    </div>
                    <p class="triage-desc">{triage_desc}</p>
                    <p class="compression">Compression: {result['readability']['compression_ratio']}x reduction</p>
                </div>
            </div>
        </div>
        """

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>ZULU Assessment Tool — Scenario Visualization</title>
<style>
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #f5f5f5; color: #333; padding: 20px; }}
    h1 {{ text-align: center; margin: 20px 0; color: #1a237e; }}
    .subtitle {{ text-align: center; color: #666; margin-bottom: 30px; }}
    .scenario-card {{ background: white; border-radius: 8px; padding: 24px; margin-bottom: 24px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }}
    .scenario-card h2 {{ color: #1a237e; margin-bottom: 8px; }}
    .description {{ color: #666; margin-bottom: 16px; font-style: italic; }}
    .comparison {{ display: flex; gap: 24px; }}
    .cvss-view {{ flex: 1.5; }}
    .zulu-view {{ flex: 1; background: #fafafa; padding: 16px; border-radius: 8px; border: 2px solid #e0e0e0; }}
    .vuln-table {{ width: 100%; border-collapse: collapse; font-size: 0.85em; }}
    .vuln-table th {{ background: #e8eaf6; padding: 6px 8px; text-align: left; }}
    .vuln-table td {{ padding: 4px 8px; border-bottom: 1px solid #eee; }}
    .vuln-critical td:first-child {{ color: #d32f2f; font-weight: bold; }}
    .vuln-high td:first-child {{ color: #f57c00; font-weight: bold; }}
    .vuln-medium td:first-child {{ color: #fbc02d; }}
    .vuln-low td:first-child {{ color: #388e3c; }}
    .zulu-vector {{ margin: 12px 0; }}
    .m-score {{ display: inline-block; font-size: 2.5em; font-weight: bold; color: white; padding: 8px 20px; border-radius: 8px; margin-bottom: 12px; }}
    .band-row {{ display: flex; align-items: center; margin: 6px 0; }}
    .band-label {{ width: 70px; font-size: 0.85em; font-weight: bold; }}
    .band-bar-bg {{ flex: 1; height: 20px; background: #eee; border-radius: 4px; margin: 0 8px; }}
    .band-bar {{ height: 100%; border-radius: 4px; transition: width 0.3s; }}
    .band-count {{ width: 40px; text-align: right; font-weight: bold; }}
    .triage-badge {{ display: inline-block; color: white; padding: 6px 16px; border-radius: 20px; font-weight: bold; margin: 12px 0; }}
    .triage-desc {{ color: #666; font-size: 0.9em; }}
    .compression {{ color: #1a237e; font-weight: bold; margin-top: 8px; }}
    h3 {{ margin-bottom: 10px; color: #333; font-size: 1em; }}
    @media (max-width: 768px) {{ .comparison {{ flex-direction: column; }} }}
</style>
</head>
<body>
<h1>ZULU Assessment Tool</h1>
<p class="subtitle">Proof-of-Concept Visualization: CVSS Full View vs. ZULU Compact Vector</p>
{scenarios_html}
</body>
</html>"""

    with open(output_path, "w") as f:
        f.write(html)

    print(f"\nVisualization saved to: {output_path}")


# ============================================================
# Main
# ============================================================

if __name__ == "__main__":
    # 1. NVD Database Analysis
    device_results, all_scores = analyze_nvd_database()

    # 2. Scenario Analysis
    scenario_results = analyze_scenarios()

    # 3. Cross-Scenario Comparison
    cross_scenario_analysis(scenario_results)

    # 4. Generate HTML Visualization
    output_dir = os.path.dirname(os.path.abspath(__file__))
    html_path = os.path.join(output_dir, "zulu_visualization.html")
    generate_html_visualization(scenario_results, html_path)

    print("\n" + "=" * 70)
    print("TOOL DEMO COMPLETE")
    print("=" * 70)
