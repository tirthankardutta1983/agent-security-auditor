"""
Report Generator - Produces HTML and JSON audit reports.
"""

import json
from datetime import datetime
from typing import List
from dataclasses import asdict

from agent_audit import AuditReport, TechniqueMatch
from atlas_mappings import TACTIC_ORDER, SEVERITY_WEIGHTS
from nist_controls import NIST_FUNCTION_COLORS


SEVERITY_COLORS = {
    "CRITICAL": "#c62828",
    "HIGH":     "#e65100",
    "MEDIUM":   "#f57f17",
    "LOW":      "#2e7d32",
}

RISK_RATING_COLORS = {
    "CRITICAL": "#b71c1c",
    "HIGH":     "#bf360c",
    "MEDIUM":   "#e65100",
    "LOW":      "#1b5e20",
}


class HTMLReportGenerator:
    """Generates a self-contained HTML security posture report."""

    def generate(self, report: AuditReport) -> str:
        profile = report.agent_profile
        
        # Group techniques by tactic
        by_tactic = {}
        for match in report.matched_techniques:
            tactic = match.technique.tactic
            if tactic not in by_tactic:
                by_tactic[tactic] = []
            by_tactic[tactic].append(match)

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AI Agent Security Audit — {profile.name}</title>
<style>
  :root {{
    --bg: #0d1117;
    --surface: #161b22;
    --surface2: #21262d;
    --border: #30363d;
    --text: #e6edf3;
    --text-muted: #8b949e;
    --accent: #58a6ff;
    --critical: #ff6b6b;
    --high: #ff9f43;
    --medium: #ffd43b;
    --low: #51cf66;
    --nist-govern: #4dabf7;
    --nist-map: #69db7c;
    --nist-measure: #ffa94d;
    --nist-manage: #da77f2;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'JetBrains Mono', 'Fira Code', 'Courier New', monospace; font-size: 13px; line-height: 1.6; }}
  
  .header {{
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 2rem 3rem;
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
  }}
  .header-left {{ flex: 1; }}
  .header-badge {{
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.15em;
    text-transform: uppercase;
    color: var(--text-muted);
    margin-bottom: 0.4rem;
  }}
  .header-title {{ font-size: 22px; font-weight: 700; color: var(--text); letter-spacing: -0.02em; }}
  .header-meta {{ font-size: 11px; color: var(--text-muted); margin-top: 0.3rem; }}
  .risk-badge {{
    padding: 0.5rem 1.2rem;
    border-radius: 6px;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    border: 1px solid;
  }}
  
  .main {{ max-width: 1100px; margin: 0 auto; padding: 2rem 3rem; }}
  
  .section {{ margin-bottom: 2.5rem; }}
  .section-title {{
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.2em;
    text-transform: uppercase;
    color: var(--text-muted);
    border-bottom: 1px solid var(--border);
    padding-bottom: 0.5rem;
    margin-bottom: 1.2rem;
  }}
  
  .grid-3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; }}
  .grid-2 {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 1rem; }}
  
  .stat-card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 1.2rem;
  }}
  .stat-label {{ font-size: 10px; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.1em; margin-bottom: 0.4rem; }}
  .stat-value {{ font-size: 28px; font-weight: 700; }}
  .stat-sub {{ font-size: 11px; color: var(--text-muted); margin-top: 0.2rem; }}
  
  .score-bar {{
    height: 8px;
    background: var(--surface2);
    border-radius: 4px;
    overflow: hidden;
    margin: 0.4rem 0;
  }}
  .score-fill {{ height: 100%; border-radius: 4px; transition: width 0.3s ease; }}
  
  .summary-box {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-left: 3px solid var(--accent);
    border-radius: 8px;
    padding: 1.2rem 1.5rem;
    white-space: pre-wrap;
    line-height: 1.8;
    font-size: 12px;
  }}
  
  .technique-row {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 1rem 1.2rem;
    margin-bottom: 0.6rem;
    display: grid;
    grid-template-columns: auto 1fr auto auto;
    gap: 1rem;
    align-items: start;
  }}
  .technique-row:hover {{ border-color: var(--accent); }}
  
  .sev-pill {{
    font-size: 9px;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    padding: 3px 8px;
    border-radius: 4px;
    white-space: nowrap;
  }}
  .sev-CRITICAL {{ background: #3b0000; color: var(--critical); border: 1px solid var(--critical); }}
  .sev-HIGH {{ background: #2d1b00; color: var(--high); border: 1px solid var(--high); }}
  .sev-MEDIUM {{ background: #2d2700; color: var(--medium); border: 1px solid var(--medium); }}
  .sev-LOW {{ background: #0a2600; color: var(--low); border: 1px solid var(--low); }}
  
  .technique-id {{ font-size: 10px; color: var(--text-muted); font-family: monospace; }}
  .technique-name {{ font-size: 13px; font-weight: 600; color: var(--text); }}
  .technique-tactic {{ font-size: 10px; color: var(--accent); margin-top: 2px; }}
  .technique-evidence {{
    font-size: 11px;
    color: var(--text-muted);
    margin-top: 0.4rem;
    padding-top: 0.4rem;
    border-top: 1px solid var(--border);
  }}
  .technique-evidence li {{ list-style: none; padding-left: 0; }}
  .technique-evidence li::before {{ content: "→ "; color: var(--accent); }}
  
  .confidence-bar {{
    width: 60px;
    height: 4px;
    background: var(--surface2);
    border-radius: 2px;
    overflow: hidden;
    margin-top: 4px;
  }}
  .confidence-fill {{ height: 100%; border-radius: 2px; background: var(--accent); }}
  
  .tactic-section {{ margin-bottom: 1.5rem; }}
  .tactic-header {{
    font-size: 11px;
    font-weight: 700;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.1em;
    padding: 0.4rem 0;
    margin-bottom: 0.5rem;
    display: flex;
    align-items: center;
    gap: 0.5rem;
  }}
  .tactic-count {{
    background: var(--surface2);
    border-radius: 10px;
    padding: 1px 8px;
    font-size: 10px;
  }}
  
  .control-card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 1rem 1.2rem;
    margin-bottom: 0.6rem;
  }}
  .control-header {{ display: flex; align-items: center; gap: 0.6rem; margin-bottom: 0.5rem; }}
  .control-id {{ font-size: 11px; font-weight: 700; font-family: monospace; }}
  .control-function {{
    font-size: 9px;
    font-weight: 700;
    letter-spacing: 0.1em;
    padding: 2px 7px;
    border-radius: 4px;
    text-transform: uppercase;
  }}
  .fn-GOVERN {{ background: #003180; color: #4dabf7; }}
  .fn-MAP {{ background: #003319; color: #69db7c; }}
  .fn-MEASURE {{ background: #2d1500; color: #ffa94d; }}
  .fn-MANAGE {{ background: #2a0040; color: #da77f2; }}
  
  .control-title {{ font-size: 12px; font-weight: 600; }}
  .control-desc {{ font-size: 11px; color: var(--text-muted); margin-bottom: 0.5rem; }}
  .guidance-list {{ padding-left: 0; }}
  .guidance-list li {{
    list-style: none;
    font-size: 11px;
    color: var(--text-muted);
    padding: 2px 0;
  }}
  .guidance-list li::before {{ content: "◆ "; font-size: 7px; color: var(--accent); }}
  
  .mitigation-grid {{
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 0.5rem;
  }}
  .mit-item {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.6rem 0.8rem;
    font-size: 11px;
    display: flex;
    align-items: center;
    gap: 0.5rem;
  }}
  .mit-item::before {{
    content: "✓";
    color: var(--low);
    font-weight: 700;
    flex-shrink: 0;
  }}
  
  .profile-tags {{ display: flex; flex-wrap: wrap; gap: 0.4rem; }}
  .tag {{
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 2px 8px;
    font-size: 10px;
    color: var(--text-muted);
  }}
  .tag.active {{
    background: #0d2137;
    border-color: var(--accent);
    color: var(--accent);
  }}
  
  .tactic-heatmap {{ display: flex; flex-direction: column; gap: 0.4rem; }}
  .heatmap-row {{ display: flex; align-items: center; gap: 0.8rem; }}
  .heatmap-label {{ font-size: 10px; color: var(--text-muted); width: 140px; text-align: right; flex-shrink: 0; }}
  .heatmap-bar-bg {{ flex: 1; height: 16px; background: var(--surface2); border-radius: 3px; overflow: hidden; }}
  .heatmap-bar-fill {{ height: 100%; border-radius: 3px; display: flex; align-items: center; padding-left: 6px; }}
  .heatmap-score {{ font-size: 9px; font-weight: 700; color: white; }}
  
  .footer {{
    border-top: 1px solid var(--border);
    padding: 1.5rem 3rem;
    text-align: center;
    font-size: 10px;
    color: var(--text-muted);
    margin-top: 3rem;
  }}
  
  @media print {{
    body {{ background: white; color: #111; }}
    .header, .stat-card, .technique-row, .control-card {{ background: #f8f9fa; border-color: #dee2e6; }}
  }}
</style>
</head>
<body>

<div class="header">
  <div class="header-left">
    <div class="header-badge">AI Agent Security Audit Report</div>
    <div class="header-title">{profile.name}</div>
    <div class="header-meta">
      Generated: {report.timestamp} &nbsp;·&nbsp; 
      MITRE ATLAS v4.5.2 &nbsp;·&nbsp; 
      NIST AI RMF 1.0 &nbsp;·&nbsp;
      Techniques matched: {len(report.matched_techniques)}
    </div>
  </div>
  <div class="risk-badge" style="
    background: {RISK_RATING_COLORS.get(report.risk_rating, '#333')}22;
    color: {RISK_RATING_COLORS.get(report.risk_rating, '#888')};
    border-color: {RISK_RATING_COLORS.get(report.risk_rating, '#555')};
    font-size: 18px;
    padding: 0.8rem 1.5rem;
  ">
    {report.risk_rating}<br>
    <span style="font-size: 24px;">{report.overall_risk_score}</span>
    <span style="font-size: 11px; font-weight: 400;">/100</span>
  </div>
</div>

<div class="main">

  <!-- OVERVIEW STATS -->
  <div class="section">
    <div class="section-title">Risk Overview</div>
    <div class="grid-3">
      <div class="stat-card">
        <div class="stat-label">Critical Findings</div>
        <div class="stat-value" style="color: var(--critical);">{len(report.critical_findings)}</div>
        <div class="stat-sub">Require immediate remediation</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">High Findings</div>
        <div class="stat-value" style="color: var(--high);">{len(report.high_findings)}</div>
        <div class="stat-sub">Address before production</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">NIST Controls Mapped</div>
        <div class="stat-value" style="color: var(--accent);">{len(report.recommended_controls)}</div>
        <div class="stat-sub">Across 4 RMF functions</div>
      </div>
    </div>
  </div>

  <!-- EXECUTIVE SUMMARY -->
  <div class="section">
    <div class="section-title">Executive Summary</div>
    <div class="summary-box">{report.executive_summary}</div>
  </div>

  <!-- AGENT PROFILE -->
  <div class="section">
    <div class="section-title">Agent Profile</div>
    <div class="grid-2">
      <div class="stat-card">
        <div class="stat-label">LLM Backbone</div>
        <div style="font-size: 15px; font-weight: 600; color: var(--accent); margin: 0.3rem 0;">
          {profile.llm_backbone or "Not specified"}
        </div>
        <div class="profile-tags">
          {"".join(f'<span class="tag active">{t}</span>' for t in (profile.tools or []))}
        </div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Architecture Flags</div>
        <div class="profile-tags" style="margin-top: 0.4rem;">
          <span class="tag {'active' if profile.is_agentic else ''}">Agentic: {'YES' if profile.is_agentic else 'NO'}</span>
          <span class="tag {'active' if profile.is_autonomous else ''}">Autonomous: {'YES' if profile.is_autonomous else 'NO'}</span>
          <span class="tag {'active' if profile.uses_memory else ''}">Memory: {'YES' if profile.uses_memory else 'NO'}</span>
          <span class="tag {'active' if profile.multi_agent else ''}">Multi-Agent: {'YES' if profile.multi_agent else 'NO'}</span>
          <span class="tag {'active' if profile.processes_pii else ''}">PII: {'YES' if profile.processes_pii else 'NO'}</span>
          <span class="tag {'active' if profile.trains_on_user_data else ''}">Trains on User Data: {'YES' if profile.trains_on_user_data else 'NO'}</span>
          <span class="tag {'active' if profile.is_public_facing else ''}">Public Facing: {'YES' if profile.is_public_facing else 'NO'}</span>
        </div>
      </div>
    </div>
  </div>

  <!-- TACTIC HEATMAP -->
  {self._render_heatmap(report)}

  <!-- ATLAS TECHNIQUE FINDINGS -->
  <div class="section">
    <div class="section-title">MITRE ATLAS Technique Findings</div>
    {self._render_techniques(report, by_tactic)}
  </div>

  <!-- NIST CONTROLS -->
  <div class="section">
    <div class="section-title">NIST AI RMF Control Recommendations</div>
    {self._render_controls(report)}
  </div>

  <!-- TOP MITIGATIONS -->
  <div class="section">
    <div class="section-title">Priority Mitigations</div>
    <div class="mitigation-grid">
      {"".join(f'<div class="mit-item">{m}</div>' for m in report.top_mitigations)}
    </div>
  </div>

</div>

<div class="footer">
  Generated by <strong>AI Agent Security Auditor</strong> — 
  github.com/agent-security-auditor &nbsp;·&nbsp;
  MITRE ATLAS is maintained by MITRE Corporation &nbsp;·&nbsp;
  NIST AI RMF by National Institute of Standards and Technology &nbsp;·&nbsp;
  This report is for security assessment purposes only.
</div>

</body>
</html>"""

    def _render_heatmap(self, report: AuditReport) -> str:
        if not report.tactic_scores:
            return ""
        
        rows = []
        for tactic in TACTIC_ORDER:
            score = report.tactic_scores.get(tactic, 0)
            if score > 0:
                color = self._score_color(score)
                rows.append(f"""
          <div class="heatmap-row">
            <div class="heatmap-label">{tactic}</div>
            <div class="heatmap-bar-bg">
              <div class="heatmap-bar-fill" style="width: {score}%; background: {color};">
                <span class="heatmap-score">{score:.0f}</span>
              </div>
            </div>
          </div>""")

        return f"""
  <div class="section">
    <div class="section-title">Tactic Risk Heatmap</div>
    <div class="tactic-heatmap">
      {"".join(rows)}
    </div>
  </div>"""

    def _score_color(self, score: float) -> str:
        if score >= 75: return "#c62828"
        if score >= 50: return "#e65100"
        if score >= 25: return "#f57f17"
        return "#2e7d32"

    def _render_techniques(self, report: AuditReport, by_tactic: dict) -> str:
        html = []
        for tactic in TACTIC_ORDER:
            matches = by_tactic.get(tactic, [])
            if not matches:
                continue
            
            html.append(f"""
    <div class="tactic-section">
      <div class="tactic-header">
        {tactic}
        <span class="tactic-count">{len(matches)}</span>
      </div>""")
            
            for match in matches:
                t = match.technique
                evidence_items = "".join(f"<li>{e}</li>" for e in match.evidence)
                mitigations_text = ", ".join(t.mitigations[:3]) if t.mitigations else ""
                
                html.append(f"""
      <div class="technique-row">
        <div>
          <div class="technique-id">{t.id}</div>
          <div style="margin-top: 4px;" class="sev-pill sev-{t.severity}">{t.severity}</div>
        </div>
        <div>
          <div class="technique-name">{t.name}</div>
          <div class="technique-tactic">{t.tactic}</div>
          <div class="technique-evidence"><ul>{evidence_items}</ul></div>
          {f'<div style="font-size: 10px; color: #51cf66; margin-top: 0.3rem;">⚑ {mitigations_text}</div>' if mitigations_text else ''}
        </div>
        <div>
          <div style="font-size: 10px; color: var(--text-muted);">Confidence</div>
          <div style="font-size: 14px; font-weight: 700;">{int(match.confidence * 100)}%</div>
          <div class="confidence-bar">
            <div class="confidence-fill" style="width: {int(match.confidence*100)}%;"></div>
          </div>
        </div>
        <div style="min-width: 80px; text-align: right;">
          <div style="font-size: 10px; color: var(--text-muted);">NIST Controls</div>
          <div style="font-size: 18px; font-weight: 700; color: var(--accent);">{len(match.nist_controls)}</div>
        </div>
      </div>""")
            
            html.append("</div>")

        return "\n".join(html)

    def _render_controls(self, report: AuditReport) -> str:
        # Group by function
        by_function = {}
        for control in report.recommended_controls:
            fn = control.function
            if fn not in by_function:
                by_function[fn] = []
            by_function[fn].append(control)

        html = []
        for fn in ["GOVERN", "MAP", "MEASURE", "MANAGE"]:
            controls = by_function.get(fn, [])
            if not controls:
                continue

            html.append(f"""
    <div style="margin-bottom: 1.5rem;">
      <div style="font-size: 10px; font-weight: 700; letter-spacing: 0.15em; color: var(--text-muted); margin-bottom: 0.6rem; text-transform: uppercase;">{fn} Function</div>""")
            
            for c in controls:
                guidance_items = "".join(f"<li>{g}</li>" for g in c.implementation_guidance[:3])
                html.append(f"""
      <div class="control-card">
        <div class="control-header">
          <span class="control-id">{c.id}</span>
          <span class="control-function fn-{fn}">{fn}</span>
          <span class="control-title">{c.subcategory}</span>
        </div>
        <div class="control-desc">{c.description}</div>
        <ul class="guidance-list">{guidance_items}</ul>
      </div>""")
            
            html.append("</div>")

        return "\n".join(html)


class JSONReportGenerator:
    """Generates a machine-readable JSON report."""

    def generate(self, report: AuditReport) -> str:
        output = {
            "metadata": {
                "tool": "AI Agent Security Auditor",
                "version": "1.0.0",
                "timestamp": report.timestamp,
                "frameworks": ["MITRE ATLAS v4.5.2", "NIST AI RMF 1.0"],
            },
            "agent": {
                "name": report.agent_profile.name,
                "llm_backbone": report.agent_profile.llm_backbone,
                "tools": report.agent_profile.tools,
                "permissions": report.agent_profile.permissions,
                "is_agentic": report.agent_profile.is_agentic,
                "is_autonomous": report.agent_profile.is_autonomous,
                "uses_memory": report.agent_profile.uses_memory,
                "multi_agent": report.agent_profile.multi_agent,
                "processes_pii": report.agent_profile.processes_pii,
                "trains_on_user_data": report.agent_profile.trains_on_user_data,
                "is_public_facing": report.agent_profile.is_public_facing,
            },
            "risk_summary": {
                "overall_score": report.overall_risk_score,
                "rating": report.risk_rating,
                "critical_count": len(report.critical_findings),
                "high_count": len(report.high_findings),
                "total_techniques_matched": len(report.matched_techniques),
                "tactic_scores": report.tactic_scores,
            },
            "executive_summary": report.executive_summary,
            "findings": [
                {
                    "technique_id": m.technique.id,
                    "technique_name": m.technique.name,
                    "tactic": m.technique.tactic,
                    "severity": m.technique.severity,
                    "confidence": m.confidence,
                    "evidence": m.evidence,
                    "description": m.technique.description,
                    "mitigations": m.technique.mitigations,
                    "nist_controls": [c.id for c in m.nist_controls],
                }
                for m in report.matched_techniques
            ],
            "nist_controls": [
                {
                    "id": c.id,
                    "function": c.function,
                    "category": c.category,
                    "subcategory": c.subcategory,
                    "description": c.description,
                    "implementation_guidance": c.implementation_guidance,
                }
                for c in report.recommended_controls
            ],
            "top_mitigations": report.top_mitigations,
        }
        return json.dumps(output, indent=2)
