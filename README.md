# 🛡️ AI Agent Security Auditor

**The first open-source tool for mapping AI agent architectures to MITRE ATLAS attack techniques and NIST AI RMF controls.**

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/)
[![MITRE ATLAS](https://img.shields.io/badge/MITRE-ATLAS%20v4.5.2-red.svg)](https://atlas.mitre.org/)
[![NIST AI RMF](https://img.shields.io/badge/NIST-AI%20RMF%201.0-green.svg)](https://airc.nist.gov/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## What It Does

You describe your AI agent. This tool tells you exactly how an adversary would attack it.

Given a natural-language or structured description of an AI agent's architecture — its LLM backbone, tools, permissions, memory, and data access — the auditor:

1. **Parses** the agent's security-relevant attributes (tools, permissions, architecture flags)
2. **Maps** the agent against 20+ MITRE ATLAS adversarial ML techniques using keyword and attribute matching
3. **Scores** overall risk on a 0–100 scale with CRITICAL/HIGH/MEDIUM/LOW ratings
4. **Generates** a security posture report with a tactic heatmap, per-finding evidence, and confidence scores
5. **Recommends** specific NIST AI RMF controls (GOVERN/MAP/MEASURE/MANAGE) mapped to each threat

**Zero external dependencies.** Pure Python 3.8+. Runs anywhere.

---

## Quick Start

```bash
git clone https://github.com/yourusername/agent-security-auditor
cd agent-security-auditor/src

# Interactive guided audit
python cli.py --interactive

# Audit from JSON definition
python cli.py --input ../examples/soc_multi_agent.json

# Generate HTML + JSON reports
python cli.py --input ../examples/research_agent.json \
              --output-html report.html \
              --output-json report.json

# Use the Python API directly
python -c "
from agent_audit import AgentSecurityAuditor
auditor = AgentSecurityAuditor()
report = auditor.audit(
    agent_name='My Production Agent',
    agent_description='''
        A GPT-4 based autonomous agent with web browsing, code execution,
        and Salesforce CRM write access. Handles customer PII. Deployed
        as public-facing chatbot with persistent memory.
    '''
)
print(f'Risk: {report.risk_rating} ({report.overall_risk_score}/100)')
print(f'Critical findings: {len(report.critical_findings)}')
"
```

---

## Sample Output

```
  ╔═══════════════════════════════════════════════════════════╗
  ║          AI AGENT SECURITY AUDITOR  v1.0.0               ║
  ║   MITRE ATLAS × NIST AI RMF — Agent Threat Mapping       ║
  ╚═══════════════════════════════════════════════════════════╝

  Agent: Multi-Agent SOC Analyst
  LLM: gpt-4 | Tools: 6 | Agentic: yes

  OVERALL RISK RATING
  [ CRITICAL ]  ████████████████████████░░░░░░  89.4/100

  FINDINGS SUMMARY
  ● CRITICAL   6  ● HIGH   8  Total techniques matched: 15
  NIST AI RMF controls recommended: 19

  TACTIC RISK HEATMAP
  Privilege Escalation  █████████████████████████  100
  Execution             ████████████████████░░░░░   80
  Persistence           ███████████████░░░░░░░░░░   60
  Impact                ████████░░░░░░░░░░░░░░░░░   35
  Reconnaissance        █████░░░░░░░░░░░░░░░░░░░░   20

  ATLAS TECHNIQUE FINDINGS

  [ CRITICAL ]  AML.T0051  LLM Prompt Injection
                Tactic: Execution | Confidence: 95%
                → LLM-based agent (gpt-4) increases exposure to this technique
                → Agent attributes match: llm_backbone, tool_calling, accepts_user_input
                ✓ Mitigations: Prompt hardening, Output filtering, Privilege separation

  [ CRITICAL ]  AML.T0050  LLM Plugin Compromise
                Tactic: Privilege Escalation | Confidence: 90%
  ...
```

**HTML report includes:** Dark-mode security dashboard, tactic heatmap, finding evidence, NIST control cards with implementation guidance.

---

## Example Agent Definitions

### JSON Format (Recommended)

```json
{
  "name": "Customer Research Agent",
  "description": "Autonomous agent that researches companies for sales reps...",
  "llm_backbone": "claude-3-5-sonnet",
  "tools": ["web_browsing", "document_processing", "api_calls", "database_write"],
  "permissions": ["database_write"],
  "is_agentic": true,
  "is_autonomous": true,
  "uses_memory": true,
  "processes_pii": true,
  "is_public_facing": false
}
```

### Supported Tool Types

| Tool | Description |
|------|-------------|
| `web_browsing` | Agent can browse internet URLs |
| `code_execution` | Agent can run code (Python, bash, etc.) |
| `file_system_access` | Agent reads/writes local or cloud files |
| `database_write` | Agent has write access to databases |
| `email_access` | Agent can read/send emails or calendar |
| `api_calls` | Agent calls external APIs |
| `rag_retrieval` | Agent retrieves from vector DB / knowledge base |
| `function_calling` | Agent uses tool/function calling |
| `document_processing` | Agent reads PDFs, DOCX, etc. |
| `code_generation` | Agent generates/modifies source code |

---

## Covered MITRE ATLAS Techniques

| Technique ID | Name | Tactic | Severity |
|---|---|---|---|
| AML.T0051 | LLM Prompt Injection | Execution | CRITICAL |
| AML.T0053 | Agentic Task Hijacking | Execution | CRITICAL |
| AML.T0054 | Indirect Prompt Injection via Retrieved Content | Privilege Escalation | CRITICAL |
| AML.T0055 | Excessive Agency Exploitation | Privilege Escalation | CRITICAL |
| AML.T0050 | LLM Plugin Compromise | Privilege Escalation | CRITICAL |
| AML.T0019 | Backdoor ML Model | Persistence | CRITICAL |
| AML.T0003 | Poison Training Data | Resource Development | HIGH |
| AML.T0010 | ML Supply Chain Compromise | Initial Access | HIGH |
| AML.T0043 | Craft Adversarial Data | Execution | HIGH |
| AML.T0056 | Memory/Context Manipulation | Persistence | HIGH |
| AML.T0057 | Multi-Agent Trust Exploitation | Lateral Movement | HIGH |
| AML.T0015 | Evade ML Model | Defense Evasion | HIGH |
| AML.T0031 | Erode ML Model Integrity | Impact | HIGH |
| AML.T0040 | ML Model Inversion Attack | Exfiltration | HIGH |
| AML.T0012 | Valid Accounts | Initial Access | HIGH |
| AML.T0024 | Exfiltration via ML Inference API | Exfiltration | HIGH |
| AML.T0048 | Compromise ML Model | Defense Evasion | HIGH |
| AML.T0000 | ML Model Access | Reconnaissance | MEDIUM |
| AML.T0011 | User Execution | Execution | MEDIUM |
| AML.T0029 | Denial of ML Service | Impact | MEDIUM |
| AML.T0047 | Influence Operations via LLM | Impact | MEDIUM |

---

## NIST AI RMF Control Coverage

Controls are mapped across all four AI RMF functions:

- **GOVERN** — Policies, accountability, organizational risk culture
- **MAP** — Context establishment, risk categorization, third-party risk
- **MEASURE** — Security testing, privacy risk, integrity monitoring
- **MANAGE** — Incident response, risk treatment, continuous monitoring

---

## Python API

```python
from agent_audit import AgentSecurityAuditor
from report_generator import HTMLReportGenerator, JSONReportGenerator

auditor = AgentSecurityAuditor()

# Full audit from text description
report = auditor.audit(
    agent_name="My Agent",
    agent_description="A GPT-4 agent with web browsing and code execution...",
    additional_context={
        "is_autonomous": True,
        "processes_pii": True,
    }
)

# Access results programmatically
print(f"Risk Rating: {report.risk_rating}")
print(f"Risk Score: {report.overall_risk_score}/100")

for finding in report.critical_findings:
    print(f"CRITICAL: {finding.technique.id} — {finding.technique.name}")
    print(f"  Confidence: {finding.confidence:.0%}")
    print(f"  Evidence: {finding.evidence}")

# Generate reports
html = HTMLReportGenerator().generate(report)
json_output = JSONReportGenerator().generate(report)

with open("report.html", "w") as f:
    f.write(html)
```

---

## CI/CD Integration

Use exit codes for automated pipeline gating:

| Exit Code | Risk Rating | Recommended Action |
|---|---|---|
| 0 | LOW | Allow deployment |
| 1 | MEDIUM | Warn, allow with sign-off |
| 2 | HIGH | Block, require security review |
| 3 | CRITICAL | Block, mandatory remediation |

```yaml
# GitHub Actions example
- name: AI Agent Security Audit
  run: |
    python src/cli.py \
      --input agent_definition.json \
      --output-html audit_report.html \
      --quiet
  # Non-zero exit on HIGH/CRITICAL will fail the build
```

---

## Architecture

```
agent-security-auditor/
├── src/
│   ├── agent_audit.py        # Core engine (parser, matcher, scorer)
│   ├── atlas_mappings.py     # MITRE ATLAS technique database
│   ├── nist_controls.py      # NIST AI RMF control mappings
│   ├── report_generator.py   # HTML + JSON report generation
│   └── cli.py                # CLI interface
├── examples/
│   ├── research_agent.json   # Autonomous research agent
│   ├── coding_agent.json     # AI coding assistant
│   └── soc_multi_agent.json  # Multi-agent SOC system
└── reports/                  # Generated reports (gitignored)
```

---

## Roadmap

- [ ] STRIDE threat model integration
- [ ] OWASP LLM Top 10 cross-mapping
- [ ] SBOM / model provenance input support  
- [ ] CVE feed integration for known LLM vulnerabilities
- [ ] VS Code extension for real-time agent code analysis
- [ ] REST API server mode for enterprise integration
- [ ] Sarif output format for GitHub Security tab

---

## Contributing

Contributions welcome. Particularly useful:
- New ATLAS technique mappings (as techniques are added to ATLAS)
- Additional NIST AI RMF sub-category coverage
- Real-world agent definition examples
- Improved keyword/attribute matching heuristics

Please open an issue before large PRs.

---

## References

- [MITRE ATLAS](https://atlas.mitre.org/) — Adversarial Threat Landscape for Artificial-Intelligence Systems
- [NIST AI RMF 1.0](https://airc.nist.gov/) — AI Risk Management Framework
- [OWASP LLM Top 10](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [NIST SP 800-218A](https://csrc.nist.gov/publications/detail/sp/800-218a/final) — Secure Software Development for AI/ML

---

## License

MIT License — see [LICENSE](LICENSE)

---

*Built for security practitioners who need to answer the question: "What are the realistic attack paths against this AI agent, and what controls should I implement?"*
