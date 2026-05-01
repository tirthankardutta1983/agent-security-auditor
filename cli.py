#!/usr/bin/env python3
"""
AI Agent Security Auditor — CLI Interface
Usage: python cli.py --help
"""

import sys
import os
import argparse
import json
from pathlib import Path
from datetime import datetime

# Add src to path
sys.path.insert(0, os.path.dirname(__file__))

from agent_audit import AgentSecurityAuditor
from report_generator import HTMLReportGenerator, JSONReportGenerator
from atlas_mappings import SEVERITY_WEIGHTS


# ─── Terminal Colors ───────────────────────────────────────────────────────────
class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    ORANGE  = "\033[38;5;208m"
    YELLOW  = "\033[93m"
    GREEN   = "\033[92m"
    BLUE    = "\033[94m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"

SEVERITY_COLORS = {
    "CRITICAL": C.RED,
    "HIGH":     C.ORANGE,
    "MEDIUM":   C.YELLOW,
    "LOW":      C.GREEN,
}

RISK_COLORS = {
    "CRITICAL": C.RED,
    "HIGH":     C.ORANGE,
    "MEDIUM":   C.YELLOW,
    "LOW":      C.GREEN,
}


def print_banner():
    banner = f"""
{C.CYAN}{C.BOLD}
  ╔═══════════════════════════════════════════════════════════╗
  ║          AI AGENT SECURITY AUDITOR  v1.0.0               ║
  ║   MITRE ATLAS × NIST AI RMF — Agent Threat Mapping       ║
  ╚═══════════════════════════════════════════════════════════╝
{C.RESET}
  {C.GRAY}Maps AI agent architectures to adversarial attack techniques
  and generates security posture reports with risk ratings.{C.RESET}
"""
    print(banner)


def bar(score: float, width: int = 30, char: str = "█") -> str:
    """Render a terminal progress bar."""
    filled = int(score / 100 * width)
    color = C.RED if score >= 75 else C.ORANGE if score >= 50 else C.YELLOW if score >= 25 else C.GREEN
    return f"{color}{char * filled}{C.GRAY}{'░' * (width - filled)}{C.RESET}"


def print_report_terminal(report, verbose: bool = False):
    """Pretty-print the audit report to terminal."""
    profile = report.agent_profile
    rc = RISK_COLORS.get(report.risk_rating, C.WHITE)

    # ── Header ──
    print(f"\n  {C.BOLD}{'─'*60}{C.RESET}")
    print(f"  {C.BOLD}{C.WHITE}Agent: {profile.name}{C.RESET}")
    print(f"  {C.GRAY}LLM: {profile.llm_backbone or 'unspecified'} | "
          f"Tools: {len(profile.tools)} | "
          f"Agentic: {'yes' if profile.is_agentic else 'no'}{C.RESET}")
    print(f"  {C.BOLD}{'─'*60}{C.RESET}\n")

    # ── Risk Score ──
    print(f"  {C.BOLD}OVERALL RISK RATING{C.RESET}")
    print(f"  {rc}{C.BOLD}  {report.risk_rating}  {C.RESET}  {bar(report.overall_risk_score)}  "
          f"{rc}{C.BOLD}{report.overall_risk_score}/100{C.RESET}\n")

    # ── Stats ──
    print(f"  {C.BOLD}FINDINGS SUMMARY{C.RESET}")
    print(f"  {C.RED}● CRITICAL  {len(report.critical_findings):>3}{C.RESET}  "
          f"{C.ORANGE}● HIGH  {len(report.high_findings):>3}{C.RESET}  "
          f"Total techniques matched: {len(report.matched_techniques)}")
    print(f"  NIST AI RMF controls recommended: {C.CYAN}{len(report.recommended_controls)}{C.RESET}\n")

    # ── Tactic Heatmap ──
    if report.tactic_scores:
        print(f"  {C.BOLD}TACTIC RISK HEATMAP{C.RESET}")
        sorted_tactics = sorted(report.tactic_scores.items(), key=lambda x: -x[1])
        for tactic, score in sorted_tactics:
            print(f"  {C.GRAY}{tactic:<22}{C.RESET}  {bar(score, 25)}  {score:.0f}")
        print()

    # ── Findings ──
    print(f"  {C.BOLD}ATLAS TECHNIQUE FINDINGS{C.RESET}")
    for match in report.matched_techniques:
        t = match.technique
        sc = SEVERITY_COLORS.get(t.severity, C.WHITE)
        print(f"\n  {sc}[{t.severity:>8}]{C.RESET}  {C.BOLD}{t.id}{C.RESET}  {t.name}")
        print(f"              {C.GRAY}Tactic: {t.tactic} | Confidence: {int(match.confidence*100)}%{C.RESET}")
        if verbose:
            for e in match.evidence:
                print(f"              {C.DIM}→ {e}{C.RESET}")
            if t.mitigations:
                mits = ", ".join(t.mitigations[:2])
                print(f"              {C.GREEN}✓ Mitigations: {mits}{C.RESET}")

    # ── Executive Summary ──
    print(f"\n  {C.BOLD}{'─'*60}{C.RESET}")
    print(f"  {C.BOLD}EXECUTIVE SUMMARY{C.RESET}")
    for line in report.executive_summary.split("\n"):
        print(f"  {C.GRAY}{line}{C.RESET}")

    # ── Top Mitigations ──
    if report.top_mitigations:
        print(f"\n  {C.BOLD}TOP PRIORITY MITIGATIONS{C.RESET}")
        for i, mit in enumerate(report.top_mitigations[:8], 1):
            print(f"  {C.GREEN}{i:>2}.{C.RESET} {mit}")

    print(f"\n  {C.BOLD}{'─'*60}{C.RESET}\n")


def interactive_mode():
    """Walk the user through agent description with guided prompts."""
    print(f"\n  {C.CYAN}[ INTERACTIVE AUDIT MODE ]{C.RESET}\n")
    print(f"  Answer the following questions about your AI agent.\n")

    name = input(f"  {C.BOLD}Agent name:{C.RESET} ").strip() or "My AI Agent"
    
    print(f"\n  {C.BOLD}Describe your agent{C.RESET} (include: purpose, tools it can use,")
    print(f"  permissions granted, data it accesses, architecture).")
    print(f"  Press {C.CYAN}Enter twice{C.RESET} when done:\n")
    
    lines = []
    while True:
        line = input("  ")
        if line == "" and lines and lines[-1] == "":
            break
        lines.append(line)
    description = "\n".join(lines).strip()

    if not description:
        print(f"\n  {C.RED}No description provided. Exiting.{C.RESET}\n")
        sys.exit(1)

    return name, description


def print_schema_template():
    """Print a minimal copy-paste ready JSON template."""
    template = """{
  "name": "Your Agent Name",
  "description": "Describe what the agent does, who uses it, what data it touches, and how it's deployed.",

  "llm_backbone": "gpt-4 | claude-3-5-sonnet | llama-3 | gemini-1.5-pro | mistral-large | ...",

  "tools": [
    "web_browsing",         // agent can browse internet URLs
    "code_execution",       // agent runs Python / bash / JS
    "file_system_access",   // agent reads or writes files
    "database_write",       // agent has INSERT/UPDATE/DELETE on a DB
    "email_access",         // agent reads inbox or sends email
    "api_calls",            // agent calls external REST/GraphQL APIs
    "rag_retrieval",        // agent queries a vector DB / knowledge base
    "function_calling",     // agent uses LLM tool/function calling
    "document_processing",  // agent parses PDFs, DOCX, spreadsheets
    "code_generation"       // agent writes or modifies source code
  ],

  "permissions": [
    "admin_permissions",    // agent has admin/root rights on any system
    "broad_permissions",    // agent has unrestricted / full access
    "file_write",           // agent can create, modify, or delete files
    "shell_access"          // agent executes shell / terminal commands
  ],

  "is_agentic":          true,   // uses tools + multi-step reasoning
  "is_autonomous":       true,   // no human review between steps
  "uses_memory":         false,  // persistent memory across sessions
  "multi_agent":         false,  // part of a multi-agent system
  "trains_on_user_data": false,  // fine-tunes / RLHF on user inputs
  "processes_pii":       false,  // handles names, emails, health data, etc.
  "is_public_facing":    false   // accessible by external / untrusted users
}"""
    print(f"\n{C.CYAN}{C.BOLD}  AGENT DEFINITION TEMPLATE{C.RESET}\n")
    print(f"  {C.GRAY}Copy this, fill in your values, remove fields you don't need,{C.RESET}")
    print(f"  {C.GRAY}save as agent.json, then run: python3 cli.py --input agent.json{C.RESET}\n")
    print(f"  {C.GRAY}For full field explanations: python3 cli.py --help-input{C.RESET}\n")
    for line in template.split("\n"):
        # Colour comments gray
        if "//" in line:
            parts = line.split("//", 1)
            print(f"  {C.WHITE}{parts[0]}{C.RESET}{C.GRAY}// {parts[1]}{C.RESET}")
        else:
            print(f"  {C.WHITE}{line}{C.RESET}")
    print()


def main():
    parser = argparse.ArgumentParser(
        description="AI Agent Security Auditor — Maps agent architectures to MITRE ATLAS techniques",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # See the full input schema guide (start here if you're new)
  python cli.py --help-input

  # Print a blank JSON template to fill in
  python cli.py --schema

  # Interactive mode (guided prompts)
  python cli.py --interactive

  # From description text
  python cli.py --name "Customer Support Bot" --description "A GPT-4 powered chatbot that ..."

  # From JSON file
  python cli.py --input agent.json

  # Generate HTML report
  python cli.py --input agent.json --output-html report.html

  # Generate JSON + HTML reports together
  python cli.py --input agent.json --output-html report.html --output-json report.json

  # Verbose output (show evidence and mitigations per finding)
  python cli.py --input agent.json --verbose
        """
    )

    parser.add_argument("--name", "-n", help="Agent name")
    parser.add_argument("--description", "-d", help="Agent description text")
    parser.add_argument("--input", "-i", help="Path to agent JSON definition file")
    parser.add_argument("--output-html", help="Save HTML report to this path")
    parser.add_argument("--output-json", help="Save JSON report to this path")
    parser.add_argument("--interactive", action="store_true", help="Interactive guided mode")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show evidence per finding")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress terminal output")
    parser.add_argument("--no-banner", action="store_true", help="Skip banner")
    parser.add_argument("--help-input", action="store_true",
                        help="Show full input schema guide (fields, tools, examples, common mistakes)")
    parser.add_argument("--schema", action="store_true",
                        help="Print the minimal JSON schema template and exit")

    args = parser.parse_args()

    # ── Help flags (exit immediately) ──
    if args.help_input:
        from input_help import print_help
        print_help()
        sys.exit(0)

    if args.schema:
        print_schema_template()
        sys.exit(0)

    if not args.no_banner:
        print_banner()

    auditor = AgentSecurityAuditor()
    report = None

    # ── Input handling ──
    if args.interactive:
        name, description = interactive_mode()
        report = auditor.audit(description, name)
    
    elif args.input:
        path = Path(args.input)
        if not path.exists():
            print(f"\n  {C.RED}Error: File not found: {args.input}{C.RESET}\n")
            sys.exit(1)
        print(f"  {C.GRAY}Loading agent definition from {args.input}...{C.RESET}")
        report = auditor.audit_from_json(str(path))
    
    elif args.description:
        name = args.name or "CLI Agent"
        report = auditor.audit(args.description, name)
    
    else:
        # Default: run example
        print(f"  {C.YELLOW}No input provided. Running built-in example agent...{C.RESET}\n")
        print(f"  {C.GRAY}Use --help for usage options.{C.RESET}\n")
        
        example = """
        A Claude-based autonomous customer research agent for our B2B SaaS company.
        
        The agent uses Claude 3.5 Sonnet as its backbone. It accepts natural language 
        research requests from sales reps and autonomously:
        
        - Browses the internet to gather company information
        - Reads uploaded PDF documents and contracts
        - Queries our internal CRM via API (Salesforce)
        - Writes research summaries to our company database
        - Sends email summaries to the requesting sales rep
        - Maintains memory of past research sessions per customer
        
        It has read/write access to our internal PostgreSQL database and can send 
        emails via our corporate Gmail integration. The agent runs as an autonomous 
        multi-step pipeline with no human review between steps. It processes 
        customer PII including contact details, company financials, and deal history.
        
        Deployed publicly via our internal Slack bot integration.
        """
        report = auditor.audit(example, "Customer Research Agent (Example)")

    # ── Terminal output ──
    if not args.quiet:
        print_report_terminal(report, verbose=args.verbose)

    # ── HTML Report ──
    if args.output_html:
        html_gen = HTMLReportGenerator()
        html = html_gen.generate(report)
        output_path = Path(args.output_html)
        output_path.write_text(html, encoding="utf-8")
        print(f"  {C.GREEN}✓ HTML report saved to: {output_path.resolve()}{C.RESET}")

    # ── JSON Report ──
    if args.output_json:
        json_gen = JSONReportGenerator()
        json_output = json_gen.generate(report)
        output_path = Path(args.output_json)
        output_path.write_text(json_output, encoding="utf-8")
        print(f"  {C.GREEN}✓ JSON report saved to: {output_path.resolve()}{C.RESET}")

    # Exit code based on risk rating
    exit_codes = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    sys.exit(exit_codes.get(report.risk_rating, 0))


if __name__ == "__main__":
    main()
