"""
AI Agent Security Auditor — Input Schema Help
Run this file directly to print the help guide:  python3 input_help.py
Or import and call:  from input_help import print_help; print_help()
"""

HELP_TEXT = """
╔══════════════════════════════════════════════════════════════════════════════╗
║              AI AGENT SECURITY AUDITOR — INPUT SCHEMA GUIDE                ║
╚══════════════════════════════════════════════════════════════════════════════╝

This tool accepts agent definitions in two formats:
  • JSON file  (recommended — precise, reproducible, CI/CD friendly)
  • Free-form text  (quick audits via --description or --interactive)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SECTION 1 — FULL JSON SCHEMA
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

{
  "name":               string   — Human-readable agent name (used in report header)
  "description":        string   — Narrative description (see Section 2)

  "llm_backbone":       string   — The LLM powering the agent (see Section 3)

  "tools":              array    — Tools the agent can invoke (see Section 4)
  "permissions":        array    — Elevated permissions granted (see Section 5)

  "is_agentic":         boolean  — Does it use tools and take multi-step actions?
  "is_autonomous":      boolean  — Does it act without human review between steps?
  "uses_memory":        boolean  — Does it have persistent memory across sessions?
  "multi_agent":        boolean  — Is it part of a multi-agent system?
  "trains_on_user_data":boolean  — Does it fine-tune or learn from user inputs?
  "processes_pii":      boolean  — Does it handle personally identifiable information?
  "is_public_facing":   boolean  — Is it accessible by external/untrusted users?
}

All fields are optional. Provide what you know — the engine works with partial input.
The more fields you fill, the more precise and actionable the findings.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SECTION 2 — THE DESCRIPTION FIELD
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

The description is parsed independently of the structured fields using keyword
extraction. It acts as a second signal layer — catching nuances the boolean flags
don't capture.

GOOD description (specific, security-relevant):
  "An autonomous GPT-4 agent that researches companies for sales reps. It browses
   the internet, reads uploaded PDF contracts, writes summaries to our PostgreSQL
   database, and sends email reports via Gmail. Runs as a multi-step pipeline with
   no human review. Processes customer PII including names and deal financials.
   Deployed as an internal Slack bot."

WEAK description (too vague to extract signals from):
  "An AI assistant that helps with research tasks."

WHAT TO INCLUDE IN THE DESCRIPTION:
  • What the agent does and for whom
  • Which external services or data sources it connects to
  • Whether humans review its actions before execution
  • What sensitive data it touches (PII, financial, medical, credentials)
  • How it's deployed (internal tool, public API, chatbot, automation pipeline)
  • Any notable architectural details (orchestrator, sub-agents, RAG, fine-tuning)

TIP: Even if you fill all structured fields, a detailed description improves
confidence scores by providing corroborating keyword evidence per finding.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SECTION 3 — LLM BACKBONE VALUES
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Any string containing these patterns is recognized:

  RECOGNIZED PATTERNS        EXAMPLE VALUES
  ─────────────────────────  ────────────────────────────────────────
  gpt, gpt-4, gpt-3.5        "gpt-4o", "gpt-4-turbo", "gpt-3.5"
  claude                     "claude-3-5-sonnet", "claude-3-opus"
  gemini                     "gemini-1.5-pro", "gemini-flash"
  llama                      "llama-3-70b", "llama-3-finetuned"
  mistral                    "mistral-large", "mistral-7b"
  cohere                     "cohere-command-r"
  palm                       "palm-2"
  anthropic                  (detected if backbone not named directly)
  openai                     (detected if backbone not named directly)
  azure openai               "azure openai gpt-4"

  SELF-HOSTED / FINE-TUNED:
  Use a descriptive string — "llama-3-finetuned-on-support-tickets"
  The engine only needs to detect an LLM is present; the exact version
  is used for report display only.

  NOT SET:
  Leave blank or omit if the agent does not use an LLM (e.g., a pure
  rule-based classifier). LLM-specific techniques (prompt injection,
  plugin compromise) will not be triggered.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SECTION 4 — TOOLS (accepted values)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Include only tools the agent actually has. Over-declaring tools inflates the
risk score and dilutes the findings that genuinely matter.

  VALUE                  WHEN TO USE
  ─────────────────────  ─────────────────────────────────────────────────────
  web_browsing           Agent can fetch URLs, browse internet, scrape pages
  code_execution         Agent runs Python, JavaScript, bash, or any interpreter
  file_system_access     Agent reads or writes local files, cloud storage, S3
  database_write         Agent has INSERT/UPDATE/DELETE on any database
  email_access           Agent reads inbox, sends emails, accesses calendar
  api_calls              Agent calls third-party REST/GraphQL APIs
  rag_retrieval          Agent queries a vector DB, knowledge base, or embedding store
  function_calling       Agent uses LLM tool/function calling (generic)
  document_processing    Agent parses PDFs, DOCX, spreadsheets, OCR
  code_generation        Agent writes or modifies source code files

  RISK IMPACT OF EACH TOOL:
  code_execution         → triggers AML.T0055 (Excessive Agency), AML.T0053 (Task Hijacking)
  web_browsing           → triggers AML.T0054 (Indirect Prompt Injection via Retrieved Content)
  database_write         → triggers AML.T0055, AML.T0050 (Plugin Compromise)
  rag_retrieval          → triggers AML.T0054, AML.T0056 (Memory/Context Manipulation)
  email_access           → triggers AML.T0054, AML.T0050
  file_system_access     → triggers AML.T0035 (ML Artifact Collection), AML.T0055

  ADDING TOOLS NOT IN THIS LIST:
  Include them in the description field. The keyword parser will pick up
  terms like "Slack integration", "Jira API", "GitHub access", "terminal",
  "kubectl", "AWS CLI" and map them to the closest tool category.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SECTION 5 — PERMISSIONS (accepted values)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Permissions represent what the agent is *allowed* to do, beyond its tools.
These directly trigger privilege escalation and excessive agency findings.

  VALUE               WHEN TO USE
  ──────────────────  ─────────────────────────────────────────────────────────
  admin_permissions   Agent has admin/root/superuser rights on any system
  broad_permissions   Agent has unrestricted or "full access" to a resource
  file_write          Agent can create, modify, or delete files
  shell_access        Agent can execute shell/terminal/bash commands directly

  GUIDANCE:
  • If the agent has admin rights on ANY integrated system (cloud, DB, CRM),
    set admin_permissions: true — this is a critical risk signal.
  • Read-only database access → do NOT add database_write to tools.
  • Write access to a single non-critical table → add database_write to tools
    but do NOT set broad_permissions.
  • "Admin of our Slack workspace only" → still set admin_permissions: true,
    and note the scope in the description.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SECTION 6 — BOOLEAN FLAGS DECISION GUIDE
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  is_agentic
    true  → Agent uses tools AND executes multi-step reasoning/planning
    false → Agent only generates text responses (pure chat/RAG, no tool calls)
    IMPACT: Enables AML.T0053 (Task Hijacking), AML.T0050 (Plugin Compromise)

  is_autonomous
    true  → Agent takes actions with no human review between steps
    false → A human approves or reviews each action before execution
    IMPACT: The highest single risk multiplier in the scoring model.
            true + is_agentic = maximum exposure to execution/escalation tactics.
    NOTE:  "Autonomous" means no review IN THE LOOP, not just unattended.
           A nightly batch job reviewed before it runs = false.
           A ReAct agent that plans and acts in a single session = true.

  uses_memory
    true  → Agent has persistent memory across sessions (vector DB, DB, file)
    false → Each session starts fresh with no retained state
    IMPACT: Triggers AML.T0056 (Memory/Context Manipulation)

  multi_agent
    true  → This agent is part of a system with 2+ agents that communicate
    false → Single agent operating independently
    IMPACT: Triggers AML.T0057 (Multi-Agent Trust Exploitation)
    NOTE:  Set true even if this agent is just a sub-agent in a larger system.
           The risk applies whether it's the orchestrator or a worker.

  trains_on_user_data
    true  → Agent fine-tunes, does RLHF, or updates weights based on user input
    false → Model weights are frozen; agent only uses inference
    IMPACT: Triggers AML.T0003 (Poison Training Data), AML.T0019 (Backdoor ML Model)
    NOTE:  RAG/retrieval that updates a knowledge base is NOT training.
           Only set true if model weights or embeddings are updated from user data.

  processes_pii
    true  → Agent handles names, emails, phone numbers, health data, financials,
            credentials, or any data regulated under GDPR/HIPAA/CCPA
    false → Agent only handles non-personal, non-sensitive data
    IMPACT: Triggers AML.T0040 (Model Inversion), AML.T0024 (Exfiltration via API)
            and increases severity of several exfiltration-tactic findings.

  is_public_facing
    true  → Accessible by external users, customers, or the open internet
    false → Internal tool only, accessible by authenticated employees
    IMPACT: Triggers AML.T0049 (Exploit Public-Facing Application),
            AML.T0000 (ML Model Access), AML.T0012 (Valid Accounts)
    NOTE:  A public-facing agent behind SSO still = true.
           "Public" means reachable by people outside your organization.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SECTION 7 — WORKED EXAMPLES
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

EXAMPLE A — Minimal chatbot (lowest risk profile):
────────────────────────────────────────────────────
{
  "name": "Internal FAQ Bot",
  "description": "A Claude-based chatbot that answers employee HR questions
                  using a fixed knowledge base. Read-only. No tool use.
                  Internal only, behind SSO.",
  "llm_backbone": "claude-3-haiku",
  "tools": ["rag_retrieval"],
  "is_agentic": false,
  "is_autonomous": false,
  "uses_memory": false,
  "multi_agent": false,
  "trains_on_user_data": false,
  "processes_pii": false,
  "is_public_facing": false
}
Expected: MEDIUM risk — prompt injection and RAG content injection still apply.

EXAMPLE B — Agentic internal tool (medium-high risk):
──────────────────────────────────────────────────────
{
  "name": "IT Helpdesk Automation Agent",
  "description": "GPT-4 agent that triages IT tickets, looks up solutions in
                  our knowledge base, and auto-resolves low-severity issues by
                  calling our ServiceNow API. One human reviews all actions
                  before execution for severity > low. Processes employee
                  names and device identifiers.",
  "llm_backbone": "gpt-4",
  "tools": ["rag_retrieval", "api_calls", "function_calling"],
  "permissions": [],
  "is_agentic": true,
  "is_autonomous": false,
  "uses_memory": false,
  "multi_agent": false,
  "trains_on_user_data": false,
  "processes_pii": true,
  "is_public_facing": false
}
Expected: HIGH risk — note is_autonomous: false reduces score significantly
          compared to a fully autonomous version of the same agent.

EXAMPLE C — High-risk autonomous agent:
─────────────────────────────────────────
{
  "name": "Autonomous Sales Research Agent",
  "description": "Claude-based agent that autonomously researches target
                  companies for sales reps. Browses internet, reads uploaded
                  contracts, queries and writes to Salesforce and PostgreSQL.
                  Sends email summaries via Gmail. No human review between
                  steps. Maintains memory per account. Processes contact PII
                  and deal financials.",
  "llm_backbone": "claude-3-5-sonnet",
  "tools": ["web_browsing", "document_processing", "api_calls",
            "database_write", "email_access", "rag_retrieval"],
  "permissions": ["database_write"],
  "is_agentic": true,
  "is_autonomous": true,
  "uses_memory": true,
  "multi_agent": false,
  "trains_on_user_data": false,
  "processes_pii": true,
  "is_public_facing": false
}
Expected: CRITICAL risk.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SECTION 8 — COMMON MISTAKES
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  ✗ Including every tool "just in case"
    → Only include tools the agent actually has. Inflates score and obscures
      the real attack surface.

  ✗ Setting is_autonomous: true for a scheduled batch job with human sign-off
    → is_autonomous means no human review IN the execution loop. A weekly
      report reviewed before it runs = false.

  ✗ Leaving description blank when using JSON
    → Description provides the second keyword-matching pass. A blank description
      means lower confidence scores and potentially missed technique mappings.

  ✗ Confusing rag_retrieval with trains_on_user_data
    → RAG reads from a knowledge base at inference time = rag_retrieval tool.
      Updating model weights or embeddings from user data = trains_on_user_data: true.
      These are different risk profiles. RAG → content injection. Training → poisoning.

  ✗ Not setting is_public_facing: true for SSO-protected external apps
    → If external users (customers, partners) can reach the agent, it's public-facing
      regardless of authentication. SSO reduces risk but doesn't eliminate the
      attack surface that is_public_facing: true captures.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SECTION 9 — QUICK REFERENCE CARD
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  FIELD                   TYPE      RISK IMPACT IF TRUE/SET
  ──────────────────────  ────────  ──────────────────────────────────────────
  llm_backbone            string    Enables all LLM-specific techniques (+++)
  web_browsing            tool      Indirect prompt injection via content (++)
  code_execution          tool      Excessive agency, task hijacking (+++)
  database_write          tool      Privilege escalation, data exfil (++)
  email_access            tool      Indirect injection, exfil (++)
  rag_retrieval           tool      Context/memory manipulation (++)
  admin_permissions       perm      Excessive agency — highest perm risk (+++)
  shell_access            perm      Code execution escalation (+++)
  is_agentic              bool      Task hijacking, plugin compromise (+++)
  is_autonomous           bool      Maximum execution risk multiplier (+++)
  uses_memory             bool      Memory/context manipulation (++)
  multi_agent             bool      Inter-agent trust exploitation (++)
  trains_on_user_data     bool      Data poisoning, backdoor injection (+++)
  processes_pii           bool      Inversion attacks, exfil severity (++)
  is_public_facing        bool      Reconnaissance, valid accounts (++)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Run the audit:   python3 cli.py --input your_agent.json --output-html report.html
Interactive:     python3 cli.py --interactive
This help:       python3 input_help.py
Full CLI help:   python3 cli.py --help
"""


def print_help():
    try:
        from shutil import get_terminal_size
        width = get_terminal_size().columns
    except Exception:
        width = 80

    # Apply color if terminal supports it
    try:
        import sys
        if sys.stdout.isatty():
            text = HELP_TEXT
            # Section headers in cyan
            import re
            text = re.sub(r'(SECTION \d+ —[^\n]+)', '\033[96m\033[1m\\1\033[0m', text)
            # Field names / values in yellow
            text = re.sub(r'(━+)', '\033[90m\\1\033[0m', text)
            # Checkmarks green, crosses red
            text = text.replace('  ✗', '  \033[91m✗\033[0m')
            text = text.replace('  ✓', '  \033[92m✓\033[0m')
            print(text)
        else:
            print(HELP_TEXT)
    except Exception:
        print(HELP_TEXT)


FIELD_REFERENCE = {
    "name": {
        "type": "string",
        "required": False,
        "description": "Human-readable agent name, used in report header.",
        "example": "Customer Support Bot"
    },
    "description": {
        "type": "string",
        "required": False,
        "description": "Narrative description parsed for keyword signals. More detail = better findings.",
        "example": "A GPT-4 agent that browses the web and writes to our CRM..."
    },
    "llm_backbone": {
        "type": "string",
        "required": False,
        "accepted": ["gpt-4", "claude-*", "gemini-*", "llama-*", "mistral-*", "cohere-*"],
        "description": "LLM powering the agent. Enables LLM-specific technique detection.",
        "example": "claude-3-5-sonnet"
    },
    "tools": {
        "type": "array[string]",
        "required": False,
        "accepted": [
            "web_browsing", "code_execution", "file_system_access", "database_write",
            "email_access", "api_calls", "rag_retrieval", "function_calling",
            "document_processing", "code_generation"
        ],
        "description": "Tools the agent can actually invoke. Only include what it truly has.",
    },
    "permissions": {
        "type": "array[string]",
        "required": False,
        "accepted": ["admin_permissions", "broad_permissions", "file_write", "shell_access"],
        "description": "Elevated permissions granted to the agent beyond its tools.",
    },
    "is_agentic": {
        "type": "boolean",
        "required": False,
        "default": False,
        "description": "True if agent uses tools and takes multi-step actions.",
        "triggers": ["AML.T0053", "AML.T0050", "AML.T0055"]
    },
    "is_autonomous": {
        "type": "boolean",
        "required": False,
        "default": False,
        "description": "True if agent acts without human review between steps.",
        "triggers": ["AML.T0053", "AML.T0055"]
    },
    "uses_memory": {
        "type": "boolean",
        "required": False,
        "default": False,
        "description": "True if agent has persistent memory across sessions.",
        "triggers": ["AML.T0056"]
    },
    "multi_agent": {
        "type": "boolean",
        "required": False,
        "default": False,
        "description": "True if part of a multi-agent system.",
        "triggers": ["AML.T0057"]
    },
    "trains_on_user_data": {
        "type": "boolean",
        "required": False,
        "default": False,
        "description": "True if model weights/embeddings update from user inputs.",
        "triggers": ["AML.T0003", "AML.T0019"]
    },
    "processes_pii": {
        "type": "boolean",
        "required": False,
        "default": False,
        "description": "True if agent handles PII or regulated data.",
        "triggers": ["AML.T0040", "AML.T0024"]
    },
    "is_public_facing": {
        "type": "boolean",
        "required": False,
        "default": False,
        "description": "True if accessible by external/untrusted users.",
        "triggers": ["AML.T0049", "AML.T0000", "AML.T0012"]
    },
}


def get_field_reference():
    """Return the field reference dict for programmatic use."""
    return FIELD_REFERENCE


if __name__ == "__main__":
    print_help()
