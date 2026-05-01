"""
AI Agent Security Audit Engine
Core logic for parsing agent descriptions, mapping ATLAS techniques, and scoring risk.
"""

import re
import json
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Tuple
from datetime import datetime

from atlas_mappings import ATLASTechnique, ATLAS_TECHNIQUES, SEVERITY_WEIGHTS, TACTIC_ORDER
from nist_controls import NISTControl, NIST_CONTROLS, CONTROLS_BY_TECHNIQUE


@dataclass
class AgentProfile:
    """Structured representation of an AI agent's security-relevant attributes."""
    name: str
    description: str
    
    # Capabilities
    llm_backbone: str = ""          # e.g., "GPT-4", "Claude 3.5", "Llama 3"
    tools: List[str] = field(default_factory=list)          # tools the agent can invoke
    permissions: List[str] = field(default_factory=list)    # what it's allowed to do
    
    # Inputs
    accepts_user_input: bool = True
    input_types: List[str] = field(default_factory=list)    # text, image, audio, file, etc.
    external_data_sources: List[str] = field(default_factory=list)  # APIs, web, DBs
    
    # Outputs
    output_types: List[str] = field(default_factory=list)
    can_take_actions: bool = False  # can it do things, not just generate text?
    
    # Architecture
    is_agentic: bool = False
    is_autonomous: bool = False
    uses_memory: bool = False
    multi_agent: bool = False
    
    # Data handling
    processes_pii: bool = False
    trains_on_user_data: bool = False
    
    # Deployment
    is_public_facing: bool = False
    deployment_environment: str = ""  # cloud, on-prem, edge
    
    # Raw text for keyword extraction
    raw_input: str = ""


@dataclass
class TechniqueMatch:
    """A matched ATLAS technique with confidence score and evidence."""
    technique: ATLASTechnique
    confidence: float       # 0.0 - 1.0
    evidence: List[str]     # what in the agent description triggered this match
    nist_controls: List[NISTControl] = field(default_factory=list)


@dataclass
class AuditReport:
    """Complete security audit output."""
    agent_profile: AgentProfile
    timestamp: str
    
    matched_techniques: List[TechniqueMatch] = field(default_factory=list)
    
    # Scores
    overall_risk_score: float = 0.0
    risk_rating: str = ""       # CRITICAL, HIGH, MEDIUM, LOW
    
    # Breakdown by tactic
    tactic_scores: Dict[str, float] = field(default_factory=dict)
    
    # Top risks
    critical_findings: List[TechniqueMatch] = field(default_factory=list)
    high_findings: List[TechniqueMatch] = field(default_factory=list)
    
    # All recommended controls
    recommended_controls: List[NISTControl] = field(default_factory=list)
    
    # Summary
    executive_summary: str = ""
    top_mitigations: List[str] = field(default_factory=list)


class AgentParser:
    """
    Parses free-form agent descriptions into structured AgentProfile objects.
    Uses keyword extraction and pattern matching against a security-relevant vocabulary.
    """

    # Tool-related keywords
    TOOL_KEYWORDS = {
        "web_browsing": ["browse", "web", "internet", "url", "http", "fetch", "scrape", "crawl", "search"],
        "code_execution": ["execute", "run code", "python", "javascript", "bash", "shell", "terminal",
                           "sandbox", "repl", "interpreter"],
        "file_system_access": ["file", "read file", "write file", "filesystem", "disk", "directory",
                               "upload", "download", "storage"],
        "database_write": ["database", "sql", "write", "insert", "update", "delete", "mongodb",
                           "postgres", "mysql", "supabase"],
        "email_access": ["email", "gmail", "outlook", "send email", "inbox", "smtp", "calendar"],
        "api_calls": ["api", "rest", "graphql", "webhook", "integration", "connector", "third-party"],
        "code_generation": ["generate code", "write code", "code generation", "copilot"],
        "document_processing": ["document", "pdf", "docx", "parse", "extract", "ocr", "read file"],
        "rag_retrieval": ["rag", "retrieval", "vector", "embedding", "knowledge base", "semantic search",
                          "pinecone", "chromadb", "weaviate"],
        "function_calling": ["function calling", "tool use", "tool calling", "tools", "capabilities",
                             "plugins", "actions"],
    }

    # Permission-level keywords
    PERMISSION_KEYWORDS = {
        "admin_permissions": ["admin", "administrator", "root", "superuser", "elevated", "privileged"],
        "broad_permissions": ["unrestricted", "all access", "full access", "any", "unlimited",
                              "broad", "complete"],
        "file_write": ["write", "modify", "create file", "delete file", "edit"],
        "shell_access": ["shell", "terminal", "bash", "command line", "cli", "exec"],
    }

    # Architecture keywords
    ARCH_KEYWORDS = {
        "agentic": ["agent", "agentic", "autonomous", "plan", "reasoning", "react", "chain of thought",
                    "multi-step", "self-directed"],
        "autonomous": ["autonomous", "automatic", "self-directed", "unsupervised", "no human"],
        "uses_memory": ["memory", "remember", "context", "history", "persistent", "long-term",
                        "episodic", "vector db", "conversation history"],
        "multi_agent": ["multi-agent", "orchestrator", "sub-agent", "agent network", "swarm",
                        "crew", "autogen", "langgraph", "multi agent"],
        "trains_on_user_data": ["fine-tune", "fine tuning", "rlhf", "retrain", "learn from",
                                "feedback loop", "continuous learning"],
        "processes_pii": ["pii", "personal data", "gdpr", "hipaa", "medical", "financial",
                          "password", "credit card", "ssn", "personal information"],
        "is_public_facing": ["public", "user-facing", "customer", "external", "website",
                             "chatbot", "assistant", "product"],
    }

    LLM_PATTERNS = [
        r"gpt-?4", r"gpt-?3\.?5", r"claude", r"gemini", r"llama", r"mistral",
        r"palm", r"cohere", r"anthropic", r"openai", r"azure openai"
    ]

    def parse(self, text: str, name: str = "Unnamed Agent") -> AgentProfile:
        """Parse free-form text into a structured AgentProfile."""
        text_lower = text.lower()
        profile = AgentProfile(name=name, description=text, raw_input=text)

        # Extract LLM backbone
        for pattern in self.LLM_PATTERNS:
            match = re.search(pattern, text_lower)
            if match:
                profile.llm_backbone = match.group(0)
                break
        if not profile.llm_backbone and any(w in text_lower for w in ["llm", "language model", "foundation model"]):
            profile.llm_backbone = "unspecified_llm"

        # Extract tools
        for tool_type, keywords in self.TOOL_KEYWORDS.items():
            if any(kw in text_lower for kw in keywords):
                profile.tools.append(tool_type)

        # Extract permissions
        for perm_type, keywords in self.PERMISSION_KEYWORDS.items():
            if any(kw in text_lower for kw in keywords):
                profile.permissions.append(perm_type)

        # Extract architecture attributes
        for attr, keywords in self.ARCH_KEYWORDS.items():
            if any(kw in text_lower for kw in keywords):
                setattr(profile, attr, True)

        # Infer agentic from tools
        if len(profile.tools) > 2 or "code_execution" in profile.tools or "file_system_access" in profile.tools:
            profile.is_agentic = True
            profile.can_take_actions = True

        # Input types
        for input_type in ["text", "image", "audio", "file", "pdf", "video", "code"]:
            if input_type in text_lower:
                profile.input_types.append(input_type)
        if not profile.input_types:
            profile.input_types = ["text"]  # default

        return profile


class TechniqueMatcher:
    """
    Maps an AgentProfile to relevant ATLAS techniques using keyword matching
    and agent attribute analysis.
    """

    def match(self, profile: AgentProfile) -> List[TechniqueMatch]:
        """Return all applicable ATLAS techniques with confidence scores."""
        matches = []
        
        # Build a combined attribute string for keyword matching
        profile_tokens = self._build_profile_tokens(profile)

        for technique in ATLAS_TECHNIQUES:
            confidence, evidence = self._score_technique(technique, profile, profile_tokens)
            if confidence > 0:
                controls = CONTROLS_BY_TECHNIQUE.get(technique.id, [])
                matches.append(TechniqueMatch(
                    technique=technique,
                    confidence=round(confidence, 2),
                    evidence=evidence,
                    nist_controls=controls
                ))

        # Sort by severity then confidence
        matches.sort(key=lambda m: (
            -SEVERITY_WEIGHTS.get(m.technique.severity, 0),
            -m.confidence
        ))

        return matches

    def _build_profile_tokens(self, profile: AgentProfile) -> set:
        """Build a flat set of tokens from the profile for matching."""
        tokens = set()
        tokens.update(profile.tools)
        tokens.update(profile.permissions)
        tokens.add(profile.raw_input.lower())

        # Boolean flags as tokens
        flag_map = {
            "llm_backbone": bool(profile.llm_backbone),
            "accepts_user_input": profile.accepts_user_input,
            "is_agentic": profile.is_agentic,
            "autonomous": profile.is_autonomous,
            "uses_memory": profile.uses_memory,
            "multi_agent": profile.multi_agent,
            "trains_on_user_data": profile.trains_on_user_data,
            "processes_pii": profile.processes_pii,
            "public_facing": profile.is_public_facing,
            "can_take_actions": profile.can_take_actions,
        }
        for token, active in flag_map.items():
            if active:
                tokens.add(token)

        return tokens

    def _score_technique(
        self,
        technique: ATLASTechnique,
        profile: AgentProfile,
        profile_tokens: set
    ) -> Tuple[float, List[str]]:
        """Score a technique against the profile. Returns (confidence, evidence)."""
        evidence = []
        score = 0.0
        full_text = profile.raw_input.lower()

        # Direct keyword match in raw text
        keyword_hits = [kw for kw in technique.keywords if kw in full_text]
        if keyword_hits:
            score += min(0.5, len(keyword_hits) * 0.15)
            evidence.append(f"Keywords found in description: {', '.join(keyword_hits[:3])}")

        # Agent relevance attribute match
        relevance_hits = []
        for attr in technique.agent_relevance:
            if attr in profile_tokens or attr in full_text:
                relevance_hits.append(attr)

        if relevance_hits:
            score += min(0.6, len(relevance_hits) * 0.2)
            evidence.append(f"Agent attributes match: {', '.join(relevance_hits[:3])}")

        # Boost for LLM-backbone agents on LLM-specific techniques
        LLM_TECHNIQUES = {"AML.T0051", "AML.T0054", "AML.T0053", "AML.T0050", "AML.T0056"}
        if technique.id in LLM_TECHNIQUES and profile.llm_backbone:
            score += 0.3
            evidence.append(f"LLM-based agent ({profile.llm_backbone}) increases exposure to this technique")

        # Boost for agentic agents
        AGENTIC_TECHNIQUES = {"AML.T0053", "AML.T0055", "AML.T0057", "AML.T0050"}
        if technique.id in AGENTIC_TECHNIQUES and profile.is_agentic:
            score += 0.25
            evidence.append("Agentic architecture increases exposure to this technique")

        # Boost for multi-agent
        if technique.id == "AML.T0057" and profile.multi_agent:
            score += 0.4
            evidence.append("Multi-agent architecture is directly relevant")

        # Cap at 1.0
        score = min(score, 1.0)

        return score, evidence


class RiskScorer:
    """
    Computes overall risk scores and ratings from matched techniques.
    Uses a weighted scoring model with severity-based multipliers.
    """

    RATING_THRESHOLDS = [
        (75, "CRITICAL"),
        (50, "HIGH"),
        (25, "MEDIUM"),
        (0,  "LOW"),
    ]

    def score(self, matches: List[TechniqueMatch]) -> Tuple[float, str, Dict[str, float]]:
        """
        Returns (overall_score 0-100, rating, tactic_scores).
        """
        if not matches:
            return 0.0, "LOW", {}

        # Weighted score per technique
        total_weight = 0.0
        weighted_sum = 0.0
        tactic_scores: Dict[str, float] = {}

        for match in matches:
            weight = SEVERITY_WEIGHTS.get(match.technique.severity, 1)
            contribution = match.confidence * weight
            weighted_sum += contribution
            total_weight += weight

            tactic = match.technique.tactic
            if tactic not in tactic_scores:
                tactic_scores[tactic] = 0.0
            tactic_scores[tactic] = min(100.0, tactic_scores[tactic] + contribution * 20)

        # Normalize to 0-100
        if total_weight > 0:
            overall = min(100.0, (weighted_sum / total_weight) * 100 * 1.5)
        else:
            overall = 0.0

        # Cap tactic scores
        tactic_scores = {k: min(100.0, v) for k, v in tactic_scores.items()}

        # Determine rating
        rating = "LOW"
        for threshold, label in self.RATING_THRESHOLDS:
            if overall >= threshold:
                rating = label
                break

        return round(overall, 1), rating, tactic_scores


class MitigationAdvisor:
    """Generates prioritized, deduplicated mitigation recommendations."""

    def recommend(self, matches: List[TechniqueMatch]) -> Tuple[List[NISTControl], List[str]]:
        """
        Returns (deduplicated NIST controls, top 10 concrete mitigations).
        """
        seen_control_ids = set()
        all_controls: List[NISTControl] = []
        all_mitigations: List[str] = []

        # Prioritize by severity
        priority_matches = sorted(
            matches,
            key=lambda m: -SEVERITY_WEIGHTS.get(m.technique.severity, 0)
        )

        for match in priority_matches:
            # ATLAS technique mitigations
            for mit in match.technique.mitigations:
                if mit not in all_mitigations:
                    all_mitigations.append(mit)

            # NIST controls
            for control in match.nist_controls:
                if control.id not in seen_control_ids:
                    seen_control_ids.add(control.id)
                    all_controls.append(control)

        return all_controls, all_mitigations[:15]


class ExecutiveSummaryWriter:
    """Generates human-readable executive summary from audit findings."""

    def write(self, profile: AgentProfile, report: AuditReport) -> str:
        critical_count = len(report.critical_findings)
        high_count = len(report.high_findings)
        total = len(report.matched_techniques)

        lines = [
            f"The {profile.name} agent was assessed against {total} MITRE ATLAS techniques "
            f"and received an overall risk rating of {report.risk_rating} "
            f"(score: {report.overall_risk_score}/100).",
            "",
        ]

        if critical_count > 0:
            crit_names = [m.technique.name for m in report.critical_findings[:3]]
            lines.append(
                f"CRITICAL ATTENTION REQUIRED: {critical_count} critical-severity technique(s) "
                f"were identified, including {', '.join(crit_names)}. "
                f"These should be remediated before production deployment."
            )
            lines.append("")

        if profile.llm_backbone:
            lines.append(
                f"As an LLM-based agent using {profile.llm_backbone}, the system is particularly "
                f"exposed to prompt injection attacks (AML.T0051), which remain the highest-impact "
                f"attack vector for conversational AI agents."
            )

        if profile.is_agentic and profile.can_take_actions:
            lines.append(
                f"The agent's agentic architecture with {len(profile.tools)} tool(s) "
                f"significantly expands the attack surface. Tool abuse and privilege escalation "
                f"via plugin compromise (AML.T0050, AML.T0055) are elevated risks."
            )

        if profile.multi_agent:
            lines.append(
                "The multi-agent architecture introduces inter-agent trust exploitation risks "
                "(AML.T0057). Ensure each agent's identity is verified and communications are signed."
            )

        if profile.trains_on_user_data:
            lines.append(
                "Continuous learning from user data creates an ongoing data poisoning risk (AML.T0003). "
                "Implement rigorous data validation and anomaly detection in the training pipeline."
            )

        lines.append("")
        lines.append(
            f"A total of {len(report.recommended_controls)} NIST AI RMF controls are recommended "
            f"across the GOVERN, MAP, MEASURE, and MANAGE functions. Priority remediation should "
            f"focus on the {len(report.top_mitigations)} specific mitigations listed in this report."
        )

        return "\n".join(lines)


class AgentSecurityAuditor:
    """
    Main orchestrator class. Combines parsing, matching, scoring, and reporting
    into a single audit workflow.
    
    Usage:
        auditor = AgentSecurityAuditor()
        report = auditor.audit(agent_description="...", agent_name="My Agent")
    """

    def __init__(self):
        self.parser = AgentParser()
        self.matcher = TechniqueMatcher()
        self.scorer = RiskScorer()
        self.advisor = MitigationAdvisor()
        self.writer = ExecutiveSummaryWriter()

    def audit(
        self,
        agent_description: str,
        agent_name: str = "Unnamed Agent",
        additional_context: Optional[Dict] = None
    ) -> AuditReport:
        """
        Run a full security audit on an AI agent.
        
        Args:
            agent_description: Free-form text describing the agent's capabilities,
                               tools, permissions, and architecture.
            agent_name: Human-readable name for the agent being audited.
            additional_context: Optional dict with explicit fields to override parsing.
                               Supported keys: tools, permissions, is_agentic, is_autonomous,
                               uses_memory, multi_agent, trains_on_user_data, processes_pii,
                               is_public_facing, llm_backbone
        
        Returns:
            AuditReport with full findings, scores, and recommendations.
        """
        # Step 1: Parse agent description
        profile = self.parser.parse(agent_description, agent_name)

        # Step 2: Apply any explicit overrides
        if additional_context:
            for key, value in additional_context.items():
                if hasattr(profile, key):
                    setattr(profile, key, value)

        # Step 3: Match ATLAS techniques
        matches = self.matcher.match(profile)

        # Step 4: Score risk
        overall_score, rating, tactic_scores = self.scorer.score(matches)

        # Step 5: Get mitigations
        controls, top_mitigations = self.advisor.recommend(matches)

        # Step 6: Categorize findings
        critical_findings = [m for m in matches if m.technique.severity == "CRITICAL"]
        high_findings = [m for m in matches if m.technique.severity == "HIGH"]

        # Step 7: Build report
        report = AuditReport(
            agent_profile=profile,
            timestamp=datetime.utcnow().isoformat() + "Z",
            matched_techniques=matches,
            overall_risk_score=overall_score,
            risk_rating=rating,
            tactic_scores=tactic_scores,
            critical_findings=critical_findings,
            high_findings=high_findings,
            recommended_controls=controls,
            top_mitigations=top_mitigations,
        )

        # Step 8: Generate executive summary
        report.executive_summary = self.writer.write(profile, report)

        return report

    def audit_from_json(self, json_path: str) -> AuditReport:
        """Load agent definition from a JSON file and run audit."""
        with open(json_path) as f:
            data = json.load(f)
        
        description = data.get("description", "")
        name = data.get("name", "Agent from JSON")
        context = {k: v for k, v in data.items() if k not in ("description", "name")}
        
        return self.audit(description, name, context)
