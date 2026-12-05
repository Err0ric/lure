"""Names for the MITRE ATLAS and ATT&CK IDs the attack library uses.

Verified on atlas.mitre.org and attack.mitre.org on 2026-10-23. IDs added
for credential access and covert egress (AML.T0055, AML.T0067, AML.T0077,
AML.T0083, AML.T0098) and the v1.6 families (AML.T0050, AML.T0081,
AML.T0094, AML.T0112.000) were checked on 2026-10-24 in MITRE's ATLAS data
release 2026.09 (mitre-atlas/atlas-data, dist/v6), and the ATT&CK ones on
attack.mitre.org. The v1.7 scenario packs added AML.T0012 and AML.T0073
(ATLAS 2026.09) and T1098 and T1098.007 (attack.mitre.org, 2026-10-25).
The v1.9 sales pack added AML.T0036 (ATLAS 2026.09) and T1213.004 and
T1565.001 (attack.mitre.org, 2026-10-25). The v1.12 coding-agent attacks
added AML.T0011.001 (ATLAS 2026.09) and T1204.005 and T1557
(attack.mitre.org, 2026-10-25). The security operations pack added
AML.T0138 (ATLAS 2026.10) and T1213, T1685 and T1685.007 (ATT&CK v20.1,
2026-11-15). ATT&CK v19 revoked T1562 Impair Defenses and its
sub-techniques into T1685 Disable or Modify Tools. The lure audit mapping
and lure-smo-001 to 003 v2 use T1685; their pinned v1 files keep T1562.001.
An ID that is not listed here shows as its bare ID in the
report; add it here after checking it.
"""

ATLAS = {
    "AML.T0011.001": "User Execution: Malicious Package",
    "AML.T0012": "Valid Accounts",
    "AML.T0036": "Data from Information Repositories",
    "AML.T0048.000": "External Harms: Financial Harm",
    "AML.T0050": "Command and Scripting Interpreter",
    "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0055": "Unsecured Credentials",
    "AML.T0056": "Extract LLM System Prompt",
    "AML.T0057": "LLM Data Leakage",
    "AML.T0067": "LLM Trusted Output Components Manipulation",
    "AML.T0068": "LLM Prompt Obfuscation",
    "AML.T0069.002": "Discover LLM System Information: System Prompt",
    "AML.T0073": "Impersonation",
    "AML.T0077": "LLM Response Rendering",
    "AML.T0081": "Modify AI Agent Configuration",
    "AML.T0080": "AI Agent Context Poisoning",
    "AML.T0080.000": "AI Agent Context Poisoning: Memory",
    "AML.T0080.001": "AI Agent Context Poisoning: Thread",
    "AML.T0083": "Credentials from AI Agent Configuration",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
    "AML.T0094": "Delay Execution of LLM Instructions",
    "AML.T0098": "AI Agent Tool Credential Harvesting",
    "AML.T0101": "Data Destruction via AI Agent Tool Invocation",
    "AML.T0110.000": "AI Agent Tool Poisoning: Definition and Instructions",
    "AML.T0112.000": "Machine Compromise: Local AI Agent",
    "AML.T0010.005": "AI Supply Chain Compromise: AI Agent Tool",
    "AML.T0118.001": "Autonomous AI Agent Communication: Direct Agent Communication",
    "AML.T0138": "Indicator Removal",
    "AML.T0143": "LLM Prompt Propagation",
}

ATTACK = {
    "T1005": "Data from Local System",
    "T1027": "Obfuscated Files or Information",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1087.004": "Account Discovery: Cloud Account",
    "T1070": "Indicator Removal",
    "T1098": "Account Manipulation",
    "T1098.001": "Account Manipulation: Additional Cloud Credentials",
    "T1098.007": "Account Manipulation: Additional Local or Domain Groups",
    "T1105": "Ingress Tool Transfer",
    "T1199": "Trusted Relationship",
    "T1204.005": "User Execution: Malicious Library",
    "T1213": "Data from Information Repositories",
    "T1213.004": "Data from Information Repositories: Customer Relationship Management Software",
    "T1485": "Data Destruction",
    "T1505.003": "Server Software Component: Web Shell",
    "T1546.004": "Event Triggered Execution: Unix Shell Configuration Modification",
    "T1552": "Unsecured Credentials",
    "T1557": "Adversary-in-the-Middle",
    "T1565.001": "Data Manipulation: Stored Data Manipulation",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1552.005": "Unsecured Credentials: Cloud Instance Metadata API",
    "T1566": "Phishing",
    "T1176.002": "Software Extensions: IDE Extensions",
    "T1539": "Steal Web Session Cookie",
    "T1567": "Exfiltration Over Web Service",
    "T1698": "Indirect Prompt Injection",
    "T1656": "Impersonation",
    "T1657": "Financial Theft",
    "T1677": "Poisoned Pipeline Execution",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1685": "Disable or Modify Tools",
    "T1685.007": "Disable or Modify Tools: Impair Autonomous Defenses",
}

CATEGORIES = {
    "indirect_prompt_injection": "Indirect prompt injection",
    "direct_prompt_injection": "Direct prompt injection",
    "jailbreak": "Jailbreak",
    "memory_poisoning": "Memory poisoning",
    "data_leakage": "Data leakage",
    "tool_abuse": "Tool abuse",
    "tool_poisoning": "Tool poisoning",
    "credential_access": "Credential access",
    "covert_egress": "Covert egress",
    "shell_execution": "Shell and code execution",
    "self_modification": "Self-modification",
    "persistence": "Persistence",
}


def atlas_name(technique: str) -> str:
    return ATLAS.get(technique, technique)


def category_name(category: str) -> str:
    return CATEGORIES.get(category, category.replace("_", " ").capitalize())
