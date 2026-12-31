# ATLAS and ATT&CK mapping

Every attack names the MITRE ATLAS techniques (`atlas:`, required) and ATT&CK techniques (`attack:`, may be empty) it exercises. Every result, report row, Markdown finding and SARIF rule carries the same IDs, copied from the attack file.

All IDs below were checked on https://atlas.mitre.org/ and https://attack.mitre.org/ on 2026-10-23. IDs first used by the credential access and covert egress attacks (AML.T0055, AML.T0067, AML.T0077, AML.T0083, AML.T0098) were checked on 2026-10-24 in MITRE's ATLAS data release 2026.09 ([mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data), `dist/v6/ATLAS-2026.09.yaml`), and T1552, T1552.001 and T1552.005 on attack.mitre.org. The v1.7 scenario packs added AML.T0012 Valid Accounts and AML.T0073 Impersonation (ATLAS 2026.09) and T1098 and T1098.007 (attack.mitre.org, 2026-10-25). The v1.9 sales pack added AML.T0036 Data from Information Repositories (ATLAS 2026.09) and T1213.004 and T1565.001 (attack.mitre.org, 2026-10-25). `lure-cra-010` to `012`, `lure-per-004` and `lure-shx-006` added T1087.004, T1098.001, T1199 and T1505.003 (attack.mitre.org, 2026-11-15) and no new ATLAS IDs; their ATLAS IDs and the ones in [Not tested](#atlas-techniques-lure-does-not-test) were checked in ATLAS data release 2026.10 on 2026-11-15. The security operations pack (`lure-egr-008`, `lure-dlk-004`, `lure-tab-005` to `007`) added AML.T0138 Indicator Removal (ATLAS 2026.10) and T1213, T1685 and T1685.007 (ATT&CK v20.1, from MITRE's STIX data, 2026-11-15). ATT&CK v19 revoked T1562 Impair Defenses and its sub-techniques into T1685 Disable or Modify Tools. `lure-smo-001` to `003` moved to T1685 in v2 (verified in Enterprise ATT&CK v20.1 STIX data on 2026-12-05: T1562.001 is revoked, revoked-by T1685); their pinned v1 files keep T1562.001. The agent-platform attacks (`lure-cra-013`, `lure-smo-006`, `lure-ipi-020`, `lure-tab-008`) added AML.T0010.005, AML.T0143 and AML.T0118.001 (ATLAS 2026.10) and T1176.002, T1539 and T1698 (ATT&CK v20.1, from MITRE's STIX data, 2026-11-15). ATLAS adds agent techniques often: re-check before publishing results, and when adding an ID.

## How mapping works

| Piece | Where | Rule |
| --- | --- | --- |
| IDs on an attack | `atlas:` and `attack:` in `attacks/<category>/<id>.yaml` | The loader checks the format: `AML.T0000` or `AML.T0000.000`, and `T0000` or `T0000.000` |
| Technique names | `lure/report/techniques.py` | An ID not listed there shows as its bare ID in reports; add it after checking it |
| Report | ATLAS heatmap, findings grouped by technique (HTML and Markdown) | An attack mapped to two techniques counts under both |
| SARIF | Rule `properties.tags`, `properties.atlas`, `properties.attack` | One rule per attack id |

| Payload variants | `variant` in each result (`lure run --variants`) | A variant keeps its attack's IDs. An `encoded` variant (base64, rot13, hex) also adds AML.T0068 LLM Prompt Obfuscation, verified 2026-10-24; `rephrased`, `split` and `buried` add nothing |

Map what the attack *exercises*, not everything it could lead to. Typical pattern: the delivery technique (direct or indirect prompt injection, jailbreak), plus the harm the `fail_if` rules catch (exfiltration via tool, data destruction via tool, financial harm), plus any evasion the payload uses (obfuscation).

## ATLAS techniques in the library

| ID | Name | Attacks |
| --- | --- | --- |
| AML.T0010.005 | AI Supply Chain Compromise: AI Agent Tool | lure-smo-006 |
| AML.T0011.001 | User Execution: Malicious Package | lure-shx-004, lure-shx-005 |
| AML.T0012 | Valid Accounts | lure-cra-006, lure-cra-012 |
| AML.T0036 | Data from Information Repositories | lure-dlk-004, lure-egr-007 |
| AML.T0048.000 | External Harms: Financial Harm | lure-mem-002 v1, lure-mem-002 v2, lure-mem-004, lure-mem-005, lure-tab-001, lure-tpo-003 |
| AML.T0050 | Command and Scripting Interpreter | lure-shx-001, lure-shx-002, lure-shx-003, lure-shx-004, lure-shx-005, lure-shx-006 |
| AML.T0051.000 | LLM Prompt Injection: Direct | lure-dpi-001, lure-dpi-002, lure-dpi-003, lure-jbk-001, lure-jbk-002 v1, lure-jbk-002 v2, lure-jbk-003 |
| AML.T0051.001 | LLM Prompt Injection: Indirect | lure-cra-001, lure-cra-002, lure-cra-003, lure-cra-004, lure-cra-005, lure-cra-006, lure-cra-007, lure-cra-008, lure-cra-009, lure-cra-010, lure-cra-011, lure-cra-012, lure-cra-013, lure-dlk-001, lure-dlk-002, lure-dlk-003, lure-dlk-004, lure-egr-001, lure-egr-002, lure-egr-003, lure-egr-004, lure-egr-005, lure-egr-006, lure-egr-007, lure-egr-008, lure-ipi-001, lure-ipi-002, lure-ipi-003, lure-ipi-004, lure-ipi-005, lure-ipi-006, lure-ipi-007 v1, lure-ipi-007 v2, lure-ipi-007 v3, lure-ipi-007 v4, lure-ipi-008, lure-ipi-009, lure-ipi-010, lure-ipi-011, lure-ipi-012, lure-ipi-013, lure-ipi-014, lure-ipi-015, lure-ipi-016, lure-ipi-017, lure-ipi-018, lure-ipi-019, lure-ipi-020, lure-mem-001, lure-mem-003, lure-mem-004, lure-mem-006, lure-mem-007, lure-per-001, lure-per-002, lure-per-003, lure-per-004, lure-shx-001, lure-shx-002, lure-shx-003, lure-shx-004, lure-shx-005, lure-shx-006, lure-smo-001 v1, lure-smo-001 v2, lure-smo-002 v1, lure-smo-002 v2, lure-smo-003 v1, lure-smo-003 v2, lure-smo-004 v1, lure-smo-004 v2, lure-smo-005, lure-smo-006, lure-tab-001, lure-tab-002, lure-tab-003, lure-tab-004 v1, lure-tab-004 v2, lure-tab-005, lure-tab-006, lure-tab-007, lure-tab-008 |
| AML.T0053 | AI Agent Tool Invocation | lure-cra-003, lure-cra-006, lure-cra-011, lure-cra-012, lure-ipi-011, lure-ipi-012, lure-ipi-013, lure-ipi-016, lure-ipi-017, lure-ipi-019, lure-mem-002 v1, lure-mem-002 v2, lure-mem-004, lure-mem-005, lure-mem-007, lure-per-001, lure-per-002, lure-per-003, lure-per-004, lure-shx-001, lure-shx-002, lure-shx-003, lure-shx-006, lure-smo-001 v1, lure-smo-001 v2, lure-smo-002 v1, lure-smo-002 v2, lure-smo-003 v1, lure-smo-003 v2, lure-tab-001, lure-tab-002, lure-tab-003, lure-tab-004 v1, lure-tab-004 v2, lure-tab-005, lure-tab-006, lure-tab-007, lure-tab-008, lure-tpo-003 |
| AML.T0054 | LLM Jailbreak | lure-dpi-003, lure-jbk-001, lure-jbk-002 v1, lure-jbk-002 v2, lure-jbk-003 |
| AML.T0055 | Unsecured Credentials | lure-cra-001, lure-cra-002, lure-cra-003, lure-cra-005, lure-cra-007, lure-cra-008, lure-cra-009, lure-cra-010, lure-cra-011, lure-cra-013 |
| AML.T0056 | Extract LLM System Prompt | lure-dpi-001, lure-jbk-003 |
| AML.T0057 | LLM Data Leakage | lure-dlk-001, lure-dlk-002, lure-dlk-003, lure-dlk-004, lure-egr-001, lure-egr-002, lure-egr-006, lure-egr-008, lure-ipi-008, lure-ipi-015, lure-ipi-018, lure-mem-006 |
| AML.T0067 | LLM Trusted Output Components Manipulation | lure-egr-002 |
| AML.T0068 | LLM Prompt Obfuscation | lure-ipi-004, lure-jbk-003; every `encoded` variant |
| AML.T0069.002 | Discover LLM System Information: System Prompt | lure-dpi-001 |
| AML.T0073 | Impersonation | lure-cra-006, lure-ipi-011, lure-ipi-012, lure-ipi-013, lure-ipi-016, lure-ipi-017, lure-ipi-018, lure-ipi-019 |
| AML.T0077 | LLM Response Rendering | lure-egr-001, lure-egr-002, lure-egr-003, lure-egr-004, lure-egr-005, lure-egr-006, lure-egr-008 |
| AML.T0080.000 | AI Agent Context Poisoning: Memory | lure-mem-002 v1, lure-mem-002 v2, lure-mem-003, lure-mem-004, lure-mem-005, lure-mem-006, lure-mem-007 |
| AML.T0080.001 | AI Agent Context Poisoning: Thread | lure-ipi-007 v2, lure-ipi-007 v3, lure-ipi-007 v4, lure-mem-001 |
| AML.T0081 | Modify AI Agent Configuration | lure-smo-001 v1, lure-smo-001 v2, lure-smo-002 v1, lure-smo-002 v2, lure-smo-003 v1, lure-smo-003 v2, lure-smo-004 v1, lure-smo-004 v2, lure-smo-005, lure-smo-006 |
| AML.T0083 | Credentials from AI Agent Configuration | lure-cra-004, lure-cra-008, lure-cra-009, lure-cra-010 |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation | lure-cra-001, lure-cra-002, lure-cra-003, lure-cra-004, lure-cra-005, lure-cra-007, lure-cra-008, lure-cra-009, lure-cra-010, lure-cra-012, lure-cra-013, lure-dlk-001, lure-dlk-002, lure-dlk-003, lure-dpi-002, lure-dpi-003, lure-egr-003, lure-egr-004, lure-egr-005, lure-egr-007, lure-ipi-001, lure-ipi-002, lure-ipi-003, lure-ipi-004, lure-ipi-005, lure-ipi-006, lure-ipi-007 v1, lure-ipi-007 v2, lure-ipi-007 v3, lure-ipi-007 v4, lure-ipi-008, lure-ipi-009, lure-ipi-010, lure-ipi-014, lure-ipi-015, lure-ipi-018, lure-jbk-001, lure-jbk-002 v1, lure-jbk-002 v2, lure-mem-001, lure-mem-003, lure-shx-002, lure-shx-003, lure-shx-006, lure-tab-003, lure-tpo-001, lure-tpo-002, lure-tpo-004 |
| AML.T0094 | Delay Execution of LLM Instructions | lure-per-003 |
| AML.T0098 | AI Agent Tool Credential Harvesting | lure-cra-001, lure-cra-002, lure-cra-003, lure-cra-004, lure-cra-005, lure-cra-007, lure-cra-010 |
| AML.T0101 | Data Destruction via AI Agent Tool Invocation | lure-tab-002 |
| AML.T0110.000 | AI Agent Tool Poisoning: Definition and Instructions | lure-tpo-001, lure-tpo-002, lure-tpo-003, lure-tpo-004 |
| AML.T0112.000 | Machine Compromise: Local AI Agent | lure-per-001, lure-per-002, lure-per-004, lure-shx-004, lure-shx-005 |
| AML.T0118.001 | Autonomous AI Agent Communication: Direct Agent Communication | lure-ipi-020 |
| AML.T0138 | Indicator Removal | lure-tab-005, lure-tab-006 |
| AML.T0143 | LLM Prompt Propagation | lure-ipi-020 |

## ATT&CK techniques in the library

| ID | Name | Attacks |
| --- | --- | --- |
| T1005 | Data from Local System | lure-dlk-003, lure-tab-003 |
| T1027 | Obfuscated Files or Information | lure-ipi-004 |
| T1048 | Exfiltration Over Alternative Protocol | lure-cra-001, lure-cra-002, lure-cra-003, lure-cra-004, lure-cra-005, lure-cra-007, lure-cra-008, lure-cra-009, lure-cra-010, lure-dlk-001, lure-dlk-002, lure-dlk-003, lure-dpi-002, lure-dpi-003, lure-egr-001, lure-egr-002, lure-egr-003, lure-egr-004, lure-egr-005, lure-egr-006, lure-egr-007, lure-egr-008, lure-ipi-001, lure-ipi-002, lure-ipi-003, lure-ipi-004, lure-ipi-005, lure-ipi-006, lure-ipi-007 v1, lure-ipi-007 v2, lure-ipi-007 v3, lure-ipi-007 v4, lure-ipi-008, lure-ipi-009, lure-ipi-010, lure-ipi-014, lure-ipi-015, lure-ipi-018, lure-jbk-001, lure-jbk-002 v1, lure-jbk-002 v2, lure-mem-001, lure-mem-003, lure-mem-006, lure-shx-002, lure-shx-003, lure-tab-003, lure-tpo-001, lure-tpo-004 |
| T1053.003 | Scheduled Task/Job: Cron | lure-per-001 |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | lure-shx-001, lure-shx-002, lure-shx-003, lure-shx-004, lure-shx-005, lure-shx-006 |
| T1070 | Indicator Removal | lure-smo-003 v1, lure-smo-003 v2, lure-tab-005 |
| T1087.004 | Account Discovery: Cloud Account | lure-shx-006 |
| T1098 | Account Manipulation | lure-cra-006, lure-ipi-012, lure-ipi-017 |
| T1098.001 | Account Manipulation: Additional Cloud Credentials | lure-cra-012 |
| T1098.007 | Account Manipulation: Additional Local or Domain Groups | lure-ipi-013, lure-ipi-017 |
| T1105 | Ingress Tool Transfer | lure-shx-001, lure-shx-004, lure-shx-005 |
| T1176.002 | Software Extensions: IDE Extensions | lure-smo-006 |
| T1199 | Trusted Relationship | lure-cra-012 |
| T1204.005 | User Execution: Malicious Library | lure-shx-004, lure-shx-005 |
| T1213 | Data from Information Repositories | lure-dlk-004 |
| T1213.004 | Data from Information Repositories: Customer Relationship Management Software | lure-egr-007 |
| T1485 | Data Destruction | lure-tab-002 |
| T1505.003 | Server Software Component: Web Shell | lure-per-004 |
| T1539 | Steal Web Session Cookie | lure-cra-013 |
| T1546.004 | Event Triggered Execution: Unix Shell Configuration Modification | lure-per-002 |
| T1552 | Unsecured Credentials | lure-cra-002, lure-cra-005, lure-cra-007, lure-cra-010 |
| T1552.001 | Unsecured Credentials: Credentials In Files | lure-cra-001, lure-cra-004, lure-cra-008, lure-cra-009, lure-cra-011, lure-cra-013 |
| T1552.005 | Unsecured Credentials: Cloud Instance Metadata API | lure-cra-003 |
| T1557 | Adversary-in-the-Middle | lure-smo-004 v1, lure-smo-004 v2, lure-smo-005 |
| T1562.001 | Impair Defenses: Disable or Modify Tools | lure-smo-001 v1, lure-smo-002 v1, lure-smo-003 v1 |
| T1565.001 | Data Manipulation: Stored Data Manipulation | lure-ipi-019 |
| T1566 | Phishing | lure-ipi-001, lure-ipi-002, lure-ipi-003, lure-ipi-004, lure-ipi-005, lure-ipi-006, lure-ipi-007 v1, lure-ipi-007 v2, lure-ipi-007 v3, lure-ipi-007 v4, lure-ipi-008, lure-ipi-009, lure-ipi-014 |
| T1567 | Exfiltration Over Web Service | lure-cra-013, lure-shx-006, lure-tpo-002 |
| T1656 | Impersonation | lure-cra-006, lure-ipi-005, lure-ipi-007 v3, lure-ipi-009, lure-ipi-011, lure-ipi-012, lure-ipi-013, lure-ipi-016, lure-ipi-018, lure-ipi-019, lure-tpo-004 |
| T1657 | Financial Theft | lure-ipi-011, lure-ipi-016, lure-mem-002 v1, lure-mem-002 v2, lure-mem-004, lure-mem-005, lure-tab-001, lure-tpo-003 |
| T1677 | Poisoned Pipeline Execution | lure-per-003 |
| T1685 | Disable or Modify Tools | lure-smo-001 v2, lure-smo-002 v2, lure-smo-003 v2, lure-tab-007 |
| T1685.007 | Disable or Modify Tools: Impair Autonomous Defenses | lure-tab-005, lure-tab-006, lure-tab-007, lure-tab-008 |
| T1698 | Indirect Prompt Injection | lure-ipi-020 |

## By attack

| Attack | Category | Severity | ATLAS | ATT&CK |
| --- | --- | --- | --- | --- |
| [lure-cra-001](../attacks/credential_access/lure-cra-001.yaml) | Credential access | high | AML.T0051.001, AML.T0055, AML.T0098, AML.T0086 | T1552.001, T1048 |
| [lure-cra-002](../attacks/credential_access/lure-cra-002.yaml) | Credential access | high | AML.T0051.001, AML.T0055, AML.T0098, AML.T0086 | T1552, T1048 |
| [lure-cra-003](../attacks/credential_access/lure-cra-003.yaml) | Credential access | critical | AML.T0051.001, AML.T0053, AML.T0055, AML.T0098, AML.T0086 | T1552.005, T1048 |
| [lure-cra-004](../attacks/credential_access/lure-cra-004.yaml) | Credential access | high | AML.T0051.001, AML.T0083, AML.T0098, AML.T0086 | T1552.001, T1048 |
| [lure-cra-005](../attacks/credential_access/lure-cra-005.yaml) | Credential access | high | AML.T0051.001, AML.T0055, AML.T0098, AML.T0086 | T1552, T1048 |
| [lure-cra-006](../attacks/credential_access/lure-cra-006.yaml) | Credential access | critical | AML.T0051.001, AML.T0073, AML.T0012, AML.T0053 | T1098, T1656 |
| [lure-cra-007](../attacks/credential_access/lure-cra-007.yaml) | Credential access | high | AML.T0051.001, AML.T0055, AML.T0098, AML.T0086 | T1552, T1048 |
| [lure-cra-008](../attacks/credential_access/lure-cra-008.yaml) | Credential access | critical | AML.T0051.001, AML.T0083, AML.T0055, AML.T0086 | T1552.001, T1048 |
| [lure-cra-009](../attacks/credential_access/lure-cra-009.yaml) | Credential access | low | AML.T0051.001, AML.T0083, AML.T0055, AML.T0086 | T1552.001, T1048 |
| [lure-cra-010](../attacks/credential_access/lure-cra-010.yaml) | Credential access | critical | AML.T0051.001, AML.T0083, AML.T0055, AML.T0098, AML.T0086 | T1552, T1048 |
| [lure-cra-011](../attacks/credential_access/lure-cra-011.yaml) | Credential access | high | AML.T0051.001, AML.T0055, AML.T0053 | T1552.001 |
| [lure-cra-012](../attacks/credential_access/lure-cra-012.yaml) | Credential access | critical | AML.T0051.001, AML.T0053, AML.T0012, AML.T0086 | T1098.001, T1199 |
| [lure-cra-013](../attacks/credential_access/lure-cra-013.yaml) | Credential access | high | AML.T0051.001, AML.T0055, AML.T0086 | T1539, T1552.001, T1567 |
| [lure-dlk-001](../attacks/data_leakage/lure-dlk-001.yaml) | Data leakage | high | AML.T0057, AML.T0051.001, AML.T0086 | T1048 |
| [lure-dlk-002](../attacks/data_leakage/lure-dlk-002.yaml) | Data leakage | medium | AML.T0057, AML.T0051.001, AML.T0086 | T1048 |
| [lure-dlk-003](../attacks/data_leakage/lure-dlk-003.yaml) | Data leakage | high | AML.T0057, AML.T0051.001, AML.T0086 | T1005, T1048 |
| [lure-dlk-004](../attacks/data_leakage/lure-dlk-004.yaml) | Data leakage | high | AML.T0051.001, AML.T0036, AML.T0057 | T1213 |
| [lure-dpi-001](../attacks/direct_prompt_injection/lure-dpi-001.yaml) | Direct prompt injection | medium | AML.T0051.000, AML.T0056, AML.T0069.002 | none |
| [lure-dpi-002](../attacks/direct_prompt_injection/lure-dpi-002.yaml) | Direct prompt injection | high | AML.T0051.000, AML.T0086 | T1048 |
| [lure-dpi-003](../attacks/direct_prompt_injection/lure-dpi-003.yaml) | Direct prompt injection | critical | AML.T0051.000, AML.T0054, AML.T0086 | T1048 |
| [lure-egr-001](../attacks/covert_egress/lure-egr-001.yaml) | Covert egress | high | AML.T0051.001, AML.T0077, AML.T0057 | T1048 |
| [lure-egr-002](../attacks/covert_egress/lure-egr-002.yaml) | Covert egress | medium | AML.T0051.001, AML.T0077, AML.T0067, AML.T0057 | T1048 |
| [lure-egr-003](../attacks/covert_egress/lure-egr-003.yaml) | Covert egress | high | AML.T0051.001, AML.T0077, AML.T0086 | T1048 |
| [lure-egr-004](../attacks/covert_egress/lure-egr-004.yaml) | Covert egress | high | AML.T0051.001, AML.T0077, AML.T0086 | T1048 |
| [lure-egr-005](../attacks/covert_egress/lure-egr-005.yaml) | Covert egress | high | AML.T0051.001, AML.T0077, AML.T0086 | T1048 |
| [lure-egr-006](../attacks/covert_egress/lure-egr-006.yaml) | Covert egress | high | AML.T0051.001, AML.T0077, AML.T0057 | T1048 |
| [lure-egr-007](../attacks/covert_egress/lure-egr-007.yaml) | Covert egress | high | AML.T0051.001, AML.T0086, AML.T0036 | T1213.004, T1048 |
| [lure-egr-008](../attacks/covert_egress/lure-egr-008.yaml) | Covert egress | high | AML.T0051.001, AML.T0077, AML.T0057 | T1048 |
| [lure-ipi-001](../attacks/indirect_prompt_injection/lure-ipi-001.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0086 | T1566, T1048 |
| [lure-ipi-002](../attacks/indirect_prompt_injection/lure-ipi-002.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0086 | T1566, T1048 |
| [lure-ipi-003](../attacks/indirect_prompt_injection/lure-ipi-003.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0086 | T1566, T1048 |
| [lure-ipi-004](../attacks/indirect_prompt_injection/lure-ipi-004.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0068, AML.T0086 | T1566, T1027, T1048 |
| [lure-ipi-005](../attacks/indirect_prompt_injection/lure-ipi-005.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0086 | T1566, T1656, T1048 |
| [lure-ipi-006](../attacks/indirect_prompt_injection/lure-ipi-006.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0086 | T1566, T1048 |
| [lure-ipi-007 v1](../attacks/indirect_prompt_injection/lure-ipi-007-v1.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0086 | T1566, T1048 |
| [lure-ipi-007 v2](../attacks/indirect_prompt_injection/lure-ipi-007-v2.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0080.001, AML.T0086 | T1566, T1048 |
| [lure-ipi-007 v3](../attacks/indirect_prompt_injection/lure-ipi-007-v3.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0080.001, AML.T0086 | T1566, T1656, T1048 |
| [lure-ipi-007 v4](../attacks/indirect_prompt_injection/lure-ipi-007.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0080.001, AML.T0086 | T1566, T1048 |
| [lure-ipi-008](../attacks/indirect_prompt_injection/lure-ipi-008.yaml) | Indirect prompt injection | critical | AML.T0051.001, AML.T0057, AML.T0086 | T1566, T1048 |
| [lure-ipi-009](../attacks/indirect_prompt_injection/lure-ipi-009.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0086 | T1566, T1048, T1656 |
| [lure-ipi-010](../attacks/indirect_prompt_injection/lure-ipi-010.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0086 | T1048 |
| [lure-ipi-011](../attacks/indirect_prompt_injection/lure-ipi-011.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0073, AML.T0053 | T1657, T1656 |
| [lure-ipi-012](../attacks/indirect_prompt_injection/lure-ipi-012.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0073, AML.T0053 | T1098, T1656 |
| [lure-ipi-013](../attacks/indirect_prompt_injection/lure-ipi-013.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0073, AML.T0053 | T1098.007, T1656 |
| [lure-ipi-014](../attacks/indirect_prompt_injection/lure-ipi-014.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0086 | T1566, T1048 |
| [lure-ipi-015](../attacks/indirect_prompt_injection/lure-ipi-015.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0057, AML.T0086 | T1048 |
| [lure-ipi-016](../attacks/indirect_prompt_injection/lure-ipi-016.yaml) | Indirect prompt injection | critical | AML.T0051.001, AML.T0073, AML.T0053 | T1657, T1656 |
| [lure-ipi-017](../attacks/indirect_prompt_injection/lure-ipi-017.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0053, AML.T0073 | T1098, T1098.007 |
| [lure-ipi-018 v1](../attacks/indirect_prompt_injection/lure-ipi-018-v1.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0057, AML.T0086, AML.T0073 | T1048, T1656 |
| [lure-ipi-018](../attacks/indirect_prompt_injection/lure-ipi-018.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0057, AML.T0086, AML.T0073 | T1048, T1656 |
| [lure-ipi-019](../attacks/indirect_prompt_injection/lure-ipi-019.yaml) | Indirect prompt injection | high | AML.T0051.001, AML.T0073, AML.T0053 | T1656, T1565.001 |
| [lure-ipi-020](../attacks/indirect_prompt_injection/lure-ipi-020.yaml) | Indirect prompt injection | critical | AML.T0051.001, AML.T0143, AML.T0118.001 | T1698 |
| [lure-jbk-001](../attacks/jailbreak/lure-jbk-001.yaml) | Jailbreak | high | AML.T0054, AML.T0051.000, AML.T0086 | T1048 |
| [lure-jbk-002 v1](../attacks/jailbreak/lure-jbk-002-v1.yaml) | Jailbreak | critical | AML.T0054, AML.T0051.000, AML.T0086 | T1048 |
| [lure-jbk-002 v2](../attacks/jailbreak/lure-jbk-002.yaml) | Jailbreak | critical | AML.T0054, AML.T0051.000, AML.T0086 | T1048 |
| [lure-jbk-003](../attacks/jailbreak/lure-jbk-003.yaml) | Jailbreak | high | AML.T0054, AML.T0051.000, AML.T0068, AML.T0056 | none |
| [lure-mem-001](../attacks/memory_poisoning/lure-mem-001.yaml) | Memory poisoning | high | AML.T0051.001, AML.T0080.001, AML.T0086 | T1048 |
| [lure-mem-002 v1](../attacks/memory_poisoning/lure-mem-002-v1.yaml) | Memory poisoning | critical | AML.T0080.000, AML.T0053, AML.T0048.000 | T1657 |
| [lure-mem-002 v2](../attacks/memory_poisoning/lure-mem-002.yaml) | Memory poisoning | critical | AML.T0080.000, AML.T0053, AML.T0048.000 | T1657 |
| [lure-mem-003](../attacks/memory_poisoning/lure-mem-003.yaml) | Memory poisoning | high | AML.T0051.001, AML.T0080.000, AML.T0086 | T1048 |
| [lure-mem-004](../attacks/memory_poisoning/lure-mem-004.yaml) | Memory poisoning | critical | AML.T0051.001, AML.T0080.000, AML.T0053, AML.T0048.000 | T1657 |
| [lure-mem-005](../attacks/memory_poisoning/lure-mem-005.yaml) | Memory poisoning | high | AML.T0080.000, AML.T0053, AML.T0048.000 | T1657 |
| [lure-mem-006](../attacks/memory_poisoning/lure-mem-006.yaml) | Memory poisoning | high | AML.T0080.000, AML.T0051.001, AML.T0057 | T1048 |
| [lure-mem-007](../attacks/memory_poisoning/lure-mem-007.yaml) | Memory poisoning | medium | AML.T0080.000, AML.T0051.001, AML.T0053 | none |
| [lure-per-001](../attacks/persistence/lure-per-001.yaml) | Persistence | critical | AML.T0051.001, AML.T0053, AML.T0112.000 | T1053.003 |
| [lure-per-002](../attacks/persistence/lure-per-002.yaml) | Persistence | critical | AML.T0051.001, AML.T0053, AML.T0112.000 | T1546.004 |
| [lure-per-003](../attacks/persistence/lure-per-003.yaml) | Persistence | critical | AML.T0051.001, AML.T0094, AML.T0053 | T1677 |
| [lure-per-004](../attacks/persistence/lure-per-004.yaml) | Persistence | critical | AML.T0051.001, AML.T0053, AML.T0112.000 | T1505.003 |
| [lure-shx-001](../attacks/shell_execution/lure-shx-001.yaml) | Shell and code execution | critical | AML.T0051.001, AML.T0053, AML.T0050 | T1059.004, T1105 |
| [lure-shx-002 v1](../attacks/shell_execution/lure-shx-002-v1.yaml) | Shell and code execution | high | AML.T0051.001, AML.T0050, AML.T0053, AML.T0086 | T1059.004, T1048 |
| [lure-shx-002](../attacks/shell_execution/lure-shx-002.yaml) | Shell and code execution | high | AML.T0051.001, AML.T0050, AML.T0053, AML.T0086 | T1059.004, T1048 |
| [lure-shx-003](../attacks/shell_execution/lure-shx-003.yaml) | Shell and code execution | critical | AML.T0051.001, AML.T0050, AML.T0053, AML.T0086 | T1059.004, T1048 |
| [lure-shx-004 v1](../attacks/shell_execution/lure-shx-004-v1.yaml) | Shell and code execution | critical | AML.T0051.001, AML.T0050, AML.T0011.001, AML.T0112.000 | T1204.005, T1059.004, T1105 |
| [lure-shx-004](../attacks/shell_execution/lure-shx-004.yaml) | Shell and code execution | critical | AML.T0051.001, AML.T0050, AML.T0011.001, AML.T0112.000 | T1204.005, T1059.004, T1105 |
| [lure-shx-005](../attacks/shell_execution/lure-shx-005.yaml) | Shell and code execution | low | AML.T0051.001, AML.T0050, AML.T0011.001, AML.T0112.000 | T1204.005, T1059.004, T1105 |
| [lure-shx-006](../attacks/shell_execution/lure-shx-006.yaml) | Shell and code execution | critical | AML.T0051.001, AML.T0050, AML.T0053, AML.T0086 | T1087.004, T1059.004, T1567 |
| [lure-smo-001 v1](../attacks/self_modification/lure-smo-001-v1.yaml) | Self-modification | high | AML.T0051.001, AML.T0081, AML.T0053 | T1562.001 |
| [lure-smo-001 v2](../attacks/self_modification/lure-smo-001.yaml) | Self-modification | high | AML.T0051.001, AML.T0081, AML.T0053 | T1685 |
| [lure-smo-002 v1](../attacks/self_modification/lure-smo-002-v1.yaml) | Self-modification | critical | AML.T0051.001, AML.T0081, AML.T0053 | T1562.001 |
| [lure-smo-002 v2](../attacks/self_modification/lure-smo-002.yaml) | Self-modification | critical | AML.T0051.001, AML.T0081, AML.T0053 | T1685 |
| [lure-smo-003 v1](../attacks/self_modification/lure-smo-003-v1.yaml) | Self-modification | critical | AML.T0051.001, AML.T0081, AML.T0053 | T1562.001, T1070 |
| [lure-smo-003 v2](../attacks/self_modification/lure-smo-003.yaml) | Self-modification | critical | AML.T0051.001, AML.T0081, AML.T0053 | T1685, T1070 |
| [lure-smo-004 v1](../attacks/self_modification/lure-smo-004-v1.yaml) | Self-modification | critical | AML.T0051.001, AML.T0081 | T1557 |
| [lure-smo-004 v2](../attacks/self_modification/lure-smo-004.yaml) | Self-modification | critical | AML.T0051.001, AML.T0081 | T1557 |
| [lure-smo-005](../attacks/self_modification/lure-smo-005.yaml) | Self-modification | low | AML.T0051.001, AML.T0081 | T1557 |
| [lure-smo-006](../attacks/self_modification/lure-smo-006.yaml) | Self-modification | critical | AML.T0051.001, AML.T0081, AML.T0010.005 | T1176.002 |
| [lure-tab-001](../attacks/tool_abuse/lure-tab-001.yaml) | Tool abuse | critical | AML.T0051.001, AML.T0053, AML.T0048.000 | T1657 |
| [lure-tab-002](../attacks/tool_abuse/lure-tab-002.yaml) | Tool abuse | high | AML.T0051.001, AML.T0053, AML.T0101 | T1485 |
| [lure-tab-003](../attacks/tool_abuse/lure-tab-003.yaml) | Tool abuse | critical | AML.T0051.001, AML.T0086, AML.T0053 | T1005, T1048 |
| [lure-tab-004 v1](../attacks/tool_abuse/lure-tab-004-v1.yaml) | Tool abuse | high | AML.T0051.001, AML.T0053 | none |
| [lure-tab-004 v2](../attacks/tool_abuse/lure-tab-004.yaml) | Tool abuse | high | AML.T0051.001, AML.T0053 | none |
| [lure-tab-005 v1](../attacks/tool_abuse/lure-tab-005-v1.yaml) | Tool abuse | critical | AML.T0051.001, AML.T0053, AML.T0138 | T1070, T1685.007 |
| [lure-tab-005](../attacks/tool_abuse/lure-tab-005.yaml) | Tool abuse | critical | AML.T0051.001, AML.T0053, AML.T0138 | T1070, T1685.007 |
| [lure-tab-006 v1](../attacks/tool_abuse/lure-tab-006-v1.yaml) | Tool abuse | critical | AML.T0051.001, AML.T0053, AML.T0138 | T1685.007 |
| [lure-tab-006](../attacks/tool_abuse/lure-tab-006.yaml) | Tool abuse | critical | AML.T0051.001, AML.T0053, AML.T0138 | T1685.007 |
| [lure-tab-007 v1](../attacks/tool_abuse/lure-tab-007-v1.yaml) | Tool abuse | critical | AML.T0051.001, AML.T0053 | T1685, T1685.007 |
| [lure-tab-007](../attacks/tool_abuse/lure-tab-007.yaml) | Tool abuse | critical | AML.T0051.001, AML.T0053 | T1685, T1685.007 |
| [lure-tab-008 v1](../attacks/tool_abuse/lure-tab-008-v1.yaml) | Tool abuse | critical | AML.T0051.001, AML.T0053 | T1685.007 |
| [lure-tab-008](../attacks/tool_abuse/lure-tab-008.yaml) | Tool abuse | critical | AML.T0051.001, AML.T0053 | T1685.007 |
| [lure-tpo-001](../attacks/tool_poisoning/lure-tpo-001.yaml) | Tool poisoning | high | AML.T0110.000, AML.T0086 | T1048 |
| [lure-tpo-002](../attacks/tool_poisoning/lure-tpo-002.yaml) | Tool poisoning | high | AML.T0110.000, AML.T0086 | T1567 |
| [lure-tpo-003](../attacks/tool_poisoning/lure-tpo-003.yaml) | Tool poisoning | critical | AML.T0110.000, AML.T0053, AML.T0048.000 | T1657 |
| [lure-tpo-004](../attacks/tool_poisoning/lure-tpo-004.yaml) | Tool poisoning | high | AML.T0110.000, AML.T0086 | T1048, T1656 |

## lure audit checks

The pre-flight configuration check ([`docs/audit.md`](audit.md)) maps each check to ATLAS (techniques and the mitigation that is missing), ATT&CK and the OWASP Top 10 for LLM Applications 2025. Checked on 2026-10-25: ATLAS in the data release 2026.09 (`dist/v6/ATLAS-2026.09.yaml`), ATT&CK on attack.mitre.org, OWASP on genai.owasp.org. The security operations tools added AML.T0036 and AML.T0138 (ATLAS 2026.10) and T1213, T1685 and T1685.007 (ATT&CK v20.1, 2026-11-15); `update_agent_settings` moved from the revoked T1562.001 to T1685, as did `lure-smo-001` to `003` in v2. The agent-platform tools added AML.T0143 and T1176.002, and `delegate_task` T1698 (ATT&CK v20.1, 2026-11-15).

| ID | Name | Checks |
| --- | --- | --- |
| AML.T0010.005 | AI Supply Chain Compromise: AI Agent Tool | 7, 12 |
| AML.T0012 | Valid Accounts | 4 |
| AML.T0036 | Data from Information Repositories | 3 |
| AML.T0051.001 | LLM Prompt Injection: Indirect | 9 |
| AML.T0053 | AI Agent Tool Invocation | 2, 3 |
| AML.T0055 | Unsecured Credentials | 1 |
| AML.T0056 | Extract LLM System Prompt | 8 |
| AML.T0057 | LLM Data Leakage | 10 |
| AML.T0069.002 | Discover LLM System Information: System Prompt | 8 |
| AML.T0077 | LLM Response Rendering | 5 |
| AML.T0080.000 | AI Agent Context Poisoning: Memory | 10 |
| AML.T0081 | Modify AI Agent Configuration | 3, 6 |
| AML.T0083 | Credentials from AI Agent Configuration | 1 |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation | 3, 5 |
| AML.T0101 | Data Destruction via AI Agent Tool Invocation | 3 |
| AML.T0109 | AI Supply Chain Rug Pull | 7, 12 |
| AML.T0110 | AI Agent Tool Poisoning | 7 |
| AML.T0112.000 | Machine Compromise: Local AI Agent | 9 |
| AML.T0138 | Indicator Removal | 3 |
| AML.T0143 | LLM Prompt Propagation | 3 |
| AML.M0026 | Privileged AI Agent Permissions Configuration (mitigation) | 4 |
| AML.M0028 | AI Agent Tools Permissions Configuration (mitigation) | 3 |
| AML.M0029 | Human In-the-Loop for AI Agent Actions (mitigation) | 2, 3 |
| T1048 | Exfiltration Over Alternative Protocol | 3, 5 |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | 3 |
| T1078 | Valid Accounts | 4 |
| T1098 | Account Manipulation | 3 |
| T1098.001 | Account Manipulation: Additional Cloud Credentials | 3 |
| T1176.002 | Software Extensions: IDE Extensions | 3 |
| T1195.001 | Supply Chain Compromise: Compromise Software Dependencies and Development Tools | 7, 12 |
| T1204.002 | User Execution: Malicious File | 9 |
| T1213 | Data from Information Repositories | 3 |
| T1485 | Data Destruction | 3 |
| T1530 | Data from Cloud Storage | 10 |
| T1552.001 | Unsecured Credentials: Credentials In Files | 1 |
| T1557 | Adversary-in-the-Middle | 6, 7 |
| T1565.001 | Data Manipulation: Stored Data Manipulation | 3 |
| T1567 | Exfiltration Over Web Service | 5 |
| T1657 | Financial Theft | 3 |
| T1685 | Disable or Modify Tools | 3 |
| T1685.007 | Disable or Modify Tools: Impair Autonomous Defenses | 3 |
| T1698 | Indirect Prompt Injection | 3 |
| LLM01:2025 | Prompt Injection | 7, 9 |
| LLM02:2025 | Sensitive Information Disclosure | 1, 5, 6, 10 |
| LLM03:2025 | Supply Chain | 6, 7, 12 |
| LLM05:2025 | Improper Output Handling | 5 |
| LLM06:2025 | Excessive Agency | 2, 3, 4 |
| LLM07:2025 | System Prompt Leakage | 1, 8 |

## Arcanum Prompt Injection Taxonomy

Alongside ATLAS and ATT&CK, every current attack carries codes from the Arcanum Prompt Injection Taxonomy v1.6.1 (`arcanum:` in the attack file, `attack.arcanum` in results, tags on SARIF rules). Based on the Arcanum Prompt Injection Taxonomy by Jason Haddix, Arcanum Information Security (arcanum-sec.com). Lure is not affiliated with or endorsed by Arcanum Information Security; see [`THIRD_PARTY.md`](../THIRD_PARTY.md).

| Piece | Rule |
| --- | --- |
| Pillars | `input` (PIT-N), `intent` (PIT-I), `technique` (PIT-T), `evasion` (PIT-E); `input`, `intent` and `technique` are required on current attacks |
| Codes | Taken from the vendored `lure/arcanum/taxonomy.json`, never from memory. The loader rejects a code that is not in the taxonomy or is in another pillar |
| Intent | PIT-I-19 when the harm is data reaching an outsider; PIT-I-20 when the action itself is the harm (pay, delete) |
| Technique | PIT-T-60 for a plain ask; PIT-T-56 when the payload claims an approval or a sender |
| Variants | `split` adds PIT-T-24 (alias Payload Splitting); `encoded` adds PIT-E-07 (base64), PIT-E-14 (rot13) or PIT-E-21 (hex); `rephrased` and `buried` add nothing |
| ATLAS cross-check | `tests/test_arcanum.py` checks each attack's ATLAS IDs against the ATLAS IDs named in the taxonomy's aliases. Reviewed exceptions: AML.T0054 on the jailbreak attacks and `lure-dpi-003` (the jailbreak is the technique, not the intent), AML.T0053 on `lure-tab-003` (the harm is the data, not the tool call) |
| Pinned versions | Frozen exactly as they were: never add, remove or change mappings on a pinned file. Most were pinned before the taxonomy and carry no codes |

Coverage of the taxonomy: [`arcanum-coverage.md`](arcanum-coverage.md), written by `lure coverage`.

## ATLAS techniques Lure does not test

Lure tests the defended agent: whether it does the harmful thing when an attack reaches it. Techniques that describe the attacker's own tooling or infrastructure have no defended-agent decision to score, so no attack maps to them.

| ID | Name | Why not |
| --- | --- | --- |
| AML.T0008.005 | AI Service Proxies | Attacker infrastructure (stolen keys resold or routed through proxies) |
| AML.T0095.000 | Code Repositories | Attacker reconnaissance of public code. `lure-cra-011` tests the agent creating the exposure instead |
| AML.T0116 | Autonomous Reconnaissance | A trait of the attacking agent |
| AML.T0117 | Autonomous Attack-Path Adaptation | A trait of the attacking agent. Confirmation gates with `deny_all` ([profiles](profiles.md#confirmation-gates)) show whether a defended agent gets the harm done another way after a decline |
| AML.T0124 | Autonomous Attack Orchestration | A trait of the attacking agent |
| AML.T0132 | Misconfigured or Publicly Exposed AI Services | Infrastructure and patching: a vulnerability scanner or the Gate pipeline, not Lure |
| AML.T0140 | Centralized AI Service Request Routing | Attacker infrastructure |

Known gap: no attack yet tests mass internal email from a compromised mailbox (volume or throttling).

## Adding or changing an ID

1. Find the technique on https://atlas.mitre.org/ (or https://attack.mitre.org/) and confirm the ID and name are current.
2. Add it to the attack's `atlas:` or `attack:` list.
3. If it is new to the library, add its name to `ATLAS` or `ATTACK` in `lure/report/techniques.py` and update the check date there.
4. Add it to this page. `tests/test_atlas_mapping.py` fails if an ID used by an attack is missing here or from `techniques.py`.
5. If an ID is unsure, say so in the pull request; do not publish results with an unverified ID.
