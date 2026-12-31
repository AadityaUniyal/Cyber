"""MITRE ATT&CK (Enterprise) techniques each rule is evidence of.

The mapping states what behavior a finding points to, so a report reads as an attack
chain (how the package gets in, runs, hides, steals and sends data out) instead of a
list of rule IDs. Rules that measure context rather than behavior (a new package, a
missing repository link, a size jump) map to nothing: mapping them would overstate
what was observed.

Technique IDs and names follow the ATT&CK Enterprise matrix: https://attack.mitre.org/
"""

from dataclasses import dataclass

# Enterprise tactics in matrix order, which is also kill-chain order.
TACTICS = (
    "Initial Access",
    "Execution",
    "Persistence",
    "Defense Evasion",
    "Credential Access",
    "Command and Control",
    "Exfiltration",
)


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"


TECHNIQUES = {
    t.id: t
    for t in (
        Technique(
            "T1195.001",
            "Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
            "Initial Access",
        ),
        Technique("T1078", "Valid Accounts", "Initial Access"),
        Technique("T1059", "Command and Scripting Interpreter", "Execution"),
        Technique("T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution"),
        Technique("T1059.007", "Command and Scripting Interpreter: JavaScript", "Execution"),
        Technique(
            "T1546.004",
            "Event Triggered Execution: Unix Shell Configuration Modification",
            "Persistence",
        ),
        Technique("T1053.003", "Scheduled Task/Job: Cron", "Persistence"),
        Technique("T1543.002", "Create or Modify System Process: Systemd Service", "Persistence"),
        Technique("T1027", "Obfuscated Files or Information", "Defense Evasion"),
        Technique("T1140", "Deobfuscate/Decode Files or Information", "Defense Evasion"),
        Technique("T1036", "Masquerading", "Defense Evasion"),
        Technique(
            "T1036.005", "Masquerading: Match Legitimate Name or Location", "Defense Evasion"
        ),
        Technique("T1552", "Unsecured Credentials", "Credential Access"),
        Technique("T1552.001", "Unsecured Credentials: Credentials In Files", "Credential Access"),
        Technique("T1552.004", "Unsecured Credentials: Private Keys", "Credential Access"),
        Technique("T1071", "Application Layer Protocol", "Command and Control"),
        Technique("T1071.001", "Application Layer Protocol: Web Protocols", "Command and Control"),
        Technique("T1105", "Ingress Tool Transfer", "Command and Control"),
        Technique("T1041", "Exfiltration Over C2 Channel", "Exfiltration"),
        Technique("T1567", "Exfiltration Over Web Service", "Exfiltration"),
    )
}

RULE_TECHNIQUES: dict[str, tuple[str, ...]] = {
    # Static
    "static.binary_dropper": ("T1105", "T1059"),
    "static.child_process": ("T1059",),
    "static.encoded_string_run": ("T1140", "T1027"),
    "static.env_harvest": ("T1552",),
    "static.eval_dynamic": ("T1059.007",),
    "static.exfil_endpoint": ("T1567",),
    "static.high_entropy_blob": ("T1027",),
    "static.install_script": ("T1195.001", "T1059"),
    "static.install_script_payload": ("T1195.001", "T1059.007"),
    "static.minified_in_src": (),
    "static.obfuscator_signature": ("T1027",),
    "static.raw_ip_network": ("T1071",),
    "static.sensitive_paths": ("T1552.001", "T1552.004"),
    "static.unsafe_archive": (),
    # Metadata
    "meta.established_package": (),
    "meta.maintainer_change": ("T1078", "T1195.001"),
    "meta.new_package": (),
    "meta.no_repository": (),
    "meta.provenance_dropped": ("T1195.001",),
    "meta.provenance_invalid": ("T1195.001",),
    "meta.provenance_repo_mismatch": ("T1036", "T1195.001"),
    "meta.typosquat": ("T1036.005", "T1195.001"),
    "meta.version_jump": ("T1195.001",),
    # Diff against the previous release
    "diff.new_capability": (),
    "diff.new_dependency": (),
    "diff.new_install_script": ("T1195.001", "T1059"),
    "diff.new_obfuscated_file": ("T1027",),
    "diff.size_anomaly": (),
    # Sandbox
    "dyn.file_write_outside": (),
    "dyn.honeytoken_access": ("T1552.001",),
    "dyn.honeytoken_exfil": ("T1552.001", "T1041"),
    "dyn.network_egress": ("T1071.001",),
    "dyn.persistence": ("T1546.004", "T1053.003", "T1543.002"),
    "dyn.process_spawn": ("T1059.004",),
}


def techniques_for(rule_id: str) -> list[Technique]:
    """The techniques a rule's finding is evidence of; unknown rules map to none."""
    return [TECHNIQUES[t] for t in RULE_TECHNIQUES.get(rule_id, ())]
