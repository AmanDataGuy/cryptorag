"""
# policies.py - who may read which note: specialty -> attribute -> CP-ABE policy, and the agents' attributes

- dept(): "Cardiovascular / Pulmonary" -> "CARDIOVASCULAR" (Charm attribute names must be letters only).
- policy(): four plain rules, each a different shape of boolean policy (see RULES below).
- AGENTS: the attribute sets the key authority issues keys for.
- Used by ingest.py (to encrypt), rag.py (software baseline) and app.py (to explain).
"""
import re

# Notes any doctor may read (general, cross-department documents).
ANY_DOCTOR = {"Consult - History and Phy.", "General Medicine", "SOAP / Chart / Progress Notes",
              "Discharge Summary", "Emergency Room Reports"}
# Administrative documents: records admins may read too.
ADMIN_TOO = {"Office Notes", "Letters", "IME-QME-Work Comp etc."}
# Departments that share notes with an approved research study.
RESEARCH = {"Hematology - Oncology", "Radiology"}

AGENTS = {
    "Cardiologist": ["DOCTOR", "CARDIOVASCULAR"],
    "Surgeon": ["DOCTOR", "SURGERY"],
    "Neurologist": ["DOCTOR", "NEUROLOGY"],
    "Researcher (IRB approved)": ["RESEARCHER", "IRBAPPROVED"],
    "Researcher (no approval)": ["RESEARCHER"],
    "Records admin": ["ADMIN"],
}


# Department attribute from a specialty name: first word, letters only, upper case.
def dept(specialty):
    return re.sub(r"[^A-Za-z]", "", specialty.split()[0]).upper()


# The CP-ABE policy a note of this specialty is encrypted under.
def policy(specialty):
    own = f"(DOCTOR and {dept(specialty)})"
    if specialty in ANY_DOCTOR:
        return "DOCTOR"
    if specialty in ADMIN_TOO:
        return f"{own} or ADMIN"
    if specialty in RESEARCH:
        return f"{own} or (RESEARCHER and IRBAPPROVED)"
    return own
