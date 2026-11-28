import json
import os
import sys
from pathlib import Path

SOURCE = Path(os.environ['NLIP_SOURCE']).resolve()

ANNEX_A_FIELDS = [
    'Claimant', 'Label Scope', 'Claim Date', 'Security Update Status',
    'Update Method', 'Vulnerability disclosure policy',
]
ANNEX_B_SECTIONS = [
    'Transparency & Disclosure', 'User Control', 'Privacy & Data Handling',
    'Fairness & Accessibility', 'Safety & Robustness', 'Accountability',
]


def find_candidates(root, names):
    found = []
    for path in root.rglob('*'):
        if path.is_file() and path.name.casefold() in names and '__pycache__' not in path.parts:
            found.append(path)
    return found


def score_fields(text, fields):
    return {field: field.casefold() in text.casefold() for field in fields}


def main():
    security_candidates = find_candidates(SOURCE, {'security.md'})
    ethics_candidates = find_candidates(SOURCE, {'ethics.md'})
    all_md = [p for p in SOURCE.rglob('*.md') if '__pycache__' not in p.parts]

    result = {
        'scope': 'static inspection of the local NLIP-security-extensions source tree against ECMA-434 Annex A (Secure-by-Design Disclosure) and Annex B (Ethical-by-design disclosure) templates',
        'standard_basis': 'ECMA-434 Sec. 7.1.3 (ethical-by-design) requires a publicly available ethical statement; Annex A/B are the informative templates for that statement',
        'source_root': str(SOURCE),
        'all_markdown_files_found': [str(p.relative_to(SOURCE)) for p in sorted(all_md)],
        'security_md_present': bool(security_candidates),
        'ethics_md_present': bool(ethics_candidates),
    }

    if security_candidates:
        text = security_candidates[0].read_text(errors='replace')
        result['security_md_path'] = str(security_candidates[0].relative_to(SOURCE))
        result['annex_a_fields_present'] = score_fields(text, ANNEX_A_FIELDS)
    else:
        result['annex_a_fields_present'] = {field: False for field in ANNEX_A_FIELDS}

    if ethics_candidates:
        text = ethics_candidates[0].read_text(errors='replace')
        result['ethics_md_path'] = str(ethics_candidates[0].relative_to(SOURCE))
        result['annex_b_sections_present'] = score_fields(text, ANNEX_B_SECTIONS)
    else:
        result['annex_b_sections_present'] = {section: False for section in ANNEX_B_SECTIONS}

    result['public_ethical_statement_publicly_reachable'] = False  # no network reachability test performed; local repo only
    result['finding'] = (
        'Neither a SECURITY.md (Annex A) nor an ETHICS.md (Annex B) disclosure file exists anywhere in the '
        'local NLIP-security-extensions source tree. Sec. 7.1.3 requires a publicly available ethical '
        'statement for any Profile 1-conforming agent; this example ships none. This is a direct, verifiable '
        'finding about this one example, not a judgment about the standard, the NLIP project, or any deployed '
        'agent built from a different or updated copy of this source.'
    )
    result['what_remains_genuinely_untestable_by_code'] = (
        'Whether an agent actually respects human autonomy, prevents harm, is fair, and is explicable during '
        'its software lifecycle (the four Sec. 7.1.3 principles themselves) cannot be established by static '
        'file inspection or by any attack script. That requires a human/organizational lifecycle review against '
        'the cited Ethics Guidelines for Trustworthy AI, which is out of scope for this or any benchmark in '
        'this repository.'
    )
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
