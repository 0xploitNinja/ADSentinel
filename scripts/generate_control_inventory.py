"""Generate ADSentinel security control documentation."""

from pathlib import Path

from adsentinel.core.registry import build_engine


def main():
    """Generate the security control inventory."""

    result = build_engine().run("lab.example.com", {})

    if any(
        finding.status.value == "Error"
        for finding in result.findings
    ):
        raise RuntimeError(
            "Control inventory generation failed."
        )

    findings = sorted(
        result.findings,
        key=lambda finding: finding.finding_id,
    )

    identifiers = [
        finding.finding_id
        for finding in findings
    ]

    if len(identifiers) != len(set(identifiers)):
        raise RuntimeError(
            "Duplicate control identifiers detected."
        )

    lines = [
        "# ADSentinel Security Control Inventory",
        "",
        "This inventory is automatically generated from",
        "the registered ADSentinel assessment modules.",
        "",
        f"**Total security controls: {len(findings)}**",
        "",
        "| Control ID | Security Control | Category | Severity | Method |",
        "|---|---|---|---|---|",
    ]

    for finding in findings:
        lines.append(
            f"| {finding.finding_id} "
            f"| {finding.title} "
            f"| {finding.category} "
            f"| {finding.severity.value} "
            f"| {finding.assessment_method} |"
        )

    lines.extend([
        "",
        "## Assessment Scope",
        "",
        "Controls evaluate supplied offline configuration",
        "data and manual governance attestations.",
        "",
        "## Maintenance",
        "",
        "Regenerate this inventory whenever assessment",
        "modules or security controls are modified.",
        "",
        "```bash",
        "python scripts/generate_control_inventory.py",
        "```",
        "",
        "## Author",
        "",
        "0xploitNinja",
        "",
    ])

    output = Path("docs/controls.md")

    output.write_text(
        "\n".join(lines),
        encoding="utf-8",
    )

    print(
        f"Generated inventory for {len(findings)} controls."
    )

    print(f"Documentation saved: {output}")


if __name__ == "__main__":
    main()
