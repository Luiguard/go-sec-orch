# Compliance Mapping

This document outlines how `go-sec-orch` supports various security and compliance frameworks. It is designed to help security engineers and compliance officers understand the technical controls provided by the orchestrator.

---

## ISO 27001 (Information Security Management)

`go-sec-orch` provides technical controls that directly support several Annex A controls.

| Control | Name | Technical Support in go-sec-orch |
| :--- | :--- | :--- |
| **A.12.1.1** | Documented operating procedures | Policies are documented in `policy.yaml` and executed as part of the operational CI/CD pipeline. |
| **A.12.1.2** | Change management | The release gate prevents unauthorized code/artifacts from entering production, ensuring changes meet security criteria. |
| **A.12.5.1** | Installation of software on operational systems | Acts as a gatekeeper to ensure only validated artifacts are deployed. |
| **A.12.6.1** | Management of technical vulnerabilities | Detects secrets and forbidden patterns (like source maps) that could be leveraged by attackers. |
| **A.14.2.1** | Secure development policy | Codifies security requirements into a repeatable, automated check. |
| **A.14.2.2** | System change control procedures | Enforces that all software changes meet the security policy before deployment. |
| **A.14.2.3** | Technical review of applications after operating platform changes | Can be re-run against existing artifacts if policies are updated. |

---

## SOC2 (System and Organization Controls)

For organizations seeking or maintaining SOC2 compliance, particularly under the **Common Criteria (Security)**, **Availability**, and **Confidentiality** trust principles.

### Common Criteria (CC)

- **CC6.1 (Logical Access Security)**: The secret scanner ensures that internal credentials (AWS keys, tokens) are not accidentally leaked in public or production artifacts.
- **CC7.1 (System Operations)**: The orchestrator's audit trail provides evidence that security checks were performed for every release.
- **CC8.1 (Change Management)**: `go-sec-orch` serves as the automated enforcement mechanism for change management policies.

---

## NIST Secure Software Development Framework (SSDF)

Detailed mapping to NIST SP 800-218 practices.

- **PW.6 (Configure the Compilation, Interpreter, and Build Processes to Improve Executable Security)**:
  - `go-sec-orch` ensures that development-only files (headers, source maps, TS files) are stripped from production executables/packages.
- **PO.3 (Verify and Document that the Software Release Gate is Met)**:
  - The Decision Engine explicitly calculates the PASS/FAIL state, providing the documented "gate" required by NIST.
- **RV.1 (Identify and Confirm Vulnerabilities)**:
  - The secret scanner and pattern scanner identify potential misconfigurations and sensitive data leaks.

---

## OWASP Software Supply Chain Security

Aligns with the OWASP SCVS (Software Component Verification Standard).

- **V2: Build Environment Security**: Ensures that the final output of the build environment matches the intended distribution policy.
- **V4: Component and Library Security**: The allowlist scanner ensures only approved components and file types are included in the bundle.
- **V6: Distribution and Deployment**: Acts as the final check before an artifact moves from the build stage to the distribution/deployment stage.

---

## Technical Evidence and Auditing

To provide evidence for auditors, use the `--audit` flag combined with `--format sarif`.

1. **Audit Logs**: Contains timestamps, scan IDs, and decisions.
2. **SARIF Reports**: Industry-standard format showing exactly what was found, where, and why it violated policy.
3. **Policy-as-Code**: The `policy.yaml` file in Git shows the "standard" that was applied at any point in time (via Git history).

---

## Disclaimer

This document provides a technical mapping for informational purposes and does not constitute legal or formal compliance certification. Organizations should consult with their compliance auditors to verify how `go-sec-orch` fits into their specific control environment.
