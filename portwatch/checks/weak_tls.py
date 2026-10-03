"""Report observable weak TLS certificate and negotiation properties."""

from __future__ import annotations

from typing import Any

from portwatch.checks import Finding, make_finding


def run(host_result: dict[str, Any]) -> list[Finding]:
    findings = []
    for port_result in host_result.get("ports", []):
        if port_result.get("state") != "open":
            continue
        tls = port_result.get("tls") or {}
        port = int(port_result["port"])
        if tls.get("expired"):
            findings.append(make_finding("High", "TLS certificate has expired.", "Renew and install a currently valid certificate.", "The TLS certificate is past its validity date.", "Clients may reject the service identity or users may learn to bypass certificate warnings.", "Renew and deploy a valid certificate for the service name.", port, "tls_expired_certificate", cvss=7.4))
        if tls.get("self_signed"):
            findings.append(make_finding("Medium", "TLS certificate issuer matches its subject; it may be self-signed.", "Use a certificate trusted by intended clients.", "The certificate issuer and subject names match, a self-signed-certificate indicator.", "Clients may not be able to authenticate the service identity through a trusted chain.", "Deploy a certificate issued by a trusted certificate authority or document the managed trust model.", port, "tls_self_signed", cvss=5.3))
        if tls.get("public_key_algorithm", "").upper() == "RSA" and 0 < int(tls.get("public_key_bits") or 0) < 2048:
            bits = int(tls["public_key_bits"])
            findings.append(make_finding("High", f"TLS RSA public key is only {bits} bits.", "Replace the certificate with an RSA key of at least 2048 bits or a current stronger algorithm.", "The TLS certificate contains a short RSA public key.", "Short RSA keys provide less security margin than current deployment guidance recommends.", "Reissue the certificate with an RSA key of at least 2048 bits.", port, "tls_short_rsa_key", cvss=7.4, evidence={"bits": bits}))
        versions = set(tls.get("legacy_versions", []))
        if tls.get("version") in {"TLSv1", "TLSv1.0", "TLSv1.1"}:
            versions.add(tls["version"])
        if versions:
            version_list = ", ".join(sorted(versions))
            findings.append(make_finding("Medium", f"Legacy TLS protocol support observed: {version_list}.", "Disable TLS 1.0 and TLS 1.1; allow TLS 1.2 or newer.", "The endpoint negotiated or accepted an obsolete TLS protocol version.", "Legacy protocol versions have reduced protections and are not appropriate for modern deployments.", "Disable TLS 1.0/1.1 and validate clients with TLS 1.2 or newer.", port, "tls_legacy_protocol", cvss=6.5, evidence={"versions": sorted(versions)}))
        weak_ciphers = sorted(set(tls.get("weak_ciphers", [])))
        negotiated = str(tls.get("cipher") or "")
        if any(marker in negotiated.upper() for marker in ("RC4", "3DES", "NULL")):
            weak_ciphers.append(negotiated)
        if weak_ciphers:
            ciphers = ", ".join(sorted(set(weak_ciphers)))
            findings.append(make_finding("High", f"Weak TLS cipher suite support observed: {ciphers}.", "Disable RC4, 3DES, and NULL cipher suites.", "The endpoint negotiated or accepted an obsolete or unauthenticated cipher suite.", "Weak suites can reduce confidentiality or integrity of traffic.", "Permit only current authenticated cipher suites supported by your clients.", port, "tls_weak_cipher", cvss=7.4, evidence={"ciphers": sorted(set(weak_ciphers))}))
    return findings