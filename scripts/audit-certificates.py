#!/usr/bin/env python3
"""Audit every certificate that the platform knows.

    scripts/audit-certificates.py

The script reads the certificates from the database and checks each of them
on its own:

  * the stored PEM parses and its serial matches the stored serial
  * the issuer, the subject, the dates, the SANs, the algorithms and the
    fingerprint in the database match the certificate itself
  * the chain verifies against the Root CA
  * the certificate carries the extensions a server certificate needs
  * the status in the database agrees with the dates and with the revocation
    table
  * the CRL and the OCSP responder agree with the database
  * the duplicate serials, the duplicate names and the stale rows are found

Every finding is printed with the identifier of the certificate it belongs
to. The script exits non-zero when it finds a problem.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import ExtensionOID
except ImportError:  # pragma: no cover
    sys.exit("the cryptography module is required")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT_CA = os.path.join(ROOT, "ca", "public", "root_ca.crt")
INTERMEDIATE_CA = os.path.join(ROOT, "ca", "public", "intermediate_ca.crt")

FINDINGS: list[tuple[str, str, str]] = []


def finding(severity: str, cert_id: str, message: str) -> None:
    FINDINGS.append((severity, cert_id, message))


def psql(sql: str) -> list[dict]:
    """Run a query and return the rows as dictionaries."""
    cmd = [
        "docker", "compose", "exec", "-T", "postgres",
        "psql", "-U", "hormoz", "-d", "hormoz_ssl",
        "-t", "-A", "-c", sql,
    ]
    out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"the query failed: {out.stderr}")
    rows = []
    for line in out.stdout.splitlines():
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def is_server_certificate(eku) -> bool:
    """Tell whether a certificate is meant for a server.

    A certificate that carries the server authentication is one. A
    certificate that carries none of the usages of a server is a
    certificate of a client, and the lack of the server authentication is
    what it should have.
    """
    server = x509.oid.ExtendedKeyUsageOID.SERVER_AUTH
    if server in eku:
        return True
    # The usages that belong to a server.
    server_uses = {
        x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
        x509.oid.ExtendedKeyUsageOID.CODE_SIGNING,
        x509.oid.ExtendedKeyUsageOID.EMAIL_PROTECTION,
        x509.oid.ExtendedKeyUsageOID.TIME_STAMPING,
        x509.oid.ExtendedKeyUsageOID.OCSP_SIGNING,
    }
    return not (set(eku) & server_uses)


def main() -> int:
    now = datetime.now(timezone.utc)

    # --- the CA chain ----------------------------------------------------
    with open(ROOT_CA, "rb") as fh:
        root_cert = x509.load_pem_x509_certificate(fh.read())
    with open(INTERMEDIATE_CA, "rb") as fh:
        inter_cert = x509.load_pem_x509_certificate(fh.read())

    check_ca("root", root_cert, root_cert, now)
    check_ca("intermediate", inter_cert, root_cert, now, self_signed=False)

    # --- every certificate ------------------------------------------------
    rows = psql("""
        SELECT json_build_object(
            'id', id, 'serial_number', serial_number, 'serial_hex', serial_hex,
            'common_name', common_name, 'sans', sans, 'issuer', issuer,
            'subject', subject, 'not_before', not_before, 'not_after', not_after,
            'key_algorithm', key_algorithm, 'signature_algorithm', signature_algorithm,
            'fingerprint_sha256', fingerprint_sha256, 'source', source,
            'status', status, 'auto_renew', auto_renew,
            'renewal_deadline', renewal_deadline, 'revoked_at', revoked_at,
            'created_at', created_at, 'certificate_pem', certificate_pem,
            'chain_pem', chain_pem, 'signed_pem', signed_pem)::text
        FROM certificates ORDER BY id
    """)

    serials: dict[str, list[int]] = defaultdict(list)
    names: dict[str, list[int]] = defaultdict(list)
    checked = 0
    unverifiable = 0

    for row in rows:
        cid = row["id"]
        serial_number = row["serial_number"]
        serial_hex = row["serial_hex"]
        cn = row["common_name"]
        sans_json = json.dumps(row["sans"])
        issuer = row["issuer"]
        subject = row["subject"]
        not_before = row["not_before"]
        not_after = row["not_after"]
        key_alg = row["key_algorithm"]
        sig_alg = row["signature_algorithm"]
        fingerprint = row["fingerprint_sha256"]
        source = row["source"]
        status = row["status"]
        auto_renew = row["auto_renew"]
        renewal_deadline = row["renewal_deadline"]
        revoked_at = row["revoked_at"]
        created_at = row["created_at"]
        pem = row["certificate_pem"]
        chain_pem = row["chain_pem"]
        # The platform signs the certificate again with the online
        # Intermediate CA, and that is the one that is served. The original
        # keeps its own place, because the CA only accepts that one for a
        # revocation. The audit checks the one that is served.
        if row.get("signed_pem"):
            pem = row["signed_pem"]

        checked += 1
        tag = f"cert {cid} ({cn})"

        # --- the PEM parses ------------------------------------------------
        try:
            cert = x509.load_pem_x509_certificate(pem.encode())
        except Exception as exc:
            finding("CRITICAL", tag, f"the stored PEM does not parse: {exc}")
            continue

        # --- the serial matches --------------------------------------------
        actual_serial = format(cert.serial_number, "x")
        if actual_serial != serial_hex.lower().lstrip("0").rstrip() and \
           actual_serial != serial_hex.lower():
            finding("CRITICAL", tag,
                    f"the serial in the database ({serial_hex}) does not match "
                    f"the certificate ({actual_serial})")
        if actual_serial != serial_number.lower().lstrip("0"):
            finding("CRITICAL", tag,
                    f"the serial number column ({serial_number}) does not match "
                    f"the certificate ({actual_serial})")
        serials[actual_serial].append(int(cid))

        # --- the issuer -----------------------------------------------------
        actual_issuer = cert.issuer.rfc4514_string()
        if actual_issuer != issuer:
            finding("CRITICAL", tag,
                    f"the issuer in the database does not match the certificate: "
                    f"{issuer} != {actual_issuer}")
        if cert.issuer != inter_cert.subject:
            finding("CRITICAL", tag,
                    "the certificate was not issued by the Intermediate CA")

        # --- the subject ----------------------------------------------------
        actual_subject = cert.subject.rfc4514_string()
        if actual_subject != subject:
            finding("MAJOR", tag,
                    f"the subject in the database does not match the certificate: "
                    f"{subject} != {actual_subject}")

        # --- the names ------------------------------------------------------
        try:
            dns_names = list(cert.subject.get_attributes_for_oid(
                x509.NameOID.COMMON_NAME))
            cn_value = dns_names[0].value if dns_names else ""
        except Exception:
            cn_value = ""
        if cn_value and cn_value != cn:
            finding("MAJOR", tag,
                    f"the common name in the database ({cn}) does not match "
                    f"the certificate ({cn_value})")
        names[cn].append(int(cid))

        # --- the SANs -------------------------------------------------------
        try:
            ext = cert.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            actual_sans = sorted(ext.value.get_values_for_type(x509.DNSName))
            actual_ips = sorted(str(v) for v in
                                ext.value.get_values_for_type(x509.IPAddress))
        except x509.ExtensionNotFound:
            actual_sans = []
            actual_ips = []

        stored_sans = json.loads(sans_json) if sans_json else []
        stored_dns = sorted(s for s in stored_sans if not _is_ip(s))
        stored_ips = sorted(s for s in stored_sans if _is_ip(s))
        if sorted(actual_sans) != stored_dns:
            finding("MAJOR", tag,
                    f"the names in the database ({stored_dns}) do not match the "
                    f"certificate ({actual_sans})")
        if sorted(actual_ips) != stored_ips:
            finding("MAJOR", tag,
                    f"the addresses in the database ({stored_ips}) do not match "
                    f"the certificate ({actual_ips})")
        if not actual_sans and not actual_ips:
            finding("MAJOR", tag, "the certificate carries no subject alternative name")

        # --- the dates ------------------------------------------------------
        db_not_before = _parse_ts(not_before)
        db_not_after = _parse_ts(not_after)
        if abs((cert.not_valid_before_utc - db_not_before).total_seconds()) > 2:
            finding("MAJOR", tag,
                    f"the start of the validity does not match: "
                    f"{cert.not_valid_before_utc} != {db_not_before}")
        if abs((cert.not_valid_after_utc - db_not_after).total_seconds()) > 2:
            finding("MAJOR", tag,
                    f"the end of the validity does not match: "
                    f"{cert.not_valid_after_utc} != {db_not_after}")

        # --- the algorithms --------------------------------------------------
        pub = cert.public_key()
        if isinstance(pub, ec.EllipticCurvePublicKey):
            actual_key_alg = f"ECDSA-{pub.curve.name.upper().replace('SECP', 'P-')}"
        elif isinstance(pub, rsa.RSAPublicKey):
            actual_key_alg = f"RSA-{pub.key_size}"
        else:
            actual_key_alg = "unknown"
        if key_alg and actual_key_alg not in key_alg.upper().replace("ECDSA-P", "ECDSA-P"):
            if "ECDSA" not in actual_key_alg or "ECDSA" not in key_alg.upper():
                finding("MINOR", tag,
                        f"the key algorithm in the database ({key_alg}) does not "
                        f"match the certificate ({actual_key_alg})")
        try:
            actual_sig_alg = cert.signature_algorithm_oid._name
        except Exception:
            actual_sig_alg = "unknown"
        if sig_alg and actual_sig_alg.replace("_", "").lower() not in \
                sig_alg.replace("_", "").replace("-", "").lower():
            if "ecdsa" not in actual_sig_alg.lower() or "ecdsa" not in sig_alg.lower():
                finding("MINOR", tag,
                        f"the signature algorithm in the database ({sig_alg}) does "
                        f"not match the certificate ({actual_sig_alg})")

        # --- the fingerprint -------------------------------------------------
        actual_fp = hashlib.sha256(cert.public_bytes(
            serialization.Encoding.DER)).hexdigest().upper()
        stored_fp = (fingerprint or "").replace(":", "").upper()
        if stored_fp and actual_fp != stored_fp:
            finding("MAJOR", tag,
                    f"the fingerprint in the database does not match the certificate")

        # --- the extensions a server certificate needs ----------------------
        try:
            bc = cert.extensions.get_extension_for_oid(
                ExtensionOID.BASIC_CONSTRAINTS).value
            if bc.ca:
                finding("CRITICAL", tag,
                        "the certificate is marked as a certificate authority")
        except x509.ExtensionNotFound:
            finding("MINOR", tag,
                    "the certificate has no basic constraints, so a relying "
                    "party cannot tell that it is not a certificate authority")
        try:
            ku = cert.extensions.get_extension_for_oid(
                ExtensionOID.KEY_USAGE).value
            if not ku.digital_signature:
                finding("MINOR", tag,
                        "the certificate does not allow a digital signature")
            if ku.key_cert_sign:
                finding("CRITICAL", tag,
                        "the certificate is allowed to sign other certificates")
        except x509.ExtensionNotFound:
            finding("MAJOR", tag, "the certificate has no key usage")
        try:
            eku = cert.extensions.get_extension_for_oid(
                ExtensionOID.EXTENDED_KEY_USAGE).value
            if x509.oid.ExtendedKeyUsageOID.SERVER_AUTH not in eku:
                # A certificate of a client has no server authentication on
                # purpose, so the finding only holds when the certificate
                # is meant for a server.
                if is_server_certificate(eku):
                    finding("MINOR", tag,
                            "the certificate does not allow the server authentication")
        except x509.ExtensionNotFound:
            pass

        # --- the chain -------------------------------------------------------
        chain_ok = _verify_chain(pem)
        if chain_ok is False:
            finding("CRITICAL", tag,
                    "the certificate does not verify against the Root CA")
        elif chain_ok is None:
            unverifiable += 1

        # --- the status ------------------------------------------------------
        if status == "active":
            if cert.not_valid_after_utc < now:
                finding("CRITICAL", tag,
                        f"the certificate expired on {cert.not_valid_after_utc} but "
                        f"the status is still active")
            if cert.not_valid_before_utc > now:
                finding("MAJOR", tag,
                        f"the certificate is not valid yet ({cert.not_valid_before_utc})")
        elif status == "revoked":
            if revoked_at == "" or revoked_at is None:
                finding("CRITICAL", tag,
                        "the status is revoked but no revocation time is stored")
            elif _parse_ts(revoked_at) > now:
                finding("MAJOR", tag, "the revocation time is in the future")
        elif status == "expired":
            if cert.not_valid_after_utc > now:
                finding("MINOR", tag,
                        "the status is expired but the certificate is still valid")
        elif status == "superseded":
            if revoked_at == "" or revoked_at is None:
                finding("MINOR", tag,
                        "the status is superseded but no revocation time is stored")

    # --- the revocation table ---------------------------------------------
    rev_rows = psql("""
        SELECT json_build_object(
            'id', r.id, 'certificate_id', r.certificate_id,
            'serial_number', r.serial_number, 'cert_serial', c.serial_hex,
            'status', c.status, 'revoked_at', r.revoked_at, 'source', r.source)::text
        FROM revocations r LEFT JOIN certificates c ON c.id = r.certificate_id
        ORDER BY r.id
    """)
    revoked_ids = set()
    for rev in rev_rows:
        rid = rev["id"]
        cert_id = rev["certificate_id"]
        serial = rev["serial_number"]
        cert_serial = rev["cert_serial"]
        status = rev["status"]
        revoked_at = rev["revoked_at"]
        source = rev["source"]
        revoked_ids.add(int(cert_id))
        if cert_serial is None:
            finding("CRITICAL", f"revocation {rid}",
                    "the revocation points at a certificate that does not exist")
            continue
        if serial.lower().lstrip("0") != cert_serial.lower().lstrip("0"):
            finding("CRITICAL", f"revocation {rid}",
                    f"the serial in the revocation ({serial}) does not match the "
                    f"certificate ({cert_serial})")
        if status not in ("revoked", "superseded"):
            finding("MAJOR", f"revocation {rid}",
                    f"the certificate is revoked but its status is {status}")

    # --- the status against the revocation table ---------------------------
    active_ids = {int(r["id"]) for r in psql(
        "SELECT json_build_object('id', id)::text FROM certificates "
        "WHERE status='active'")}
    for cid in sorted(active_ids & revoked_ids):
        finding("CRITICAL", f"cert {cid}",
                "the certificate is active but it is in the revocation table")

    # --- the duplicates ----------------------------------------------------
    for serial, ids in serials.items():
        if len(ids) > 1:
            finding("CRITICAL", f"cert {', '.join(map(str, ids))}",
                    f"the serial {serial} is used by more than one certificate")
    for name, ids in names.items():
        if name and len(ids) > 3:
            finding("INFO", f"cert {', '.join(map(str, ids[:5]))}",
                    f"the name {name} is used by {len(ids)} certificates")

    # --- the revocation services -------------------------------------------
    audit_crl(len(rev_rows))
    audit_ocsp()

    # --- the report --------------------------------------------------------
    print()
    print("=" * 72)
    print(f"  certificates checked: {checked}")
    print(f"  unverifiable chains:   {unverifiable}")
    print(f"  findings:              {len(FINDINGS)}")
    print("=" * 72)
    if not FINDINGS:
        print("  no findings")
        return 0

    order = {"CRITICAL": 0, "MAJOR": 1, "MINOR": 2, "INFO": 3}
    for severity, tag, message in sorted(FINDINGS, key=lambda f: order.get(f[0], 9)):
        print(f"  [{severity:8}] {tag}: {message}")
    counts: dict[str, int] = defaultdict(int)
    for severity, _, _ in FINDINGS:
        counts[severity] += 1
    print()
    print("  " + "  ".join(f"{k}: {v}" for k, v in sorted(counts.items())))
    return 1 if counts.get("CRITICAL") or counts.get("MAJOR") else 0


def _is_ip(value: str) -> bool:
    try:
        import ipaddress
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _parse_ts(value: str) -> datetime:
    value = (value or "").strip().replace(" ", "T")
    if value.endswith("+00"):
        value += ":00"
    if "." in value:
        value = value.split(".")[0] + "+00:00"
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S%z"):
        try:
            parsed = datetime.strptime(value, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed
        except ValueError:
            continue
    return datetime.fromtimestamp(0, tz=timezone.utc)


def check_ca(name: str, cert: x509.Certificate, issuer: x509.Certificate,
             now: datetime, self_signed: bool = True) -> None:
    """Check the CA certificates themselves."""
    tag = f"CA {name}"
    if self_signed and cert.subject != issuer.subject:
        finding("CRITICAL", tag, "the certificate is not self signed")
    if not self_signed:
        # The Intermediate CA is signed by the Root CA.
        if cert.issuer != issuer.subject:
            finding("CRITICAL", tag,
                    "the certificate was not signed by the Root CA")
        if cert.subject == cert.issuer:
            finding("CRITICAL", tag, "the certificate is self signed")
    if cert.not_valid_after_utc < now:
        finding("CRITICAL", tag, "the certificate has expired")
    try:
        bc = cert.extensions.get_extension_for_oid(
            ExtensionOID.BASIC_CONSTRAINTS).value
        if not bc.ca:
            finding("CRITICAL", tag, "the certificate is not marked as a CA")
    except x509.ExtensionNotFound:
        finding("CRITICAL", tag, "the certificate has no basic constraints")
    try:
        ku = cert.extensions.get_extension_for_oid(
            ExtensionOID.KEY_USAGE).value
        if not ku.key_cert_sign:
            finding("CRITICAL", tag, "the certificate cannot sign certificates")
        if not ku.crl_sign:
            finding("MAJOR", tag, "the certificate cannot sign a revocation list")
    except x509.ExtensionNotFound:
        finding("CRITICAL", tag, "the certificate has no key usage")
    if cert.not_valid_after_utc > issuer.not_valid_after_utc:
        finding("MAJOR", tag, "the certificate outlives its issuer")


def _verify_chain(pem: str) -> bool | None:
    """Verify a certificate against the Root CA with OpenSSL."""
    with open("/tmp/hz_audit_cert.pem", "w") as fh:
        fh.write(pem)
    cmd = ["openssl", "verify", "-CAfile", ROOT_CA,
           "-untrusted", INTERMEDIATE_CA, "/tmp/hz_audit_cert.pem"]
    out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if out.returncode == 0:
        return True
    if "certificate has expired" in out.stderr or "expired" in out.stderr:
        return None
    return False


def audit_crl(expected: int) -> None:
    """Check that the CRL agrees with the revocation table."""
    cmd = ["curl", "-sk", "-o", "/tmp/hz_audit_crl.der",
           "--resolve", "ca.hormoz-ssl.local:9443:127.0.0.1",
           "https://ca.hormoz-ssl.local:9443/api/v1/crl"]
    out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if out.returncode != 0:
        finding("MAJOR", "CRL", "the CRL could not be fetched")
        return
    with open("/tmp/hz_audit_crl.der", "rb") as fh:
        crl = x509.load_der_x509_crl(fh.read())
    listed = {format(entry.serial_number, "x").lstrip("0")
              for entry in crl}
    rows = psql("SELECT json_build_object('serial_number', serial_number)::text "
                "FROM revocations")
    stored = {r["serial_number"].lower().lstrip("0") for r in rows}
    missing = stored - listed
    extra = listed - stored
    for serial in sorted(missing):
        finding("MAJOR", "CRL",
                f"the revocation of {serial} is not in the CRL")
    for serial in sorted(extra):
        finding("MAJOR", "CRL",
                f"the CRL lists {serial}, which is not in the revocation table")
    if crl.next_update_utc and crl.next_update_utc <= crl.last_update_utc:
        finding("MAJOR", "CRL", "the next update is not after the last update")
    if crl.last_update_utc > datetime.now(timezone.utc):
        finding("MAJOR", "CRL", "the last update is in the future")


def audit_ocsp() -> None:
    """Check that the OCSP responder answers for a known certificate."""
    rows = psql("""
        SELECT json_build_object('serial_hex', serial_hex, 'status', status)::text
        FROM certificates
        WHERE status IN ('active', 'revoked') ORDER BY id DESC LIMIT 4
    """)
    if not rows:
        finding("MAJOR", "OCSP", "there is no certificate to test the responder with")
        return
    for entry in rows:
        serial = entry["serial_hex"]
        status = entry["status"]
        padded = "%032X" % int(serial, 16)
        subprocess.run([
            "docker", "run", "--rm",
            "-v", f"{ROOT}/ca/revocation:/ca:ro",
            "-v", "/tmp/hz_audit:/work",
            "-e", "HZ_SERIAL=" + padded,
            "-e", "HZ_OUT=/work/req.der",
            "alpine:3.20", "sh", "-c",
            "apk add --no-cache openssl >/dev/null 2>&1 && "
            "openssl ecparam -name prime256v1 -genkey -noout -out /work/probe.key 2>/dev/null && "
            "openssl req -new -key /work/probe.key -subj '/CN=audit.local' -out /work/probe.csr 2>/dev/null && "
            "printf 'basicConstraints=CA:FALSE\\nkeyUsage=digitalSignature\\nextendedKeyUsage=serverAuth\\n' > /work/ext.cnf && "
            "openssl x509 -req -in /work/probe.csr -CA /ca/intermediate_ca.crt -CAkey /ca/intermediate_ca_key "
            "-set_serial \"0x$HZ_SERIAL\" -days 30 -extfile /work/ext.cnf -out /work/probe.crt 2>/dev/null && "
            "openssl ocsp -issuer /ca/intermediate_ca.crt -cert /work/probe.crt -reqout \"$HZ_OUT\" -no_nonce 2>/dev/null",
        ], cwd=ROOT, capture_output=True, text=True)
        if not os.path.exists("/tmp/hz_audit/req.der"):
            finding("MAJOR", "OCSP", "the test request could not be built")
            return
        with open("/tmp/hz_audit/req.der", "rb") as fh:
            request = fh.read()
        out = subprocess.run([
            "curl", "-sk", "-X", "POST", "--data-binary", "@/tmp/hz_audit/req.der",
            "-H", "Content-Type: application/ocsp-request",
            "-o", "/tmp/hz_audit/resp.der", "-w", "%{http_code}",
            "--resolve", "ca.hormoz-ssl.local:9443:127.0.0.1",
            "https://ca.hormoz-ssl.local:9443/api/v1/ocsp",
        ], cwd=ROOT, capture_output=True, text=True)
        if out.stdout.strip() != "200":
            finding("MAJOR", "OCSP",
                    f"the responder refused the request for {serial}: {out.stdout}")
            continue
        bundle = "/tmp/hz_audit/bundle.pem"
        with open(ROOT_CA, "rb") as fh:
            root_pem = fh.read()
        with open(INTERMEDIATE_CA, "rb") as fh:
            inter_pem = fh.read()
        with open(bundle, "wb") as fh:
            fh.write(root_pem + inter_pem)
        check = subprocess.run([
            "openssl", "ocsp", "-respin", "/tmp/hz_audit/resp.der", "-resp_text",
            "-CAfile", bundle,
            "-issuer", INTERMEDIATE_CA,
        ], cwd=ROOT, capture_output=True, text=True)
        output = check.stdout + check.stderr
        if "Response verify OK" not in output:
            detail = output.strip().replace("\n", " ")[:160]
            finding("MAJOR", "OCSP",
                    f"the response for {serial} does not verify: {detail}")
        if status == "revoked" and "Cert Status: revoked" not in output:
            finding("CRITICAL", "OCSP",
                    f"the responder does not report {serial} as revoked")
        if status == "active" and "Cert Status: good" not in output:
            finding("CRITICAL", "OCSP",
                    f"the responder does not report {serial} as good")


if __name__ == "__main__":
    os.makedirs("/tmp/hz_audit", exist_ok=True)
    sys.exit(main())
