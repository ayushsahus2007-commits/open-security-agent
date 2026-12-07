"""Normalize post-quantum cryptographic evidence: CycloneDX CBOM, TLS/SSH handshakes, and X.509 PEM certificates.

All parsers are read-only, bounded, pure-stdlib, and minimize reflected data: hostnames,
IPs, certificate subjects/SANs, banners, and raw prose are never echoed into reports.
"""
import base64
import hashlib
import re
from datetime import datetime, timezone

from . import crypto_inventory, finding

MAX_BYTES = 2 * 1024 * 1024
MAX_PEM_BYTES = 512 * 1024
MAX_CERTS = 32
CBOM_SCHEMA = "open-security-agent/cbom-triage@1"
HANDSHAKE_SCHEMA = "open-security-agent/handshake-evidence@1"
X509_SCHEMA = "open-security-agent/x509-evidence@1"
HANDSHAKE_SOURCES = ("openssl-sclient", "ssh-verbose", "testssl-json")
SAFE_ID = re.compile(r"[A-Za-z0-9_.:/+-]{1,120}\Z")

# Exact IETF / NIST OIDs for signature algorithms, public key algorithms, and named curves.
OIDS = {
    "1.2.840.113549.1.1.1": ("RSA", "quantum-vulnerable"),
    "1.2.840.113549.1.1.4": ("RSA-MD5", "classically-weak"),
    "1.2.840.113549.1.1.5": ("RSA-SHA1", "classically-weak"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", "quantum-vulnerable"),
    "1.2.840.113549.1.1.11": ("RSA-SHA256", "quantum-vulnerable"),
    "1.2.840.113549.1.1.12": ("RSA-SHA384", "quantum-vulnerable"),
    "1.2.840.113549.1.1.13": ("RSA-SHA512", "quantum-vulnerable"),
    "1.2.840.10040.4.1": ("DSA", "quantum-vulnerable"),
    "1.2.840.10040.4.3": ("DSA-SHA1", "classically-weak"),
    "1.2.840.10045.2.1": ("EC", "quantum-vulnerable"),
    "1.2.840.10045.4.1": ("ECDSA-SHA1", "classically-weak"),
    "1.2.840.10045.4.3.2": ("ECDSA-SHA256", "quantum-vulnerable"),
    "1.2.840.10045.4.3.3": ("ECDSA-SHA384", "quantum-vulnerable"),
    "1.2.840.10045.4.3.4": ("ECDSA-SHA512", "quantum-vulnerable"),
    "1.2.840.10045.3.1.7": ("P-256", "quantum-vulnerable"),
    "1.3.132.0.10": ("secp256k1", "quantum-vulnerable"),
    "1.3.132.0.34": ("P-384", "quantum-vulnerable"),
    "1.3.132.0.35": ("P-521", "quantum-vulnerable"),
    "1.3.101.110": ("X25519", "quantum-vulnerable"),
    "1.3.101.111": ("X448", "quantum-vulnerable"),
    "1.3.101.112": ("Ed25519", "quantum-vulnerable"),
    "1.3.101.113": ("Ed448", "quantum-vulnerable"),
    # NIST FIPS 203 ML-KEM
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512", "post-quantum"),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", "post-quantum"),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", "post-quantum"),
    # NIST FIPS 204 ML-DSA
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", "post-quantum"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", "post-quantum"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", "post-quantum"),
    # NIST FIPS 205 SLH-DSA
    "2.16.840.1.101.3.4.3.20": ("SLH-DSA-SHA2-128s", "post-quantum"),
    "2.16.840.1.101.3.4.3.21": ("SLH-DSA-SHA2-128f", "post-quantum"),
    "2.16.840.1.101.3.4.3.22": ("SLH-DSA-SHA2-192s", "post-quantum"),
    "2.16.840.1.101.3.4.3.23": ("SLH-DSA-SHA2-192f", "post-quantum"),
    "2.16.840.1.101.3.4.3.24": ("SLH-DSA-SHA2-256s", "post-quantum"),
    "2.16.840.1.101.3.4.3.25": ("SLH-DSA-SHA2-256f", "post-quantum"),
    "2.16.840.1.101.3.4.3.26": ("SLH-DSA-SHAKE-128s", "post-quantum"),
    "2.16.840.1.101.3.4.3.27": ("SLH-DSA-SHAKE-128f", "post-quantum"),
    "2.16.840.1.101.3.4.3.28": ("SLH-DSA-SHAKE-192s", "post-quantum"),
    "2.16.840.1.101.3.4.3.29": ("SLH-DSA-SHAKE-192f", "post-quantum"),
    "2.16.840.1.101.3.4.3.30": ("SLH-DSA-SHAKE-256s", "post-quantum"),
    "2.16.840.1.101.3.4.3.31": ("SLH-DSA-SHAKE-256f", "post-quantum"),
}


def _classify_name(text):
    """Classify a single algorithm/group name using the canonical crypto_inventory rules."""
    if not isinstance(text, str) or not text.strip():
        return None, None
    probe = text[:200]
    for kind, label, pattern in crypto_inventory.COMPILED:
        if pattern.search(probe):
            return kind, label
    return None, None


def _cbom_components(doc):
    """Walk component trees with one size budget across all roots."""
    count = 0

    def visit(component, pointer, depth):
        nonlocal count
        count += 1
        if count > 2000 or depth > 32:
            raise ValueError("CBOM component count or nesting exceeds the supported limit")
        component = finding.object_at(component)
        yield pointer, component
        for index, child in enumerate(finding.array_at(component.get("components", []))):
            yield from visit(child, f"{pointer}/components/{index}", depth + 1)

    metadata = finding.object_at(doc.get("metadata", {}))
    if "component" in metadata:
        yield from visit(metadata["component"], "/metadata/component", 0)
    for index, component in enumerate(finding.array_at(doc.get("components", []))):
        yield from visit(component, f"/components/{index}", 0)


def _declared_algorithm(name):
    if isinstance(name, str) and len(name) <= 120:
        for kind, label, pattern in crypto_inventory.COMPILED:
            if name.strip() == label or pattern.fullmatch(name.strip()):
                return kind, label
    return "unclassified", "unlisted-asset"


def import_cbom(raw):
    """Normalize a CycloneDX CBOM JSON export into classified cryptographic assets."""
    if len(raw) > MAX_BYTES:
        raise ValueError("CBOM input exceeds 2 MiB")
    doc = finding.object_at(finding.parse(raw))
    if doc.get("bomFormat") != "CycloneDX":
        raise ValueError("Expected a CycloneDX CBOM document (bomFormat: CycloneDX)")
    spec = doc.get("specVersion")
    if not isinstance(spec, str) or not re.fullmatch(r"\d+\.\d+(?:\.\d+)?", spec):
        raise ValueError("Expected a valid CycloneDX specVersion")
    assets = []
    by_class = {}
    for pointer, comp in _cbom_components(doc):
        if comp.get("type") != "cryptographic-asset":
            continue
        name = comp.get("name")
        crypto_props = comp.get("cryptoProperties")
        asset_type = None
        primitive = None
        nist_level = None
        if isinstance(crypto_props, dict):
            if isinstance(crypto_props.get("assetType"), str) and SAFE_ID.fullmatch(crypto_props["assetType"]):
                asset_type = crypto_props["assetType"]
            alg_props = crypto_props.get("algorithmProperties")
            if isinstance(alg_props, dict):
                if isinstance(alg_props.get("primitive"), str) and SAFE_ID.fullmatch(alg_props["primitive"]):
                    primitive = alg_props["primitive"]
                level = alg_props.get("nistQuantumSecurityLevel")
                if isinstance(level, int) and not isinstance(level, bool) and 0 <= level <= 5:
                    nist_level = level

        kind, canonical = _declared_algorithm(name) if asset_type == "algorithm" else ("unclassified", "unlisted-asset")

        locations = []
        evidence = comp.get("evidence")
        if isinstance(evidence, dict) and isinstance(evidence.get("occurrences"), list):
            for occ in evidence["occurrences"][:32]:
                if isinstance(occ, dict):
                    loc, _surrogate = finding.located(occ.get("location"))
                    line = occ.get("line")
                    if loc is not None:
                        entry = {"path": loc}
                        if isinstance(line, int) and not isinstance(line, bool) and line > 0:
                            entry["line"] = line
                        locations.append(entry)

        by_class[kind] = by_class.get(kind, 0) + 1
        assets.append({
            "pointer": pointer,
            "algorithm": canonical,
            "class": kind,
            "asset_type": asset_type,
            "primitive": primitive,
            "nist_quantum_level": nist_level,
            "locations": locations,
        })

    return {
        "schema": CBOM_SCHEMA,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "spec_version": spec,
        "state": "needs-review",
        "asset_count": len(assets),
        "by_class": dict(sorted(by_class.items())),
        "assets": assets,
        "basis": "Declared component metadata, including nested assets. The reported NIST level is an input claim. Confirm deployment separately.",
    }


def _posture_for_kex(kind):
    return {
        "hybrid-key-exchange": "hybrid-pqc",
        "post-quantum": "post-quantum",
        "pre-standard-post-quantum": "pre-standard-pqc",
        "quantum-vulnerable": "classical-only",
        "classically-weak": "classically-weak",
    }.get(kind, "unknown")


def _posture_for_sig(kind):
    return {
        "hybrid-signature": "hybrid-pqc",
        "post-quantum": "post-quantum",
        "pre-standard-post-quantum": "pre-standard-pqc",
        "quantum-vulnerable": "classical-only",
        "classically-weak": "classically-weak",
    }.get(kind, "unknown")


def _selected_group(values):
    """Accept one unambiguous key agreement label from selection fields only."""
    labels = set()
    for raw in values:
        # OpenSSL may append a key size, and older versions prefix named curves with ECDH.
        value = re.sub(r",\s*\d+\s+(?:bits?|bytes?)$", "", raw.strip(), flags=re.I)
        value = re.sub(r"^ECDH,\s*", "", value, flags=re.I)
        if value.lower() in ("sntrup761x25519-sha512@openssh.com", "curve25519-sha256@libssh.org"):
            value = value.split("@", 1)[0]
        kind, label = _declared_algorithm(value)
        primitive = crypto_inventory.CBOM_META.get(label, (None,))[0]
        if primitive not in ("kem", "key-agree") and label != "Elliptic curve":
            return None
        labels.add((kind, label, value.lower()))
    return labels.pop()[1] if len(labels) == 1 else None


def _parse_openssl_sclient(text):
    protocol = None
    cipher = None
    kex_raw = None
    sig_raw = None
    key_bits = None

    m = re.search(r"(?im)^\s*Protocol\s*:\s*(TLSv1(?:\.[0-3])?|SSLv[23])\b", text)
    if m:
        protocol = m.group(1)
    m = re.search(r"(?im)^\s*Cipher\s*:\s*([A-Za-z0-9_-]{3,80})\b", text)
    if m and m.group(1) not in ("0000", "(NONE)"):
        cipher = m.group(1)
    groups = re.findall(r"(?im)^[ \t]*(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key)[ \t]*:[ \t]*([^\r\n]*)", text)
    kex_raw = _selected_group(groups)
    m = re.search(r"(?im)^\s*Peer signature type\s*:\s*([A-Za-z0-9_+-]{2,64})", text)
    if m:
        sig_raw = m.group(1).strip()
    m = re.search(r"(?im)^\s*Server public key is\s+(\d{3,5})\s+bit", text)
    if m:
        key_bits = int(m.group(1))
    return protocol, cipher, kex_raw, sig_raw, key_bits


def _parse_ssh_verbose(text):
    kex_raw = None
    sig_raw = None
    cipher = None
    groups = re.findall(r"(?im)^(?:debug[123]:[ \t]*)?kex:[ \t]*algorithm:[ \t]*([^\r\n]*)", text)
    kex_raw = _selected_group(groups)
    m = re.search(r"(?im)kex:\s*host key algorithm:\s*([A-Za-z0-9@._+-]{3,80})", text)
    if m:
        sig_raw = m.group(1)
    m = re.search(r"(?im)kex:\s*client->server\s+cipher:\s*([A-Za-z0-9@._+-]{3,80})", text)
    if m:
        cipher = m.group(1)
    return "SSH-2.0" if (kex_raw or sig_raw or cipher) else None, cipher, kex_raw, sig_raw, None


def _parse_testssl_json(raw):
    parsed = finding.parse(raw)
    entries = parsed if isinstance(parsed, list) else parsed.get("scanResult") if isinstance(parsed, dict) else None
    if not isinstance(entries, list):
        raise ValueError("Expected testssl.sh JSON array or scanResult list")
    # Flatten nested scanResult blocks if present
    if sum(isinstance(item, dict) and "id" not in item for item in entries) > 1:
        raise ValueError("Supply a testssl report for one endpoint")
    rows = []
    for item in entries:
        if isinstance(item, dict) and "id" in item:
            rows.append(item)
        elif isinstance(item, dict):
            for section in ("protocols", "ciphers", "pfs", "serverDefaults", "vulnerabilities"):
                val = item.get(section)
                if isinstance(val, list):
                    rows.extend(x for x in val if isinstance(x, dict))

    protocol = None
    cipher = None
    kex_raw = None
    sig_raw = None
    key_bits = None
    warnings = []
    if len(rows) > 2000:
        raise ValueError("Too many testssl rows")
    if len({(str(row.get("ip", "")), str(row.get("port", ""))) for row in rows}) > 1:
        raise ValueError("Supply a testssl report for one endpoint")
    groups = []
    offered = set()
    certificate_signatures = set()
    for row in rows:
        rid = str(row.get("id", "")).lower()
        val = str(row.get("finding", ""))
        if rid in ("tls1_2", "tls1_3") and val.lower().strip().split(" ", 1)[0] == "offered":
            offered.add({"tls1_2": "TLSv1.2", "tls1_3": "TLSv1.3"}[rid])
        if rid == "cert_signaturealgorithm":
            _, label = _classify_name(val)
            certificate_signatures.add(label)
        if rid in ("sslv2", "sslv3", "tls1", "tls1_1") and "offered" in val.lower() and "not offered" not in val.lower():
            warnings.append(f"legacy-protocol:{rid}")
        elif rid == "negotiated_cipher":
            m = re.search(r"\b(TLS_[A-Z0-9_]+|ECDHE-[A-Z0-9-]+|AES\d+-[A-Z0-9-]+)\b", val)
            if m:
                cipher = m.group(1)
        elif rid == "negotiated_group":
            groups.append(val)
        elif "cert_keysize" in rid:
            m = re.search(r"\b(\d{3,5})\s*bit", val, re.I)
            if m:
                key_bits = int(m.group(1))
    cert_sig = certificate_signatures.pop() if len(certificate_signatures) == 1 else None
    return protocol, cipher, _selected_group(groups), sig_raw, key_bits, sorted(set(warnings)), sorted(offered), cert_sig


def inspect_handshake(source, raw):
    """Normalize an owner-captured TLS or SSH handshake transcript into PQC readiness evidence."""
    if source not in HANDSHAKE_SOURCES:
        raise ValueError(f"Unsupported handshake source {source!r}. Choose from: {', '.join(HANDSHAKE_SOURCES)}")
    if len(raw) > MAX_BYTES:
        raise ValueError("Handshake evidence exceeds 2 MiB")

    warnings = []
    offered, cert_sig = [], None
    if source == "testssl-json":
        protocol, cipher, kex_raw, sig_raw, key_bits, warnings, offered, cert_sig = _parse_testssl_json(raw)
    else:
        if b"\x00" in raw:
            raise ValueError("Text handshake evidence must not contain NUL bytes")
        text = raw.decode("utf-8", "replace")
        if source == "openssl-sclient":
            protocol, cipher, kex_raw, sig_raw, key_bits = _parse_openssl_sclient(text)
        else:
            protocol, cipher, kex_raw, sig_raw, key_bits = _parse_ssh_verbose(text)

    kex_kind, kex_label = _declared_algorithm(kex_raw) if kex_raw else (None, None)
    sig_kind, sig_label = _classify_name(sig_raw)
    if sig_kind in ("post-quantum", "pre-standard-post-quantum") and crypto_inventory.CBOM_META[sig_label][0] != "signature":
        sig_kind, sig_label = None, None
    cipher_kind, cipher_label = _classify_name(cipher)

    if protocol and protocol.lower() in ("sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"):
        warnings.append(f"legacy-protocol:{protocol}")
    if cipher_kind == "classically-weak":
        warnings.append(f"weak-cipher:{cipher_label}")
    if kex_kind == "pre-standard-post-quantum":
        warnings.append(f"pre-standard-kex:{kex_label}")
    if key_bits is not None and sig_label == "RSA" and key_bits < 2048:
        warnings.append("short-rsa-key")
        sig_kind = "classically-weak"

    kex_posture = _posture_for_kex(kex_kind)
    sig_posture = _posture_for_sig(sig_kind)

    return {
        "schema": HANDSHAKE_SCHEMA,
        "source": source,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "protocol": protocol,
        "offered_protocols": offered,
        "certificate_signature_algorithm": cert_sig,
        "negotiated_key_exchange": kex_label,
        "key_exchange_posture": kex_posture,
        "signature_algorithm": sig_label,
        "signature_posture": sig_posture,
        "cipher_class": cipher_kind,
        "server_key_bits": key_bits,
        "warnings": sorted(set(warnings)),
        "pqc_key_exchange_verified": kex_posture in ("hybrid-pqc", "post-quantum"),
        "basis": "Parsed from an owner-supplied handshake transcript. Reflects only canonical protocol/algorithm labels; "
                 "hostnames, IPs, and certificate subjects are omitted.",
    }


# --- Minimal, hardened, pure-stdlib ASN.1 DER parser for X.509 PEM certificates ---

def _der_read(buf, offset):
    if offset >= len(buf):
        raise ValueError("Truncated DER element")
    tag = buf[offset]
    offset += 1
    if offset >= len(buf):
        raise ValueError("Truncated DER length")
    first = buf[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        num = first & 0x7F
        if num == 0 or num > 4 or offset + num > len(buf):
            raise ValueError("Unsupported or truncated DER length")
        length = int.from_bytes(buf[offset:offset + num], "big")
        offset += num
    end = offset + length
    if end > len(buf):
        raise ValueError("DER element exceeds buffer")
    return tag, buf[offset:end], end


def _der_children(buf):
    items, pos = [], 0
    while pos < len(buf):
        tag, val, pos = _der_read(buf, pos)
        items.append((tag, val))
    return items


def _decode_oid(data):
    if not data:
        raise ValueError("Empty OID")
    first = data[0]
    parts = [first // 40, first % 40] if first < 80 else [2, first - 80]
    value = 0
    for byte in data[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _decode_time(tag, data):
    text = data.decode("ascii")
    if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
        yy = int(text[:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        dt = datetime(year, int(text[2:4]), int(text[4:6]),
                      int(text[6:8]), int(text[8:10]), int(text[10:12]), tzinfo=timezone.utc)
    elif tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
        dt = datetime(int(text[:4]), int(text[4:6]), int(text[6:8]),
                      int(text[8:10]), int(text[10:12]), int(text[12:14]), tzinfo=timezone.utc)
    else:
        raise ValueError("Unsupported ASN.1 time tag")
    return dt


def _parse_alg_id(seq_bytes):
    children = _der_children(seq_bytes)
    if not children or children[0][0] != 0x06:
        raise ValueError("Expected AlgorithmIdentifier OID")
    oid = _decode_oid(children[0][1])
    param_oid = _decode_oid(children[1][1]) if len(children) > 1 and children[1][0] == 0x06 else None
    return oid, param_oid


def _rsa_modulus_bits(bitstring_bytes):
    if not bitstring_bytes or bitstring_bytes[0] != 0:
        return None
    tag, seq, _ = _der_read(bitstring_bytes[1:], 0)
    if tag != 0x30:
        return None
    children = _der_children(seq)
    if not children or children[0][0] != 0x02:
        return None
    modulus = int.from_bytes(children[0][1], "big")
    return modulus.bit_length()


def _inspect_der_cert(der):
    tag, cert_seq, end = _der_read(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("Invalid X.509 certificate structure")
    cert_parts = _der_children(cert_seq)
    if len(cert_parts) < 3 or cert_parts[0][0] != 0x30 or cert_parts[1][0] != 0x30:
        raise ValueError("Incomplete X.509 certificate")

    sig_oid, _ = _parse_alg_id(cert_parts[1][1])
    sig_name, sig_class = OIDS.get(sig_oid, (f"OID:{sig_oid}", "unknown"))

    tbs_parts = _der_children(cert_parts[0][1])
    idx = 0
    if tbs_parts and tbs_parts[0][0] == 0xA0:  # explicit [0] version
        idx = 1
    # TBSCertificate order: serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    if len(tbs_parts) < idx + 6:
        raise ValueError("Incomplete TBSCertificate")
    validity_tag, validity_bytes = tbs_parts[idx + 3]
    spki_tag, spki_bytes = tbs_parts[idx + 5]
    if validity_tag != 0x30 or spki_tag != 0x30:
        raise ValueError("Malformed validity or SubjectPublicKeyInfo")

    val_parts = _der_children(validity_bytes)
    if len(val_parts) < 2:
        raise ValueError("Incomplete certificate validity")
    not_before = _decode_time(*val_parts[0])
    not_after = _decode_time(*val_parts[1])

    spki_parts = _der_children(spki_bytes)
    if len(spki_parts) < 2 or spki_parts[0][0] != 0x30 or spki_parts[1][0] != 0x03:
        raise ValueError("Malformed SubjectPublicKeyInfo")
    pk_oid, pk_param_oid = _parse_alg_id(spki_parts[0][1])
    pk_name, pk_class = OIDS.get(pk_oid, (f"OID:{pk_oid}", "unknown"))
    curve = OIDS.get(pk_param_oid, (pk_param_oid, None))[0] if pk_param_oid else None
    key_bits = _rsa_modulus_bits(spki_parts[1][1]) if pk_name == "RSA" else None
    if pk_name == "RSA" and key_bits is not None and key_bits < 2048:
        pk_class = "classically-weak"

    warnings = []
    if "classically-weak" in (sig_class, pk_class):
        overall = "classically-weak"
        warnings.append("classically-weak-algorithm-or-key")
    elif sig_class == "post-quantum" and pk_class == "post-quantum":
        overall = "post-quantum"
    elif "quantum-vulnerable" in (sig_class, pk_class):
        overall = "quantum-vulnerable"
    else:
        overall = "unknown"

    past_2030 = not_after.year > 2030
    past_2035 = not_after.year > 2035
    if overall == "quantum-vulnerable" and past_2035:
        warnings.append("quantum-vulnerable-valid-past-2035-nist-ir-8547")
    elif overall == "quantum-vulnerable" and past_2030:
        warnings.append("quantum-vulnerable-valid-past-2030-nist-ir-8547")

    return {
        "cert_sha256": hashlib.sha256(der).hexdigest(),
        "signature_algorithm": sig_name,
        "signature_class": sig_class,
        "public_key_algorithm": pk_name,
        "public_key_class": pk_class,
        "curve": curve,
        "key_bits": key_bits,
        "not_before": not_before.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "valid_past_2030": past_2030,
        "valid_past_2035": past_2035,
        "pqc_status": overall,
        "warnings": warnings,
    }


PEM_CERT_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END CERTIFICATE-----"
)


def inspect_x509_pem(raw, name=None):
    """Inspect one or more X.509 PEM certificates for quantum vulnerability and NIST IR 8547 validity horizons."""
    if len(raw) > MAX_PEM_BYTES:
        raise ValueError("X.509 PEM input exceeds 512 KiB")
    path = None
    if name is not None:
        path = finding.relative_location(name)
        if path is None:
            raise ValueError("Use a supported relative source path")
    blocks = PEM_CERT_RE.findall(raw)
    if not blocks:
        raise ValueError("No PEM CERTIFICATE blocks found")
    if len(blocks) > MAX_CERTS:
        raise ValueError(f"At most {MAX_CERTS} certificates per PEM bundle")

    certs = []
    by_status = {}
    for block in blocks:
        try:
            der = base64.b64decode(re.sub(rb"\s+", b"", block), validate=True)
        except ValueError as exc:
            raise ValueError("Malformed base64 in PEM certificate") from exc
        info = _inspect_der_cert(der)
        by_status[info["pqc_status"]] = by_status.get(info["pqc_status"], 0) + 1
        certs.append(info)

    return {
        "schema": X509_SCHEMA,
        "path": path,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "certificate_count": len(certs),
        "by_status": dict(sorted(by_status.items())),
        "certificates": certs,
        "basis": "Decoded from DER/PEM X.509 structures using standard OIDs. Subject, issuer, and SANs are intentionally omitted.",
    }
