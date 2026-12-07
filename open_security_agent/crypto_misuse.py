"""Signals of cryptographic misuse that a name inventory cannot see.

Three kinds of evidence, each reported with a line number and never with the source text:
weak key sizes requested in code or configuration, disabled or confusable verification
(TLS certificate checks switched off, JWT `none`, mixed symmetric and asymmetric JWT
algorithms), and the real size of RSA public keys found in PEM blocks. Private key
blocks are flagged by position only; their content is never decoded.
"""
import base64
import re

MIN_RSA_BITS = 2048
SIZE_PATTERNS = tuple(re.compile(p) for p in (
    r"(?i)modulus_?length[\"']?\s*[:=]\s*(\d{3,5})",
    r"(?i)key_?size\s*[:=]\s*(\d{3,5})",
    r"(?i)\bRSA\.generate\(\s*(\d{3,5})",
    r"(?i)generate_private_key\(\s*(?:public_exponent\s*=\s*)?\d+\s*,\s*(?:key_size\s*=\s*)?(\d{3,5})",
    r"(?i)\brsa\.GenerateKey\([^,]{1,40},\s*(\d{3,5})",
    r"(?i)-newkey\s+rsa:(\d{3,5})",
    r"(?i)\bgenrsa\b[^\n|;]{0,80}?\s(\d{3,5})\b",
    r"(?i)ssh-keygen\b[^\n|;]{0,80}?-b\s*(\d{3,5})",
    r"(?i)rsa_keygen_bits:(\d{3,5})",
    r"(?i)KeyPairGenerator[^\n;]{0,120}?\.initialize\(\s*(\d{3,5})",
))
SIGNALS = (
    ("tls-verification-disabled", "CWE-295",
     "Certificate or hostname verification is switched off. Any network position can read and change the traffic.",
     (r"(?i)reject_?unauthorized[\"']?\s*[:=]\s*false", r"\bverify\s*=\s*False\b", r"InsecureSkipVerify\s*:\s*true",
      r"(?i)CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:0|false)\b", r"NODE_TLS_REJECT_UNAUTHORIZED[\"']?\s*[:=]\s*[\"']?0",
      r"\bcheck_hostname\s*=\s*False\b", r"_create_unverified_context", r"\bCERT_NONE\b",
      r"(?i)ssl_?verify[\"']?\s*[:=]\s*(?:false|0|off|[\"']none[\"'])", r"(?i)\bcurl\b[^\n|;]{0,120}\s(?:-k|--insecure)\b")),
    ("jwt-none-algorithm", "CWE-347",
     "The unsigned JWT algorithm is named. A verifier that accepts it accepts forged tokens.",
     (r"(?i)[\"']?alg(?:orithms?)?[\"']?\s*[:=]\s*\[?[^\]\n]{0,60}[\"']none[\"']",)),
    ("jwt-mixed-algorithms", "CWE-347",
     "A verifier allows both HMAC and public-key algorithms. A token signed with the public key as an HMAC secret may verify.",
     (r"(?i)algorithms?[\"']?\s*[:=]\s*\[[^\]\n]{0,80}[\"']HS\d{3}[\"'][^\]\n]{0,80}[\"'](?:RS|ES|PS)\d{3}[\"']",
      r"(?i)algorithms?[\"']?\s*[:=]\s*\[[^\]\n]{0,80}[\"'](?:RS|ES|PS)\d{3}[\"'][^\]\n]{0,80}[\"']HS\d{3}[\"']")),
)
COMPILED = tuple((name, cwe, note, tuple(re.compile(p) for p in patterns)) for name, cwe, note, patterns in SIGNALS)
NOTES = {name: note for name, _, note, _ in SIGNALS}
NOTES["weak-key-size"] = "An RSA or Diffie-Hellman key below 2048 bits is requested. It is breakable with classical resources."
NOTES["weak-public-key"] = "An RSA public key below 2048 bits is stored in the file."
NOTES["private-key-material"] = "A private key block is stored in the file. Treat the key as exposed and rotate it."
PEM = re.compile(r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?(?:PUBLIC|PRIVATE) KEY)-----(.*?)-----END \1-----", re.S)
RSA_OID = "1.2.840.113549.1.1.1"
ASYMMETRIC_CONTEXT = re.compile(r"(?i)rsa|dsa|diffie|(?<![a-z])dh(?![a-z])")


def _rsa_bits(label, der):
    """Bit length of the RSA modulus in a PEM public key body, or None when it is not an RSA key."""
    from .crypto_evidence import _decode_oid, _der_children, _der_read  # lazy: that module imports the inventory
    tag, body, _ = _der_read(der, 0)
    if tag != 0x30:
        return None
    children = _der_children(body)
    if label == "RSA PUBLIC KEY":  # PKCS#1: SEQUENCE { modulus, exponent }
        modulus = children[0] if children and children[0][0] == 0x02 else None
    else:  # SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }
        if len(children) < 2 or children[0][0] != 0x30 or children[1][0] != 0x03:
            return None
        algorithm = _der_children(children[0][1])
        if not algorithm or algorithm[0][0] != 0x06 or _decode_oid(algorithm[0][1]) != RSA_OID:
            return None
        tag, inner, _ = _der_read(children[1][1][1:], 0)
        inner_children = _der_children(inner) if tag == 0x30 else []
        modulus = inner_children[0] if inner_children and inner_children[0][0] == 0x02 else None
    return int.from_bytes(modulus[1], "big").bit_length() if modulus else None


def key_material(text):
    """Report PEM key blocks by line: RSA public key size, and the presence of a private key."""
    rows = []
    for match in PEM.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        label = match[1]
        if "PRIVATE" in label:
            rows.append({"line": line, "signal": "private-key-material", "cwe": "CWE-321"})
            continue
        try:
            bits = _rsa_bits(label, base64.b64decode("".join(match[2].split()), validate=True))
        except (ValueError, IndexError):
            continue
        if bits is not None:
            row = {"line": line, "key": "RSA public key", "bits": bits}
            if bits < MIN_RSA_BITS:
                row.update(signal="weak-public-key", cwe="CWE-326")
            rows.append(row)
    return rows


def line_signals(number, code):
    """Signals on one line of code with comments already removed."""
    rows = []
    for index, pattern in enumerate(SIZE_PATTERNS):
        if index == 1 and not ASYMMETRIC_CONTEXT.search(code):
            continue  # a bare key_size is usually a symmetric key, where 256 is strong
        for match in pattern.finditer(code):
            bits = int(match[1])
            if 512 <= bits < MIN_RSA_BITS:
                rows.append({"line": number, "signal": "weak-key-size", "cwe": "CWE-326", "bits": bits})
                break
        if rows:
            break
    for name, cwe, _, patterns in COMPILED:
        if any(pattern.search(code) for pattern in patterns):
            rows.append({"line": number, "signal": name, "cwe": cwe})
    return rows
