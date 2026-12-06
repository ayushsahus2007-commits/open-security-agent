"""List cryptographic algorithm identifiers in one text file as review candidates.

The scan matches names. It does not parse code, follow imports or decide whether an
algorithm is actually used, so every row is a candidate for a reviewer to confirm.
Matched text is never echoed back: a row carries a canonical label and a line number.
"""
import hashlib
import re

from . import finding

MAX_BYTES = 512 * 1024
MAX_LINE = 4000
MAX_CANDIDATES = 2000
SCHEMA = "open-security-agent/crypto-inventory@1"
EDGE = r"(?<![A-Za-z0-9])(?:{})(?![A-Za-z0-9])"

# Order matters: a longer, more specific name is matched first and its span is consumed,
# so "ML-DSA" is not also reported as "DSA" and a hybrid group is not also "X25519".
RULES = (
    ("hybrid-key-exchange", "X25519MLKEM768", r"(?i:x25519[-_]?mlkem[-_]?768|mlkem768x25519(?:-sha256)?)"),
    ("hybrid-key-exchange", "SecP256r1MLKEM768", r"(?i:secp256r1[-_]?mlkem[-_]?768)"),
    ("hybrid-key-exchange", "SecP384r1MLKEM1024", r"(?i:secp384r1[-_]?mlkem[-_]?1024)"),
    ("hybrid-key-exchange", "sntrup761x25519", r"(?i:sntrup761x25519(?:-sha512)?)"),
    ("pre-standard-post-quantum", "X25519Kyber768Draft00", r"(?i:x25519[-_]?kyber[-_]?768(?:draft00)?)"),
    ("pre-standard-post-quantum", "Kyber", r"(?i:kyber[-_]?(?:512|768|1024)?)"),
    ("pre-standard-post-quantum", "Dilithium", r"(?i:dilithium[-_]?[235]?)"),
    ("pre-standard-post-quantum", "SPHINCS+", r"(?i:sphincs\+?)"),
    ("post-quantum", "ML-KEM", r"(?i:ml[-_]?kem(?:[-_]?(?:512|768|1024))?)"),
    ("post-quantum", "ML-DSA", r"(?i:ml[-_]?dsa(?:[-_]?(?:44|65|87))?)"),
    ("post-quantum", "SLH-DSA", r"(?i:slh[-_]?dsa(?:[-_][a-z0-9-]+)?)"),
    ("post-quantum", "FN-DSA", r"(?i:fn[-_]?dsa|falcon[-_]?(?:512|1024))"),
    ("post-quantum", "HQC", r"HQC(?:[-_]?(?:128|192|256))?"),
    ("post-quantum", "XMSS", r"(?i:xmss(?:\^?mt)?)"),
    ("quantum-vulnerable", "ECDSA", r"(?i:ecdsa(?:-sha2-nistp(?:256|384|521))?)|ES(?:256K?|384|512)"),
    ("quantum-vulnerable", "ECDH", r"(?i:ecdh-sha2-nistp(?:256|384|521)|ecdhe?)"),
    ("quantum-vulnerable", "EdDSA", r"(?i:eddsa|ed25519|ed448)"),
    ("quantum-vulnerable", "X25519", r"(?i:x25519|x448|curve25519(?:-sha256)?)"),
    ("quantum-vulnerable", "RSA", r"(?i:rsa(?:[-_]?(?:1024|2048|3072|4096|pss|oaep|sha[0-9]+))?)|(?:RS|PS)(?:256|384|512)"),
    ("quantum-vulnerable", "DSA", r"(?i:dsa|ssh-dss)"),
    ("quantum-vulnerable", "Diffie-Hellman", r"(?i:diffie[-_ ]?hellman(?:-group[0-9a-z-]+)?|ffdhe(?:2048|3072|4096|6144|8192)|dhe)"),
    ("quantum-vulnerable", "ElGamal", r"(?i:el[-_]?gamal)"),
    ("quantum-vulnerable", "Elliptic curve", r"(?i:secp(?:256|384|521)r1|secp256k1|prime256v1|nistp(?:256|384|521)|brainpoolP[0-9]+[rt]1)|P-(?:256|384|521)"),
    ("classically-weak", "MD5", r"(?i:md[45])"),
    ("classically-weak", "SHA-1", r"(?i:sha[-_]?1)"),
    ("classically-weak", "DES", r"(?i:3des|des3|desede|triple[-_]?des|des[-_](?:cbc|ecb|ede3?))|DES"),
    # Lower-case "rc2" and "rc4" are usually release candidates, so require the cipher spelling.
    ("classically-weak", "RC4", r"RC[24]|(?i:arcfour|rc4[-_](?:sha|md5|40|128|hmac)[-_a-z0-9]*)"),
    ("classically-weak", "ECB mode", r"(?i:(?:aes[-_]?(?:128|192|256)?[-_])ecb|mode[-_.]ecb)|ECB"),
)
COMPILED = tuple((kind, label, re.compile(EDGE.format(pattern))) for kind, label, pattern in RULES)
NOTES = {
    "quantum-vulnerable": "Broken by a large quantum computer. Plan a move to ML-KEM, ML-DSA or a hybrid.",
    "classically-weak": "Weak against classical attacks today. Replace regardless of quantum plans.",
    "pre-standard-post-quantum": "Pre-standard name. Round-3 code points do not interoperate with FIPS 203, 204 and 205.",
    "post-quantum": "Standardized or selected post-quantum algorithm. Confirm the parameter set and library.",
    "hybrid-key-exchange": "Classical plus post-quantum key exchange.",
}


def inventory(raw, name=None):
    if len(raw) > MAX_BYTES or b"\x00" in raw:
        raise ValueError("Cryptographic inventory accepts one text file of at most 512 KiB")
    path = None
    if name is not None:
        path = finding.relative_location(name)
        if path is None:
            raise ValueError("Use a supported relative source path")
    candidates, truncated = [], False
    for number, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
        if len(line) > MAX_LINE:
            line = line[:MAX_LINE]
            truncated = True
        seen = set()
        for kind, label, pattern in COMPILED:
            if pattern.search(line) is None:
                continue
            # Consume the span so a shorter name inside it is not reported again.
            line = pattern.sub(lambda match: " " * len(match[0]), line)
            if label not in seen:
                seen.add(label)
                candidates.append({"line": number, "algorithm": label, "class": kind})
        if len(candidates) > MAX_CANDIDATES:
            raise ValueError("Too many candidates; scan a smaller file")
    classes = {kind: sum(row["class"] == kind for row in candidates) for kind in NOTES}
    algorithms = {}
    for row in candidates:
        algorithms[row["algorithm"]] = algorithms.get(row["algorithm"], 0) + 1
    return {"schema": SCHEMA, "path": path, "source_sha256": hashlib.sha256(raw).hexdigest(),
            "state": "needs-review", "candidates": candidates,
            "by_class": {kind: count for kind, count in classes.items() if count},
            "by_algorithm": dict(sorted(algorithms.items())),
            "class_notes": {kind: NOTES[kind] for kind, count in classes.items() if count},
            "long_lines_truncated": truncated,
            "basis": "Identifier matches in one file. A match is not proof of use, and no match is not "
                     "proof of absence: libraries, configuration defaults and negotiated protocols are not inspected."}
