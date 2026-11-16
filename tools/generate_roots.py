#!/usr/bin/env python3
"""Generate Zig trust-anchor data from Mozilla's CCADB TLS root report.

The generated file is intentionally self-contained: it embeds the full DER
certificate for each TLS-trusted root plus the Mozilla-applied name constraints
that are not encoded in the certificate itself.

Usage:
    python3 tools/generate_roots.py
    python3 tools/generate_roots.py --input ccadb.csv --as-of 2026-11-16
    python3 tools/generate_roots.py --check

The filter mirrors rustls/webpki-roots:
  * Trust Bits must contain "Websites".
  * A root with a TLS distrust date is retained only while the current date is
    before distrust_date + 398 days.
  * The upstream EXCLUDED_FINGERPRINTS list is currently empty and is kept
    empty here as well.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import io
import os
import re
import sys
import urllib.request

CCADB_URL = (
    "https://ccadb.my.salesforce-sites.com/mozilla/"
    "IncludedCACertificateReportPEMCSV"
)
TRUST_GRACE_DAYS = 398
EXCLUDED_FINGERPRINTS: frozenset[str] = frozenset()

PEM_BEGIN = "-----BEGIN CERTIFICATE-----"
PEM_END = "-----END CERTIFICATE-----"


class GenerationError(RuntimeError):
    pass


def fetch_csv(url: str) -> bytes:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "webpkiz-generator/0.1"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def parse_distrust_date(value: str) -> dt.date | None:
    value = value.strip()
    if not value:
        return None
    try:
        return dt.datetime.strptime(value, "%Y.%m.%d").date()
    except ValueError as exc:
        raise GenerationError(f"invalid TLS distrust date: {value!r}") from exc


def trusted_for_tls(row: dict[str, str], as_of: dt.date) -> bool:
    fingerprint = row["SHA-256 Fingerprint"].strip().upper()
    if fingerprint in EXCLUDED_FINGERPRINTS:
        return False
    bits = {bit.strip() for bit in row["Trust Bits"].split(";")}
    if "Websites" not in bits:
        return False
    distrust = parse_distrust_date(row["Distrust for TLS After Date"])
    if distrust is not None and as_of >= distrust + dt.timedelta(days=TRUST_GRACE_DAYS):
        return False
    return True


def first_pem_der(pem_info: str) -> bytes:
    pem = pem_info.strip().strip("'")
    match = re.search(
        re.escape(PEM_BEGIN) + r"(.*?)" + re.escape(PEM_END),
        pem,
        re.DOTALL,
    )
    if match is None:
        raise GenerationError("PEM Info does not contain a certificate")
    import base64

    encoded = "".join(match.group(1).split())
    try:
        return base64.b64decode(encoded, validate=True)
    except ValueError as exc:
        raise GenerationError("PEM Info contains invalid base64") from exc


def read_tlv(data: bytes, offset: int) -> tuple[int, int, int, int]:
    """Return (tag, tlv_start, content_start, content_end) for one DER TLV."""
    tlv_start = offset
    if offset >= len(data):
        raise GenerationError("truncated DER")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise GenerationError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise GenerationError("unsupported DER length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise GenerationError("truncated DER value")
    return tag, tlv_start, offset, end


def certificate_subject_and_spki(der: bytes) -> tuple[bytes, bytes]:
    tag, _, cert_start, cert_end = read_tlv(der, 0)
    if tag != 0x30:
        raise GenerationError("certificate is not a SEQUENCE")
    tag, _, tbs_start, tbs_end = read_tlv(der, cert_start)
    if tag != 0x30:
        raise GenerationError("tbsCertificate is not a SEQUENCE")

    offset = tbs_start
    # version [0] EXPLICIT is optional.
    if offset < tbs_end and der[offset] == 0xA0:
        _, _, _, offset = read_tlv(der, offset)

    fields: list[tuple[int, int, int, int]] = []
    while offset < tbs_end and len(fields) < 7:
        field = read_tlv(der, offset)
        fields.append(field)
        offset = field[3]

    # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    if len(fields) < 6:
        raise GenerationError("tbsCertificate is missing required fields")
    subject = fields[4]
    spki = fields[5]
    if subject[0] != 0x30 or spki[0] != 0x30:
        raise GenerationError("subject or SPKI is not a SEQUENCE")
    return der[subject[1] : subject[3]], der[spki[1] : spki[3]]


def der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + der_length(len(value)) + value


def name_constraints_extension(permitted_dns: list[str]) -> bytes:
    """Build a NameConstraints extension value (the extnValue contents)."""
    subtrees = bytearray()
    for name in permitted_dns:
        dns = name.strip()
        if dns.startswith("*"):
            dns = dns[1:]
        if not dns:
            continue
        # GeneralSubtree ::= SEQUENCE { base GeneralName }
        # dNSName is [2] IMPLICIT IA5String.
        subtrees += der_tlv(0x30, der_tlv(0x82, dns.encode("ascii")))
    if not subtrees:
        raise GenerationError("empty Mozilla-applied name constraints")
    # permittedSubtrees [0] IMPLICIT GeneralSubtrees.
    permitted = der_tlv(0xA0, bytes(subtrees))
    # NameConstraints ::= SEQUENCE { ... }
    return der_tlv(0x30, permitted)


def parse_mozilla_constraints(value: str) -> bytes | None:
    value = value.strip()
    if not value or value.lower() == "no name constraints are to be applied":
        return None
    return name_constraints_extension(value.split(","))


def zig_string(value: str) -> str:
    out = ['"']
    for byte in value.encode("utf-8"):
        if byte == 0x22:
            out.append('\\"')
        elif byte == 0x5C:
            out.append("\\\\")
        elif 0x20 <= byte <= 0x7E:
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    out.append('"')
    return "".join(out)


def zig_bytes(data: bytes, indent: str) -> str:
    if not data:
        return "&.{}"
    lines = []
    for start in range(0, len(data), 16):
        chunk = data[start : start + 16]
        lines.append(indent + ", ".join(f"0x{byte:02x}" for byte in chunk) + ",")
    return "&.{\n" + "\n".join(lines) + "\n" + indent + "}"


def generate(csv_bytes: bytes, as_of: dt.date) -> str:
    text = csv_bytes.decode("utf-8")
    rows = list(csv.DictReader(io.StringIO(text)))
    selected = [row for row in rows if trusted_for_tls(row, as_of)]

    anchors = []
    seen: set[str] = set()
    for row in selected:
        fingerprint_hex = row["SHA-256 Fingerprint"].strip().upper()
        if fingerprint_hex in seen:
            raise GenerationError(f"duplicate fingerprint: {fingerprint_hex}")
        seen.add(fingerprint_hex)

        der = first_pem_der(row["PEM Info"])
        actual = hashlib.sha256(der).hexdigest().upper()
        if actual != fingerprint_hex:
            raise GenerationError(
                f"fingerprint mismatch for {row['Common Name or Certificate Name']!r}: "
                f"metadata={fingerprint_hex} actual={actual}"
            )
        subject, spki = certificate_subject_and_spki(der)
        constraints = parse_mozilla_constraints(row["Mozilla Applied Constraints"])
        anchors.append(
            {
                "label": row["Common Name or Certificate Name"].strip(),
                "fingerprint": bytes.fromhex(fingerprint_hex),
                "der": der,
                "subject": subject,
                "spki": spki,
                "name_constraints": constraints,
            }
        )

    anchors.sort(key=lambda anchor: anchor["fingerprint"])

    csv_digest = hashlib.sha256(csv_bytes).hexdigest()
    out = []
    out.append("//! Generated Mozilla CCADB TLS trust anchors. Do not edit by hand.")
    out.append("//!")
    out.append(f"//! Source: {CCADB_URL}")
    out.append(f"//! As of: {as_of.isoformat()}")
    out.append(f"//! CCADB SHA-256: {csv_digest}")
    out.append(f"//! TLS trust anchors: {len(anchors)}")
    out.append("//!")
    out.append("//! Regenerate with `python3 tools/generate_roots.py`.")
    out.append("")
    out.append("pub const source_url = " + zig_string(CCADB_URL) + ";")
    out.append("pub const as_of = " + zig_string(as_of.isoformat()) + ";")
    out.append("pub const source_sha256 = " + zig_string(csv_digest) + ";")
    out.append("")
    out.append("pub const Anchor = struct {")
    out.append("    label: []const u8,")
    out.append("    sha256: [32]u8,")
    out.append("    /// Full DER-encoded self-signed root certificate.")
    out.append("    der: []const u8,")
    out.append("    /// DER-encoded X.501 subject name.")
    out.append("    subject: []const u8,")
    out.append("    /// DER-encoded SubjectPublicKeyInfo.")
    out.append("    spki: []const u8,")
    out.append("    /// Mozilla-applied NameConstraints extension value, when the")
    out.append("    /// restriction is not encoded in the certificate itself.")
    out.append("    name_constraints: ?[]const u8 = null,")
    out.append("};")
    out.append("")
    out.append("pub const tls_server_anchors = [_]Anchor{")
    for anchor in anchors:
        out.append("    .{")
        out.append("        .label = " + zig_string(anchor["label"]) + ",")
        out.append(
            "        .sha256 = .{ "
            + ", ".join(f"0x{byte:02x}" for byte in anchor["fingerprint"])
            + " },"
        )
        out.append("        .der = " + zig_bytes(anchor["der"], "        ") + ",")
        out.append(
            "        .subject = " + zig_bytes(anchor["subject"], "        ") + ","
        )
        out.append("        .spki = " + zig_bytes(anchor["spki"], "        ") + ",")
        if anchor["name_constraints"] is not None:
            out.append(
                "        .name_constraints = "
                + zig_bytes(anchor["name_constraints"], "        ")
                + ","
            )
        out.append("    },")
    out.append("};")
    out.append("")
    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", help="Read a pinned CCADB CSV instead of downloading")
    parser.add_argument(
        "--as-of",
        type=dt.date.fromisoformat,
        default=dt.date.today(),
        help="Date used for distrust-grace filtering (YYYY-MM-DD)",
    )
    parser.add_argument(
        "--output",
        default=os.path.join(os.path.dirname(__file__), "..", "src", "data.zig"),
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail if the generated file differs from the existing file",
    )
    args = parser.parse_args()

    if args.input:
        with open(args.input, "rb") as file:
            csv_bytes = file.read()
    else:
        csv_bytes = fetch_csv(CCADB_URL)

    generated = generate(csv_bytes, args.as_of)
    output = os.path.abspath(args.output)
    if args.check:
        try:
            with open(output, "r", encoding="utf-8") as file:
                existing = file.read()
        except FileNotFoundError:
            print(f"{output}: missing", file=sys.stderr)
            return 1
        if existing != generated:
            print(f"{output}: stale; regenerate root data", file=sys.stderr)
            return 1
        print(f"{output}: up to date")
        return 0

    os.makedirs(os.path.dirname(output), exist_ok=True)
    with open(output, "w", encoding="utf-8") as file:
        file.write(generated)
    print(f"wrote {output} ({len(generated)} bytes)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except GenerationError as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(1)
