"""Verify the public OZmSt root, leaf, CSR and CRLs from an isolated EJBCA test."""
import base64
import json
import re
import sys
from pathlib import Path

from candidate_pki_search import native_digest
from pki_chain import verify_chain
from pki_explicit import certificate_fields, verify
from pki_multisigner import merge_crls, parse_crl, verify_crl
from profile_evidence import Invalid, children, require, single


def pem(path):
    match = re.search(r"-----BEGIN [^-]+-----(.*?)-----END [^-]+-----", path.read_text(), re.S)
    require(match is not None, "Missing PEM object")
    return base64.b64decode(match.group(1))


def main():
    results = Path(sys.argv[1])
    manifest = json.loads((Path(__file__).parent / "multi-specimens.json").read_text())
    profile = next(iter(manifest["profiles"].values()))
    digest = native_digest(Path(sys.argv[2]), True)
    root = pem(results / "ozmst-root-ca.pem")
    leaf = pem(results / "ozmst-root-leaf.pem")
    csr = pem(results / "root-leaf-request.csr")
    baseline = (results / "ozmst-initial.crl").read_bytes()
    revoked = (results / "ozmst-revoked.crl").read_bytes()
    at = parse_crl(revoked)["this_update"]
    require(verify(csr, "csr", profile, digest), "CSR signature invalid")
    require(certificate_fields(leaf)["spki"][2] == children(children(single(csr))[0])[2][2],
            "Issued public key differs from CSR")
    require(verify_chain([leaf, root], root, profile, digest, at), "Issued certificate path invalid")
    crl1 = verify_crl(baseline, root, profile, digest, at)
    crl2 = verify_crl(revoked, root, profile, digest, at)
    serial = int.from_bytes(single(certificate_fields(leaf)["serial"])[1], "big")
    require(crl1["number"] < crl2["number"] and serial not in crl1["revoked"]
            and crl2["reasons"].get(serial) == 1, "Unexpected revocation transition")
    tampered_leaf = leaf[:-1] + bytes([leaf[-1] ^ 1])
    require(not verify(tampered_leaf, "certificate", profile, digest, root),
            "Tampered leaf signature accepted")
    tampered_crl = revoked[:-1] + bytes([revoked[-1] ^ 1])
    try:
        verify_crl(tampered_crl, root, profile, digest, at)
    except Invalid:
        pass
    else:
        raise Invalid("Tampered CRL signature accepted")
    print(f"Independent native digest/EC verification passed for the CSR, root, leaf, and CRLs {crl1['number']} and {crl2['number']}")


    delta_path = results / "ozmst-delta.crl"
    if delta_path.is_file():
        delta_leaf = pem(results / "ozmst-delta-leaf.pem")
        delta_csr = pem(results / "delta-leaf-request.csr")
        delta_bytes = delta_path.read_bytes()
        delta_at = parse_crl(delta_bytes)["this_update"]
        require(verify(delta_csr, "csr", profile, digest), "Delta leaf CSR signature invalid")
        require(certificate_fields(delta_leaf)["spki"][2] == children(children(single(delta_csr))[0])[2][2],
                "Delta leaf key differs from CSR")
        require(verify_chain([delta_leaf, root], root, profile, digest, delta_at), "Delta leaf signature invalid")
        base = verify_crl((results / "ozmst-delta-base.crl").read_bytes(), root, profile, digest, delta_at)
        delta = verify_crl(delta_bytes, root, profile, digest, delta_at)
        serial = int.from_bytes(single(certificate_fields(delta_leaf)["serial"])[1], "big")
        require(serial not in base["revoked"] and delta["reasons"].get(serial) == 1
                and serial in merge_crls(base, delta, delta_at), "Delta revocation transition invalid")
        print(f"Independent native digest/EC verification passed for base CRL {base['number']} and delta {delta['number']}")

if __name__ == "__main__":
    main()
