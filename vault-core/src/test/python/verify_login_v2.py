#!/usr/bin/env python3
"""
Independent check of the v2 login and session binding byte formats (docs/LOGIN_V2_PLAN.md, steps I7 and I2).

This script does not use the Java code or Tink. From the documented formats only, with Python's hashlib, argon2-cffi
(libargon2) and `cryptography` (OpenSSL), it recomputes every value in ../resources/login-v2-vectors.properties:

  1. the Argon2id master, authKey (info "etvg-auth-v1") and the v2 sign seed (info "etvg-sign-v2"), and the sign public key
  2. the login transcript (label first, 4 byte big endian length before every field) and its Ed25519 signature
  3. the server's golden login and reauthentication transcripts (the same literals the server tests hold) and the signature
     of the RFC 8032 test 1 key over the login one
  4. RFC 8032 test 1 and test 2 public keys and signatures, and the RFC 8037 appendix A.3 thumbprint
  5. a DPoP proof (RFC 9449) with fixed jti and time, with its Content-Digest header (RFC 9530)

Ed25519 is deterministic, so every signature must match byte for byte. If it prints OK, two separate implementations
(Python/OpenSSL and the Java client with Tink) agree, and the Java test class LoginV2VectorsTest checks the same file, and
the server's DpopProofParser and LoginTranscript accept the same literals.

It then parses the proof with PyJWT (an unrelated JWT library, only if installed) and checks that it refuses variants that
were tampered with: a changed payload, a changed signature, "alg":"none", and a different key.

Needs:  python3 -m pip install cryptography argon2-cffi pyjwt
Run:    python3 vault-core/src/test/python/verify_login_v2.py            (verify the stored vectors)
        python3 vault-core/src/test/python/verify_login_v2.py --write    (regenerate the stored vectors file)
"""
import base64
import hashlib
import json
import struct
import sys
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VECTORS = Path(__file__).resolve().parent.parent / "resources" / "login-v2-vectors.properties"
RFC8032_T1_SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
RFC8032_T2_SEED = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def hkdf(ikm, info, length=32):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(ikm)


def key_of(seed_hex):
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))


def pub_of(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def field(value):
    return struct.pack(">I", len(value)) + value


def i32(value):
    return struct.pack(">i", value)


def transcript(label, version, scheme, server, user, challenge, pub, thumbprint, salt, kdf):
    out = field(label.encode()) + field(i32(version)) + field(scheme.encode()) + field(server.encode())
    out += field(user.encode()) + field(challenge) + field(pub) + field(thumbprint.encode()) + field(salt)
    for value in kdf:
        out += field(i32(value))
    return out


def thumbprint(pub):
    x = b64u(pub)
    return b64u(hashlib.sha256(('{"crv":"Ed25519","kty":"OKP","x":"%s"}' % x).encode()).digest())


def compute():
    v = {}
    # 1. key derivation: the three published contract vectors are also checked by the Java ClientKeyDerivationTest
    password, salt = "correct horse battery staple", bytes(range(16))
    master = hash_secret_raw(password.encode(), salt, time_cost=1, memory_cost=8192, parallelism=1, hash_len=32,
                             type=Type.ID, version=19)
    v["kdf.password"] = password
    v["kdf.salt"] = salt.hex()
    v["kdf.params"] = "1,8192,1"
    v["kdf.authKey"] = b64u(hkdf(master, b"etvg-auth-v1"))
    seed = hkdf(master, b"etvg-sign-v2")
    sign_key = Ed25519PrivateKey.from_private_bytes(seed)
    v["kdf.signSeed"] = seed.hex()
    v["kdf.signPublicKey"] = pub_of(sign_key).hex()
    # 2. the login transcript with the password derived key
    challenge = bytes(range(32))
    install = thumbprint(pub_of(key_of(RFC8032_T2_SEED)))
    login = transcript("etvg-login-v2", 1, "sig", "api.example.test", "alice", challenge, pub_of(sign_key), "", salt, (1, 1, 8192, 1))
    bound = transcript("etvg-login-v2", 1, "sig", "api.example.test", "alice", challenge, pub_of(sign_key), install, salt, (1, 1, 8192, 1))
    v["login.installThumbprint"] = install
    v["login.transcript.unbound"] = login.hex()
    v["login.signature.unbound"] = sign_key.sign(login).hex()
    v["login.transcript.bound"] = bound.hex()
    v["login.signature.bound"] = sign_key.sign(bound).hex()
    # 3. the server's golden transcripts, same inputs as LoginTranscriptTest
    t1 = key_of(RFC8032_T1_SEED)
    kdf = (1, 3, 65536, 4)
    golden = transcript("etvg-login-v2", 1, "sig", "api.example.test", "alice", challenge, pub_of(t1), "", bytes(range(16)), kdf)
    reauth = transcript("etvg-reauth-v2", 1, "sig", "api.example.test", "alice", challenge, pub_of(t1), "A" * 43, bytes(range(16)), kdf)
    v["golden.login.transcript"] = golden.hex()
    v["golden.login.signature"] = t1.sign(golden).hex()
    v["golden.reauth.transcript"] = reauth.hex()
    # 4. RFC 8032 section 7.1 test 1 and 2, RFC 8037 appendix A.3
    v["rfc8032.test1.seed"] = RFC8032_T1_SEED
    v["rfc8032.test1.public"] = pub_of(t1).hex()
    v["rfc8032.test1.signatureOfEmpty"] = t1.sign(b"").hex()
    t2 = key_of(RFC8032_T2_SEED)
    v["rfc8032.test2.seed"] = RFC8032_T2_SEED
    v["rfc8032.test2.public"] = pub_of(t2).hex()
    v["rfc8032.test2.signatureOf72"] = t2.sign(bytes([0x72])).hex()
    v["rfc8037.a3.thumbprint"] = thumbprint(pub_of(t1))
    # 5. a DPoP proof with a fixed jti (bytes 0..15), made by the RFC 8032 test 1 key
    body = b'{"x":1}'
    token = "token"
    jti = b64u(bytes(range(16)))
    x = b64u(pub_of(t1))
    header = '{"typ":"dpop+jwt","alg":"EdDSA","jwk":{"kty":"OKP","crv":"Ed25519","x":"%s"}}' % x
    claims = ('{"jti":"%s","htm":"PUT","htu":"https://etvg.test/v1/vault/slots","iat":1797200000,'
              '"nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","ath":"%s","cdg":"%s"}') % (
        jti, b64u(hashlib.sha256(token.encode()).digest()), b64u(hashlib.sha256(body).digest()))
    signing = b64u(header.encode()) + "." + b64u(claims.encode())
    v["dpop.iat"] = "1797200000"
    v["dpop.nonce"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    v["dpop.token"] = token
    v["dpop.body"] = body.decode()
    v["dpop.contentDigest"] = "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"
    v["dpop.proof"] = signing + "." + b64u(t1.sign(signing.encode()))
    bare = '{"jti":"%s","htm":"GET","htu":"https://etvg.test/v1/health","iat":1797200000}' % jti
    signing = b64u(header.encode()) + "." + b64u(bare.encode())
    v["dpop.proofNoTokenNoBody"] = signing + "." + b64u(t1.sign(signing.encode()))
    return v


def render(values):
    lines = ["# Known answers for the v2 login and DPoP formats. Produced and checked by",
             "# vault-core/src/test/python/verify_login_v2.py (Python, OpenSSL, libargon2), read by LoginV2VectorsTest (Java, Tink).",
             "# The server repo holds the same golden transcript, signature and proof literals in its own tests."]
    lines += [k + "=" + values[k] for k in values]
    return "\n".join(lines) + "\n"


def load():
    out = {}
    for line in VECTORS.read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            key, _, value = line.partition("=")
            out[key] = value
    return out


def external_parser_checks(values):
    """Parses the proof with PyJWT, which shares no code with this project, and checks it refuses tampered variants."""
    try:
        import jwt
        from jwt.algorithms import OKPAlgorithm
    except ImportError:
        print("PyJWT not installed, skipping the independent parser check (python3 -m pip install pyjwt)")
        return 0
    proof = values["dpop.proof"]
    head = jwt.get_unverified_header(proof)
    assert head["typ"] == "dpop+jwt" and head["alg"] == "EdDSA" and set(head["jwk"]) == {"kty", "crv", "x"}
    key = OKPAlgorithm.from_jwk(json.dumps(head["jwk"]))
    options = {"verify_aud": False, "verify_exp": False, "verify_iat": False, "verify_nbf": False,
               "require": ["jti", "htm", "htu", "iat"]}
    claims = jwt.decode(proof, key, algorithms=["EdDSA"], options=options)
    assert claims["htm"] == "PUT" and claims["htu"] == "https://etvg.test/v1/vault/slots" and claims["iat"] == 1797200000
    assert claims["ath"] == b64u(hashlib.sha256(b"token").digest()) and claims["cdg"] == b64u(hashlib.sha256(b'{"x":1}').digest())
    a, b, c = proof.split(".")
    flipped_claims = b[:-2] + ("A" if b[-2] != "A" else "B") + b[-1]
    flipped_sig = c[:-2] + ("A" if c[-2] != "A" else "B") + c[-1]
    none_header = b64u(json.dumps({"typ": "dpop+jwt", "alg": "none"}).encode())
    other = Ed25519PrivateKey.generate().public_key()
    refused = 0
    for name, variant, k in (("payload", f"{a}.{flipped_claims}.{c}", key), ("signature", f"{a}.{b}.{flipped_sig}", key),
                             ("alg none", f"{none_header}.{b}.", key), ("other key", proof, other)):
        try:
            jwt.decode(variant, k, algorithms=["EdDSA"], options=options)
        except jwt.PyJWTError:
            refused += 1
        else:
            raise SystemExit("FAIL: PyJWT accepted the variant: " + name)
    print("PyJWT accepted the proof and refused all %d tampered variants" % refused)
    return refused


def main():
    computed = compute()
    if "--write" in sys.argv:
        VECTORS.write_text(render(computed))
        print("wrote", VECTORS)
        return
    stored = load()
    problems = [k for k in computed if stored.get(k) != computed[k]] + [k for k in stored if k not in computed]
    if problems:
        for k in problems:
            print("MISMATCH", k)
        raise SystemExit("FAIL")
    # published values that are not mine to derive
    assert computed["kdf.authKey"] == "VT3_7SZTjDGGGnx67niWsYe4IJAN39nLiOW8uPY0hX8", "contract vector 2"
    assert computed["rfc8032.test1.public"] == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    assert computed["rfc8032.test1.signatureOfEmpty"] == ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb88"
                                                         "21590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert computed["rfc8032.test2.signatureOf72"] == ("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e"
                                                      "43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    assert computed["rfc8037.a3.thumbprint"] == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", "RFC 8037 A.3"
    external_parser_checks(computed)
    print("OK: %d values recomputed independently and equal to the stored vectors" % len(computed))


if __name__ == "__main__":
    main()
