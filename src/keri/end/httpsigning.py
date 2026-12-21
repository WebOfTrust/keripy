# -*- encoding: utf-8 -*-
"""
keri.end.httpsigning module

Canonical RFC 9421 HTTP Message Signatures under the KERI profile, with RFC
9530 Content-Digest, plus a verifier for the legacy KERI signed-header scheme
of keri.end.ending so a server can accept both while clients upgrade.

The profile itself (covered components, parameters, keyid resolution, mode
selection and the refusal codes) is specified in the "KERI profile of RFC 9421
HTTP Message Signatures", version 1.2.1, published at the commit tagged
keri-profile-v1.2.1:
https://github.com/bakobo/fiki/blob/add9b1e14b0fa2b13d82feb0820c72fcfd143d7d/docs/keri-profile.md
Section numbers in comments below refer to it where they say "profile", and to
RFC 9421 otherwise.

Canonical mode verifies with a key state's single effective signer
(effectiveVerfer, profile R4). Legacy mode accepts a signature that verifies
under any current key that alone satisfies the signing threshold (profile
section 8), and skips canonical mode's derivation-code rules.

This module takes plain values (method, scheme, authority, path, query,
headers, body) rather than a framework request object, so any server or client
can adapt to it. It depends on nothing that is not also present on the keripy
1.2.x line.

The legacy functions in keri.end.ending are deliberately left untouched.
"""
import base64
import hashlib
import hmac

import http_sfv

from ..kering import HttpSigMalformedDigestError, HttpSigDigestMismatchError


# Content-Digest, RFC 9530

_DigestAlgs = {"sha-256": hashlib.sha256, "sha-512": hashlib.sha512}


def _bodyBytes(body):
    if body is None:
        return b""
    if isinstance(body, str):
        return body.encode("utf-8")
    return bytes(body)


def contentDigest(body, alg="sha-256"):
    """
    Returns RFC 9530 Content-Digest field value for body, e.g.
    'sha-256=:<base64>:'.

    Parameters:
        body (bytes | str | None): message content as sent. str is UTF-8
            encoded; None is empty content.
        alg (str): 'sha-256' (default) or 'sha-512'
    """
    if alg not in _DigestAlgs:
        raise ValueError(f"Unsupported Content-Digest algorithm {alg!r}.")
    digest = _DigestAlgs[alg](_bodyBytes(body)).digest()
    return f"{alg}=:{base64.b64encode(digest).decode('ascii')}:"


def verifyContentDigest(value, body):
    """
    Verify Content-Digest field value against the content actually received.

    Algorithms other than sha-256 and sha-512 are ignored (RFC 9530 section 2).
    Every recognized one must match. A value with no recognized member is an
    error, not a pass (profile section 5).

    Parameters:
        value (str | bytes): Content-Digest field value
        body (bytes | str | None): content as received

    Raises:
        HttpSigMalformedDigestError: value does not parse, a recognized
            member is not a Byte Sequence, or no member is recognized
        HttpSigDigestMismatchError: a recognized member does not match body
    """
    _compareDigest(_parseDigest(value), body)


def _parseDigest(value):
    """
    Returns list of (alg, digest bytes) for the recognized members of a
    Content-Digest value, so that every covered digest can be parsed before
    any is compared (malformed-digest precedes digest-mismatch).

    Raises HttpSigMalformedDigestError.
    """
    try:
        members = _parseDict(value)
    except ValueError as ex:
        raise HttpSigMalformedDigestError(
            f"Content-Digest does not parse: {ex}.") from ex

    recognized = []
    for alg, member in members.items():
        if alg not in _DigestAlgs:
            continue
        if not isinstance(member, http_sfv.Item) or not isinstance(member.value, bytes):
            raise HttpSigMalformedDigestError(
                f"Content-Digest member {alg} is not a Byte Sequence.")
        recognized.append((alg, member.value))

    if not recognized:
        raise HttpSigMalformedDigestError(
            "Content-Digest has no sha-256 or sha-512 member.")
    return recognized


def _compareDigest(recognized, body):
    """Raises HttpSigDigestMismatchError unless every recognized digest
    matches body."""
    raw = _bodyBytes(body)
    for alg, digest in recognized:
        if not hmac.compare_digest(_DigestAlgs[alg](raw).digest(), digest):
            raise HttpSigDigestMismatchError(
                f"Content-Digest {alg} does not match the content.")


_BareItemStart = frozenset(b"=,( \t")


def _padByteSequences(value):
    """
    Returns value, bytes, with '=' padding added to every Byte Sequence that
    lacks it, so that one without padding parses (profile section 5, RFC 8941
    section 4.2.7). A Byte Sequence begins with ':' where a bare item begins,
    outside a String, and ends at the next ':', since base64 has none.
    Anything else is left for the parser to judge.
    """
    out = bytearray()
    i, n = 0, len(value)
    while i < n:
        c = value[i]
        if c == 0x22:  # a String, with its escapes
            j = i + 1
            while j < n and value[j] != 0x22:
                j += 2 if value[j] == 0x5C else 1
            out += value[i:j + 1]
            i = j + 1
        elif c == 0x3A and (i == 0 or value[i - 1] in _BareItemStart):
            j = value.find(b":", i + 1)
            if j < 0:
                out += value[i:]
                break
            content = value[i + 1:j]
            if b"=" not in content and len(content) % 4 in (2, 3):
                content += b"=" * (4 - len(content) % 4)
            out += b":" + content + b":"
            i = j + 1
        else:
            out.append(c)
            i += 1
    return bytes(out)


def _parseDict(value):
    """Returns http_sfv.Dictionary parsed from value, accepting a Byte
    Sequence without padding. Raises ValueError when it does not parse."""
    if isinstance(value, str):
        value = value.encode("utf-8")
    members = http_sfv.Dictionary()
    members.parse(_padByteSequences(value))
    return members
