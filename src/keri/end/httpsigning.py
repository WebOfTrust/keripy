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
import re
from collections import namedtuple
from collections.abc import Mapping

import http_sfv
import pysodium

from .. import kering
from ..kering import (HttpSigMalformedSignatureInputError,
                      HttpSigDuplicateComponentError,
                      HttpSigUnsupportedComponentError,
                      HttpSigMalformedKeyError, HttpSigUnknownKeyError,
                      HttpSigUnsupportedSignerError,
                      HttpSigUnsupportedAlgorithmError,
                      HttpSigMissingComponentError,
                      HttpSigSignatureMismatchError,
                      HttpSigMalformedDigestError, HttpSigDigestMismatchError)
from ..core.coring import MtrDex, PreDex, NonTransDex, Prefixer, Verfer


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


# Signature base, RFC 9421 section 2

# Derived components this profile supports (profile section 2). @status only
# in a response.
_Derived = ("@method", "@authority", "@path", "@query", "@status")

# Order in which a signer emits signature parameters (profile section 4).
_ParamOrder = ("created", "expires", "nonce", "alg", "keyid", "tag")

# Request a response answers, as the requester sent it or the server received
# it. headers as for signatureBase. body is the content, bytes. scheme is the
# scheme it was sent with, or None when unknown (profile section 2).
Requestage = namedtuple("Requestage",
                        "method authority path query headers body scheme",
                        defaults=(None,))

_ObsFold = re.compile(r"[ \t]*\r?\n[ \t]+")


def _fieldLines(headers):
    """
    Returns dict mapping lowercased field name to list of field line values in
    the order received.

    headers may be a mapping (including multidicts whose .items() yields
    repeated names) or an iterable of (name, value) pairs. A list or tuple
    value is several field lines. bytes names and values are decoded as
    latin-1. A value of None, as some header containers give for an absent
    field, is no field line, so a field with no other line is absent.
    """
    fields = {}
    if headers is None:
        return fields
    items = headers.items() if isinstance(headers, Mapping) else headers
    for name, value in items:
        if isinstance(value, (list, tuple)):
            values = [v for v in value if v is not None]
            if value and not values:
                continue
        elif value is None:
            continue
        else:
            values = [value]
        fields.setdefault(_latin1(name).lower(), []).extend(
            _latin1(v) for v in values)
    return fields


def _latin1(value):
    """Header names and values given as bytes are decoded as latin-1, as WSGI
    does, so every byte survives and a non-ASCII one refuses the base."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("latin-1")
    return str(value)


def _text(value):
    """A derived-component input (method, authority, path, query) given as
    bytes, as ASGI gives raw_path and query_string, is decoded as latin-1
    like a header value; None stays None."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("latin-1")
    return value


def _fieldValue(fields, name):
    """
    Returns RFC 9421 section 2.1 component value of field name, or None when
    absent: each line stripped, obsolete line folding replaced by a single
    space, lines joined by ', '.
    """
    lines = fields.get(name)
    if lines is None:
        return None
    # RFC 9421 section 2.1 strips SP and HTAB only; str.strip() would also
    # remove characters such as \x85 and \xa0 that an intermediary can add.
    return ", ".join(_ObsFold.sub(" ", line).strip(" \t") for line in lines)


def _component(component):
    """
    Returns component identifier as http_sfv.Item.

    component may be an http_sfv.Item (as parsed from Signature-Input), a
    serialized identifier such as '"@path";req' (wire form, must already be
    lowercase), or a plain name such as 'Content-Type' (local caller form,
    lowercased as a convenience).
    """
    if isinstance(component, http_sfv.Item):
        item = component
    elif isinstance(component, str) and component.startswith('"'):
        item = http_sfv.Item()
        try:
            item.parse(component.encode("utf-8"))
        except ValueError as ex:
            raise HttpSigMalformedSignatureInputError(
                f"Component identifier {component} does not parse.") from ex
    elif isinstance(component, str) and component:
        return http_sfv.Item(component.lower())
    else:
        raise HttpSigMalformedSignatureInputError(
            f"Invalid component identifier {component!r}.")

    if type(item.value) is not str or not item.value:  # String, not Token
        raise HttpSigMalformedSignatureInputError(
            f"Component identifier {item} is not a String.")
    if item.value != item.value.lower():
        raise HttpSigMalformedSignatureInputError(
            f"Component identifier {item} is not lowercase.")
    return item


def _componentIdentity(item):
    """Two identifiers that differ only in the order of their parameters are
    duplicates."""
    return item.value, frozenset((k, repr(v)) for k, v in item.params.items())


def _serialize(item):
    """Serialized component identifier, e.g. '"@path";req'."""
    return str(item)


def _components(covered, *, response):
    """
    Returns list of http_sfv.Item for covered after the profile's duplicate and
    support checks, in that order (profile section 9).
    """
    items = [_component(c) for c in covered]

    seen = set()
    for item in items:
        key = _componentIdentity(item)
        if key in seen:
            raise HttpSigDuplicateComponentError(
                f"Component {_serialize(item)} is covered more than once.")
        seen.add(key)

    for item in items:
        name = item.value
        for param, value in item.params.items():
            if param != "req" or value is not True:
                raise HttpSigUnsupportedComponentError(
                    f"Component {_serialize(item)} has unsupported parameter "
                    f"{param}.")
            if not response:
                raise HttpSigUnsupportedComponentError(
                    f"Component {_serialize(item)}: req is only valid in a "
                    "response.")
        if name.startswith("@"):
            if name not in _Derived:
                raise HttpSigUnsupportedComponentError(
                    f"Derived component {name} is not supported.")
            if name == "@status" and (not response or "req" in item.params):
                raise HttpSigUnsupportedComponentError(
                    f"Component {_serialize(item)} is only valid on a "
                    "response.")
            if name != "@status" and response and "req" not in item.params:
                raise HttpSigUnsupportedComponentError(
                    f"Component {_serialize(item)} targets a request; on a "
                    "response it needs req.")
    return items


_DefaultPorts = {"http": ":80", "https": ":443"}

# RFC 3986 section 3.2: host, an IP-literal in brackets or a reg-name (a list
# separator ',' and userinfo's '@' excluded), and an optional port of digits.
_Authority = re.compile(
    r"\A(?:\[[0-9a-z:.]+\]|[a-z0-9\-._~!$&'()*+;=%]*)(?::[0-9]*)?\Z")


def _normalizeAuthority(authority, scheme=None):
    """
    Returns authority normalized for @authority (RFC 9421 section 2.2.3,
    profile section 2): lowercased, with the default port of scheme removed
    (':443' for https, ':80' for http).

    With scheme None, as for a verifier that has only the Host header and so
    does not know the scheme the request was sent with, no port is removed:
    the authority is used as received. A Host value has had SP and HTAB
    trimmed as a field value before it gets here, and nothing else.

    Parameters:
        authority (str | bytes): host[:port], bytes decoded as latin-1
        scheme (str | bytes | None): scheme the request was sent with
    """
    authority = _text(authority).lower()
    port = _DefaultPorts.get((_text(scheme) or "").lower())
    if port is not None and authority.endswith(port):
        return authority[:-len(port)]
    return authority


def _authorityValue(authority, fields, scheme):
    """
    Returns the @authority component value: authority, else the Host field,
    normalized for scheme, or None when neither is present.

    Raises HttpSigSignatureMismatchError when the value is not a valid
    authority, so the base cannot be built (profile sections 2 and 9).
    """
    if authority is None:
        authority = _fieldValue(fields, "host")
        if authority is None:
            return None
    authority = _text(authority)
    # checked before lowercasing, which reads U+212A KELVIN SIGN as 'k'
    value = (_normalizeAuthority(authority, scheme) if authority.isascii()
             else authority)
    if not value.isascii() or not _Authority.match(value):
        raise HttpSigSignatureMismatchError(
            f"Signature base cannot be built: {value!r} is not a valid "
            "authority.")
    return value


_StatusLine = re.compile(r"\A([1-9][0-9]{2})(?: .*)?\Z", re.DOTALL)


def _statusCode(status):
    """
    Returns int status code from an int, or from a str whose first token is
    the three digit code, such as falcon's '200 OK'.

    Raises ValueError for anything else.
    """
    if type(status) is int:
        if 100 <= status <= 999:
            return status
    elif isinstance(status, str):
        match = _StatusLine.match(status)
        if match:
            return int(match.group(1))
    raise ValueError(f"Invalid response status {status!r}.")


def _componentValue(item, *, method, authority, path, query, fields, status,
                    scheme=None):
    method, authority, path, query = (_text(v) for v in
                                      (method, authority, path, query))
    name = item.value
    if name == "@method":
        value = method
    elif name == "@authority":
        value = _authorityValue(authority, fields, scheme)
    elif name == "@path":
        value = (path or "/") if path is not None else None
    elif name == "@query":
        value = f"?{query or ''}"
    elif name == "@status":
        if status is None:
            value = None
        else:
            try:
                value = f"{_statusCode(status):03d}"
            except ValueError as ex:
                raise HttpSigSignatureMismatchError(
                    f"Signature base cannot be built: {ex}") from ex
    else:
        value = _fieldValue(fields, name)

    if value is None:
        raise HttpSigMissingComponentError(
            f"Covered component {_serialize(item)} is absent from the "
            "message.")
    return value


def _signatureParams(*, created, keyid, expires=None, nonce=None, alg=None,
                    tag=None):
    """
    Returns dict of signature parameters in the order a signer emits them:
    created, expires, nonce, alg, keyid, tag, omitting those that are None.
    """
    values = dict(created=created, expires=expires, nonce=nonce, alg=alg,
                  keyid=keyid, tag=tag)
    return {name: values[name] for name in _ParamOrder
            if values[name] is not None}


def _innerList(items, params):
    """The @signature-params Inner List, which is also the Signature-Input
    member, so the two are serialized by one function."""
    inner = http_sfv.InnerList()
    for item in items:
        copy = http_sfv.Item(item.value)
        copy.params.update(item.params)
        inner.append(copy)
    inner.params.update(params)
    return inner


def _signatureParamsValue(items, params):
    return str(_innerList(items, params))


def signatureBase(covered, params, *, method=None, authority=None, path=None,
                  query=None, headers=None, status=None, request=None,
                  scheme=None):
    """
    Returns the RFC 9421 section 2.5 signature base as str.

    Parameters:
        covered (list): component identifiers in signature order. Each is an
            http_sfv.Item, a serialized identifier such as '"@path";req' (must
            be lowercase), or a plain name (lowercased).
        params (Mapping): signature parameters, serialized in their own order.
            A signer passes them in the order profile section 4 gives
            (created, expires, nonce, alg, keyid, tag); a verifier passes the
            parameters exactly as parsed, so wire order is kept.
        method (str): @method, exactly as sent
        authority (str): target authority, host[:port]; None means Host
        path (str): @path as sent, percent-encoding included
        query (str): query as sent without the leading '?'; None or '' is none
            method, authority, path and query may each be bytes, decoded as
            latin-1.
        headers: target message fields, mapping or iterable of pairs
        status (int | str): response status, an int or a status line such
            as '200 OK'. Set means the target is a response.
        request (Requestage): request answered, for components marked req
        scheme (str): scheme the request was sent with, 'http' or 'https',
            whose default port @authority drops; None, as for a verifier that
            has only Host, drops none (profile section 2). Ignored for a
            response, whose req components use request.scheme.

    Raises:
        HttpSigMalformedSignatureInputError, HttpSigDuplicateComponentError,
        HttpSigUnsupportedComponentError, HttpSigMissingComponentError, and
        HttpSigSignatureMismatchError when a component value has a newline or
        a non-ASCII character, or @authority is not a valid authority, so the
        base cannot be built
    """
    response = status is not None
    items = _components(covered, response=response)
    fields = _fieldLines(headers)
    reqFields = _fieldLines(request.headers) if request is not None else {}

    lines = []
    for item in items:
        if "req" in item.params:
            if request is None:
                raise HttpSigMissingComponentError(
                    f"Component {_serialize(item)} needs the request, which "
                    "was not supplied.")
            value = _componentValue(item, method=request.method,
                                    authority=request.authority,
                                    path=request.path, query=request.query,
                                    fields=reqFields, status=None,
                                    scheme=request.scheme)
        else:
            value = _componentValue(item, method=method, authority=authority,
                                    path=path, query=query, fields=fields,
                                    status=status, scheme=scheme)
        if "\n" in value or "\r" in value or not value.isascii():
            raise HttpSigSignatureMismatchError(
                "Signature base cannot be built: the value of "
                f"{_serialize(item)} has a newline or a non-ASCII character.")
        lines.append(f"{_serialize(item)}: {value}")

    lines.append(f'"@signature-params": {_signatureParamsValue(items, params)}')
    return "\n".join(lines)


# What keripy's parsers raise for input that does not parse: the legacy
# header parsers of keri.end.ending raise ValueError (unpacking, a missing
# field, http_sfv) or TypeError (a Signature-Input member that is not an
# Inner List), and CESR primitives raise KeriError subclasses (and
# ValueError for bad base64). Anything else is a bug and propagates.
_ParseErrors = (kering.KeriError, ValueError, TypeError)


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


def _sufficientVerfers(verfers, tholder):
    """
    Returns list of the current signing keys of a key state that each satisfy
    the signing threshold alone, in key state order (profile section 8).
    """
    return [verfer for index, verfer in enumerate(verfers)
            if tholder.satisfy(indices=[index])]


def effectiveVerfer(verfers, tholder):
    """
    Returns the single effective signing key of a key state (profile section
    7, R4): the one current key that satisfies the signing threshold on its
    own. A canonical signature carries no key index, so exactly one key may
    qualify. A plain single key state qualifies, and so does a Signify
    controller after a passcode rotation (keys [new, prior-next], threshold
    ['1', '0']). R4 applies to canonical mode only; legacy mode takes any key
    that satisfies the threshold alone (KeverResolver.legacy).

    Parameters:
        verfers (list): current signing keys, Verfer instances
        tholder (Tholder): current signing threshold

    Raises:
        HttpSigUnsupportedSignerError: no key, or more than one key,
            satisfies the threshold alone, e.g. a 2-of-3 group or '1' over
            two keys
    """
    alone = _sufficientVerfers(verfers, tholder)
    if len(alone) != 1:
        raise HttpSigUnsupportedSignerError(
            "Key state has no single key that satisfies its signing threshold "
            "alone.")
    return alone[0]


def _inPrimeOrderSubgroup(raw):
    """Returns True when raw is the canonical encoding of an Ed25519 point
    of the prime-order subgroup, as every key derived from a seed is (profile
    R1). libsodium's check refuses a point of small order, under which a
    signature verifies over any message, and one of mixed order, a subgroup
    point plus a torsion component."""
    return (len(raw) == 32
            and pysodium.sodium.crypto_core_ed25519_is_valid_point(raw) == 1)


# Resolvers

def _checkAid(keyid):
    """Returns Prefixer of keyid, or raises HttpSigMalformedKeyError when it
    is not the canonical qb64 spelling of an AID under one of keripy's PreDex
    codes, or is a B AID whose key is not a point of the prime-order subgroup
    (profile R1, section 9 step 13). That key is in the keyid itself, so it
    is refused before any resolver is consulted, as for a verifier with no
    key state for it at all."""
    if not isinstance(keyid, str):
        raise HttpSigMalformedKeyError(f"keyid {keyid!r} is not an AID.")
    try:
        prefixer = Prefixer(qb64=keyid)
    except _ParseErrors as ex:
        raise HttpSigMalformedKeyError(
            f"keyid {keyid!r} is not an AID.") from ex
    if prefixer.qb64 != keyid or prefixer.code not in PreDex:
        raise HttpSigMalformedKeyError(f"keyid {keyid!r} is not an AID.")
    if (prefixer.code == PreDex.Ed25519N
            and not _inPrimeOrderSubgroup(prefixer.raw)):
        raise HttpSigMalformedKeyError(
            f"keyid {keyid!r} is a key outside the prime-order subgroup, "
            "under which a signature can be forged.")
    return prefixer


class KeverResolver:
    """
    Resolves keyids against key state kevers, e.g. hab.kevers or a Baser's
    kevers.

    Calling it resolves a canonical keyid (profile section 7, R1 and R4): the
    keyid is an AID in qb64 resolved by its derivation code, never by its
    first character alone. Every transferable code, including the basic
    transferable Ed25519 prefix, must have key state in kevers, and the key
    returned is that state's single effective signer (effectiveVerfer). The
    verifiers of this module never call it for a B keyid, whose key is its
    prefix; called directly, it returns that key. Another non-transferable
    code is unsupported-algorithm.

    .legacy(aid) is the legacy lookup (profile section 8): every current key
    of kevers[aid] that alone satisfies its signing threshold, without
    canonical mode's derivation-code rules. For a Signify controller with one
    key, or after a passcode rotation, that is its first current key alone;
    for '1' over two keys it is both. A key state in which no key alone
    suffices, such as a 2-of-3 group, is unsupported-signer.

    Both use in and [] on kevers, never get: Baser.kevers reads through to
    the database on in and [] only, so get would miss key state that is
    stored but not yet cached, as after a restart.

    Attributes:
        kevers (Mapping): prefix qb64 -> Kever
    """

    def __init__(self, kevers):
        self.kevers = kevers

    def __call__(self, keyid):
        prefixer = _checkAid(keyid)

        if prefixer.code == PreDex.Ed25519N:
            return Verfer(raw=prefixer.raw, code=MtrDex.Ed25519N)
        if prefixer.code in NonTransDex:
            raise HttpSigUnsupportedAlgorithmError(
                f"keyid {keyid} is a non-transferable key that is not "
                "Ed25519.")

        if keyid not in self.kevers:
            raise HttpSigUnknownKeyError(f"No key state for {keyid}.")
        kever = self.kevers[keyid]
        return effectiveVerfer(kever.verfers, kever.tholder)

    def legacy(self, aid):
        """Returns list of the current keys of aid's key state that each
        satisfy its signing threshold alone, in key state order.

        Raises:
            HttpSigUnknownKeyError: no key state for aid, with KERIA's legacy
                message
            HttpSigUnsupportedSignerError: no key satisfies the threshold
                alone
        """
        if aid not in self.kevers:
            raise HttpSigUnknownKeyError(
                "Unknown or invalid controller (controller KEL not resolved)")
        kever = self.kevers[aid]
        verfers = _sufficientVerfers(kever.verfers, kever.tholder)
        if not verfers:
            raise HttpSigUnsupportedSignerError(
                "No current key satisfies the signing threshold alone.")
        return verfers


def keverResolver(kevers):
    """
    Returns KeverResolver(kevers), the resolver verifyRequest and
    verifyResponse take.

    Parameters:
        kevers (Mapping): AID to Kever, e.g. hab.kevers
    """
    return KeverResolver(kevers)
