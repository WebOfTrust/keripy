# -*- coding: utf-8 -*-
"""
Generic Constants and Classes
"""
import re
from collections import namedtuple
from dataclasses import dataclass, astuple

from .help import helping


MaxON = int("f"*32, 16)  # 256 ** 16 - 1 maximum ordinal number, sequence or first seen etc


# Serialization Kinds
Kindage = namedtuple("Kindage", 'json mgpk cbor cesr')
Kinds = Kindage(json='JSON', mgpk='MGPK', cbor='CBOR', cesr='CESR')

# Protocol Types
Protocolage = namedtuple("Protocolage", "keri acdc")
Protocols = Protocolage(keri="KERI", acdc="ACDC")

Versionage = namedtuple("Versionage", "major minor")
Version = Versionage(major=2, minor=0)  # Default KERI Protocol, CESR Genus Version
Vrsn_1_0 = Versionage(major=1, minor=0)  # Protocol/Genus Version 1 Specific
Vrsn_2_0 = Versionage(major=2, minor=0)  # Protocol/Genus Version 2 Specific
GVC_1_0 = '-_AAABAA'
GVC_2_0 = '-_AAACAA'

# "{:0{}x}".format(300, 6)  # make num char in hex a variable
# '00012c'
VERFMT1 = "{}{:x}{:x}{}{:0{}x}_"  # version format string
VERRAWSIZE1 = 6  # hex characters in raw serialization size in version string

#VEREX0 = b'(?P<proto>[A-Z]{4})(?P<major>[0-9a-f])(?P<minor>[0-9a-f])(?P<kind>[A-Z]{4})(?P<size>[0-9a-f]{6})_'
#Rever = re.compile(VEREX0)  # compile is faster

# version string in JSON, CBOR, or MGPK field map serialization version 1
VER1FULLSPAN = 17  # number of characters in full version string
VER1TERM = b'_'
VEREX1 = (b'(?P<proto1>[A-Z]{4})'
          b'(?P<major1>[0-9a-f])(?P<minor1>[0-9a-f])'
          b'(?P<kind1>[A-Z]{4})(?P<size1>[0-9a-f]{6})_')

# version string in JSON, CBOR, or MGPK field map serialization version 2
#VER2FULLSPAN = 16  # number of characters in full version string
#VER2TERM = b'.'
#VEREX2 = b'(?P<proto2>[A-Z]{4})(?P<pmajor2>[0-9A-Za-z_-])(?P<pminor2>[0-9A-Za-z_-]{2})(?P<kind2>[A-Z]{4})(?P<size2>[0-9A-Za-z_-]{4})\.'

# version string in JSON, CBOR, or MGPK field map serialization version 2
VER2FULLSPAN = 19  # number of characters in full version string
VER2TERM = b'.'  # teminator character
VEREX2 = ( b'(?P<proto2>[A-Z]{4})'
           b'(?P<pmajor2>[0-9A-Za-z_-])(?P<pminor2>[0-9A-Za-z_-]{2})'
           b'(?P<gmajor2>[0-9A-Za-z_-])(?P<gminor2>[0-9A-Za-z_-]{2})'
           b'(?P<kind2>[A-Z]{4})(?P<size2>[0-9A-Za-z_-]{4})\\.')

VEREX = VEREX2 + b'|' + VEREX1

# max number of characters in full version string
MAXVERFULLSPAN = max(VER2FULLSPAN, VER1FULLSPAN)

Rever = re.compile(VEREX)  # compile is faster

MAXVSOFFSET = 8  # 12
SMELLSIZE = MAXVSOFFSET + MAXVERFULLSPAN  # min buffer size to inhale



"""
Smellage  (results of smelling a version string such as in a Serder)
    proto (str): protocol type value of Protocols examples 'KERI', 'ACDC'
    pvrsn (Versionage): protocol version namedtuple (major, minor) of ints
    kind (str): serialization value of Serials examples 'JSON', 'CBOR', 'MGPK'
    size (int): int size of raw serialization in bytes
    gvrsn (None | Versionage): optional default is None
                For CESR native genus version namedtuple (major, minor) of ints

"""
Smellage = namedtuple("Smellage", "proto pvrsn kind size gvrsn", defaults=(None, ))

def rematch(match):
    """
    Returns:
        smellage (Smellage): named tuple extracted from version string regex match
                            (proto, pvrsn, kind, size, gvrsn)

    Parameters:
        match (re.Match):  instance of Match class

    Notes:
        regular expressions work with memoryview objects not just bytes or
        bytearrays
    """
    gvrsn = None  # not yet supported by current version strings
    full = match.group()  # full matched version string
    if len(full) == VER2FULLSPAN and full[-1] == ord(VER2TERM):
        proto, pmajor, pminor, gmajor, gminor, kind, size  = match.group(
            "proto2", "pmajor2", "pminor2", "gmajor2", "gminor2", "kind2", "size2")
        proto = proto.decode()
        if proto not in Protocols:
            raise ProtocolError(f"Invalid protocol={proto}.")
        pvrsn = Versionage(major=helping.b64ToInt(pmajor), minor=helping.b64ToInt(pminor))
        if pvrsn.major != 2:  # version2 vs but major != 2
            raise VersionError(f"Incompatible {pvrsn=} with version string.")

        gvrsn = Versionage(major=helping.b64ToInt(gmajor), minor=helping.b64ToInt(gminor))
        if gvrsn.major != 2:  # version2 vs but major != 2
            raise VersionError(f"Incompatible {gvrsn=} with version string.")

        kind = kind.decode()
        if kind not in Kinds:
            raise KindError(f"Invalid serialization kind = {kind}.")
        size = helping.b64ToInt(size)

    elif len(full) == VER1FULLSPAN and full[-1] == ord(VER1TERM):
        proto, major, minor, kind, size = match.group("proto1",
                                                     "major1",
                                                     "minor1",
                                                     "kind1",
                                                     "size1")
        proto = proto.decode()
        if proto not in Protocols:
            raise ProtocolError(f"Invalid protocol={proto}.")
        pvrsn = Versionage(major=int(major, 16), minor=int(minor, 16))
        if pvrsn.major > 1:  # version1 vs but major > 1
            raise VersionError(f"Incompatible {pvrsn=} with version string.")

        kind = kind.decode()
        if kind not in Kinds:
            raise KindError(f"Invalid serialization kind = {kind}.")
        if kind == Kinds.cesr:
            raise KindError(f"Invalid serialization {kind=} for message protocol"
                            f"  major version={pvrsn.major}")
        size = int(size, 16)

    else:
        raise VersionError(f"Bad version string regex match.")

    return Smellage(proto=proto, pvrsn=pvrsn, kind=kind, size=size, gvrsn=gvrsn)


def versify(proto=Protocols.keri, pvrsn=Version, kind=Kinds.json, size=0, gvrsn=None):
    """
    Returns:
        vs (str): version string

    Parameters:
        proto (str): message protocol one of Protocols (KERI, ACDC etc)
        pvrsn (Versionage): message protocol version,(major, minor) of ints
        kind (str): one of Kinds (JSON, CBOR, MGPK, CESR)
        size (int): length of serialized map that embeds version string field.
        gvrsn (Versionage): CESR genus version, (major, minor) of ints
            None means not yet supported
    """
    if proto not in Protocols:
        raise ProtocolError(f"Invalid message protocol={proto}")
    if kind not in Kinds:
        raise KindError(f"Invalid serialization {kind=}")

    if pvrsn.major < 2:  # version1 version string
        if gvrsn is not None:
            if gvrsn.major != pvrsn.major or gvrsn.minor != pvrsn.minor:
                raise VersionError(f"Invalid CESR genus version="
                                   f"{gvrsn.major}.{gvrsn.minor} for pvrsn="
                                   f"{pvrsn.major}.{pvrsn.minor} ")
        if kind == Kinds.cesr:
            raise KindError(f"Invalid serialization {kind=} for message protocol"
                            f"  major version={pvrsn.major}")
        return VERFMT1.format(proto, pvrsn.major, pvrsn.minor, kind, size, VERRAWSIZE1)
    elif pvrsn.major == 2:  # version 2+ version string
        gvrsn = gvrsn if gvrsn is not None else pvrsn
        if gvrsn.major != 2:  # version2 vs but major < 2
            raise VersionError(f"Incompatible {gvrsn=} with version string.")
        return (f"{proto}{helping.intToB64(pvrsn.major)}{helping.intToB64(pvrsn.minor, l=2)}"
                f"{helping.intToB64(gvrsn.major)}{helping.intToB64(gvrsn.minor, l=2)}"
                f"{kind}{helping.intToB64(size, l=4)}.")

    else:
        raise VersionError("Invalid message protocol major version={pvrsn.major}")


def deversify(vs):
    """
    Returns:
        smellage (Smellage): tuple of form (proto, pvrsn, kind, size, gvrsn)) Where:
            proto (str): value is protocol type identifier one of Protocols (Protocolage)
                   acdc='ACDC', keri='KERI'

            pvrsn (Versionage): proto version ( major, minor)
            kind (str): value is serialization kind, one of Serials
                   json='JSON', mgpk='MGPK', cbor='CBOR'
            size  (int): raw size in bytes
            gvrsn (Versionage): genus version (major, minor)

    Parameters:
        vs (str | bytes): version string to extract from

    Uses regex match to extract:
        protocol type
        protocol version tuple
        serialization kind
        serialization size
    """
    if hasattr(vs, "encode"):   # match takes bytes
        vs = vs.encode("utf-8")

    match = Rever.match(vs)
    if not match:
        raise VersionError(f"Invalid version string = '{vs}'.")

    return rematch(match)  # smellage (proto, pvrsn, kind, size, gvrsn)


def smell(raw):
    """Extract and return instance of Smellage from version string inside
    raw serialization.

    Returns:
        smellage (Smellage): named Tuple of (protocol, version, kind, size)

    Parameters:
        raw (bytearray) of serialized incoming message stream. Assumes start
            of stream is JSON, CBOR, or MGPK field map with first field
            is labeled 'v' and value is version string.


    """
    if len(raw) < SMELLSIZE:
        raise ShortageError(f"Need more raw bytes to smell full version string.")

    match = Rever.search(raw)  # Rever regex takes bytes/bytearray not str
    if not match or match.start() > MAXVSOFFSET:
        raise VersionError(f"Invalid version string from smelled raw = "
                           f"{raw[: SMELLSIZE]}.")

    return rematch(match)


@dataclass(frozen=True)
class ColdCodex:
    """
    ColdCodex is codex of cold stream start tritets of first byte
    Only provide defined codes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    First three bits:
        0o0 = 000 annotated B64 (exhaustive)
        0o1 = 001 cntcode B64
        0o2 = 010 opcode B64
        0o3 = 011 json
        0o4 = 100 mgpk1
        0o5 = 101 cbor
        0o6 = 110 mgpk2
        007 = 111 cntcode or opcode B2

    status is one of ('evt', 'txt', 'bny', 'ano' )
    'evt' if tritet in (ColdDex.JSON, ColdDex.MGPK1, ColdDex.CBOR, ColdDex.MGPK2)
    'txt' if tritet in (ColdDex.CtB64, ColdDex.OpB64)
    'bny' if tritet in (ColdDex.CtOpB2,)
    'ano' if trited in (ColdDex.AnB64)

    otherwise raise ColdStartError

    x = bytearray([0x2d, 0x5f])
    x == bytearray(b'-_')
    x[0] >> 5 == 0o1
    True
    """
    AnB64: int = 0o0  # Annotated CESR B64
    CtB64: int = 0o1  # CountCode Base64
    OpB64: int = 0o2  # OpCode Base64
    JSON: int = 0o3  # JSON Map Event Start
    MGPK1: int = 0o4  # MGPK Fixed Map Event Start
    CBOR: int = 0o5  # CBOR Map Event Start
    MGPK2: int = 0o6  # MGPK Big 16 or 32 Map Event Start
    CtOpB2: int = 0o7  # CountCode or OpCode Base2

    def __iter__(self):
        return iter(astuple(self))


ColdDex = ColdCodex()  # Make instance

Coldage = namedtuple("Coldage", 'msg txt bny ano')  # stream cold start status
Colds = Coldage(msg='msg', txt='txt', bny='bny', ano='ano')


def sniff(ims):
    """
    Returns status string of cold start of stream ims bytearray by looking
    at first triplet of first byte to determin if message or counter code
    and if counter code whether Base64 or Base2 representation

    First three bits:
    0o0 = 000 annotated cesr
    0o1 = 001 cntcode B64
    0o2 = 010 opcode B64
    0o3 = 011 json
    0o4 = 100 mgpk
    0o5 = 101 cbor
    0o6 = 110 mgpk
    007 = 111 cntcode B2 or opcode B2

    counter B64 in (0o1, 0o2) return 'txt'
    counter B2 in (0o7)  return 'bny'
    event in (0o3, 0o4, 0o5, 0o6)  return 'evt'
    unexpected in (0o0)  raise ColdStartError
    Colds = Coldage(msg='msg', txt='txt', bny='bny')

    'msg' if tritet in (ColdDex.JSON, ColdDex.MGPK1, ColdDex.CBOR, ColdDex.MGPK2)
    'txt' if tritet in (ColdDex.CtB64, ColdDex.OpB64)
    'bny' if tritet in (ColdDex.CtOpB2,)
    'ano' if tritet in (ColdDex.AnB,)
    """
    if not ims:
        raise ShortageError("Need more bytes.")

    tritet = ims[0] >> 5
    if tritet in (ColdDex.JSON, ColdDex.MGPK1, ColdDex.CBOR, ColdDex.MGPK2):
        return Colds.msg
    if tritet in (ColdDex.CtB64, ColdDex.OpB64):
        return Colds.txt
    if tritet in (ColdDex.CtOpB2,):
        return Colds.bny
    if tritet in (ColdDex.AnB64, ):
        return Colds.ano


    raise ColdStartError("Unexpected tritet={} at stream start.".format(tritet))


"""
ilk is short for packet or message type for a given protocol
    icp = incept, inception
    rot = rotate, rotation
    ixn = interact, interaction
    dip = delcept, delegated inception
    drt = deltate, delegated rotation
    rct = receipt
    ksn = state, key state notice
    qry = query
    rpy = reply
    exn = exchange
    exp = expose, sealed data exposition
    vcp = vdr incept, verifiable data registry inception
    vrt = vdr rotate, verifiable data registry rotation
    iss = vc issue, verifiable credential issuance
    rev = vc revoke, verifiable credential revocation
    bis = backed vc issue, registry-backed transaction event log credential issuance
    brv = backed vc revoke, registry-backed transaction event log credential revocation
"""

# KERI/ACDC protocol packet (message) types
Ilkage = namedtuple("Ilkage", ('icp rot ixn dip drt rct qry rpy xip exn '
                               'pro bar vcp vrt iss rev bis brv rip bup upd '
                               'acm act acg ace sch att agg edg rul '))

Ilks = Ilkage(icp='icp', rot='rot', ixn='ixn', dip='dip', drt='drt',
              rct='rct',
              qry='qry', rpy='rpy', xip='xip', exn='exn', pro='pro', bar='bar',
              vcp='vcp', vrt='vrt', iss='iss', rev='rev', bis='bis', brv='brv',
              rip='rip', bup='bup', upd='upd', acm='acm', act='act', acg='acg',
              ace='ace', sch='sch', att='att', agg='agg', edg='edg', rul='rul')

# Ilks needs to be versioned for Protocol versions or else use Serder.Fields

# note ksn is not actual standalone message but is embedded in exn msg when sent
# over the wire. But keep ilk for legacy reasons.


SEPARATOR = "\r\n\r\n"
SEPARATOR_BYTES = SEPARATOR.encode("utf-8")


Schemage = namedtuple("Schemage", 'tcp http https')
Schemes = Schemage(tcp='tcp', http='http', https='https')


Rolage = namedtuple("Rolage", 'controller witness registrar gateway watcher judge juror peer mailbox agent indexer')
Roles = Rolage(controller='controller', witness='witness', registrar='registrar', gateway="gateway",
               watcher='watcher', judge='judge', juror='juror', peer='peer', mailbox="mailbox", agent="agent", indexer="indexer")


@dataclass(frozen=True)
class TraitCodex:
    """
    TraitCodex is codex of inception configuration trait code strings
    Only provide defined codes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    """
    EstOnly: str = 'EO'  # Only allow establishment events. Inception only.
    DoNotDelegate: str = 'DND'  # Dot not allow delegated identifiers. Inception only.
    RegistrarBackers: str = 'RB' # Registrar backer provided in Registrar seal in this event
    NoBackers: str = 'NB'  #  Do not allow any (registrar backers).
                             # Inception and Rotation in v2.  This should be NRB in next version.
    NoRegistrarBackers: str = 'NRB'  #  Do not allow any registrar backers. Inception and Rotation.
    DelegateIsDelegator: str = 'DID'  # Treat delegate AIDs same as their delegator. Inception only

    def __iter__(self):
        return iter(astuple(self))


TraitDex = TraitCodex()  # Make instance


# Exception Subclasses
class KeriError(Exception):
    """
    Base Class for keri exceptions

    To use   raise KeriError("Error: message")
    """


class ClosedError(KeriError):
    """
    Error attempting to use closed (unopened) resource such as file, database etc that is

    Usage:
        raise ClosedError("error message")
    """


class ConfigurationError(KeriError):
    """
    Error configuring or initing KERI component (Controller etc)

    Usage:
        raise ConfigurationError("error message")
    """


class AuthError(KeriError):
    """
    Error authenticating AuthN or authorizing AuthZ

    Usage:
        raise AuthError("error message")
    """


class AuthNError(AuthError):
    """
    Error authenticating

    Usage:
        raise AuthNError("error message")
    """


class AuthZError(AuthError):
    """
    Error authorizing

    Usage:
        raise AuthZError("error message")
    """


class DecryptError(AuthZError):
    """
    Error when attempting decryption

    Usage:
        raise DecryptError("error message")
    """


# errors associated with HTTP message signatures (keri.end.httpsigning). Each
# refusal carries as .code its section 9 refusal code from the KERI profile of
# RFC 9421, so that a caller, and the shared test vectors, can name refusals
# independently of these class names.
class HttpSigError(AuthNError):
    """
    Base class for HTTP message signature refusals.

    Subclasses AuthNError so that a server which already maps AuthNError
    to 401 refuses these without a new except clause.

    Attributes:
        code (str): kebab-case refusal code from profile section 9
    """
    code = "http-signature-error"


class HttpSigMissingSignatureError(HttpSigError):
    """No Signature header, or an unsigned response."""
    code = "missing-signature"


class HttpSigMissingSignatureInputError(HttpSigError):
    """No Signature-Input header."""
    code = "missing-signature-input"


class HttpSigMalformedSignatureError(HttpSigError):
    """Signature header is neither canonical nor legacy form, or legacy mode
    is refused by configuration."""
    code = "malformed-signature"


class HttpSigMalformedSignatureInputError(HttpSigError):
    """Signature-Input does not parse, names an uppercase field, or carries an
    unknown or ill-typed parameter."""
    code = "malformed-signature-input"


class HttpSigMalformedSignatureLabelError(HttpSigError):
    """Other than exactly one label."""
    code = "malformed-signature-label"


class HttpSigMissingSignatureLabelError(HttpSigError):
    """Signature and Signature-Input name different labels."""
    code = "missing-signature-label"


class HttpSigMalformedSignatureValueError(HttpSigError):
    """Signature member is not a 64 byte Byte Sequence."""
    code = "malformed-signature-value"


class HttpSigModeMismatchError(HttpSigError):
    """A response in the other mode than the request it answers: legacy to
    a canonical request, or canonical to a legacy one (profile section 8)."""
    code = "mode-mismatch"


class HttpSigDuplicateComponentError(HttpSigError):
    """The same component appears twice in one covered list."""
    code = "duplicate-component"


class HttpSigUnsupportedComponentError(HttpSigError):
    """A component or component parameter this profile does not support."""
    code = "unsupported-component"


class HttpSigInsufficientCoverageError(HttpSigError):
    """The policy minimum set is not covered, including a body without a
    covered content-digest."""
    code = "insufficient-coverage"


class HttpSigMalformedKeyError(HttpSigError):
    """The keyid is not a well formed AID, or a key it carries or resolves to
    is not a point of Ed25519's prime-order subgroup, under which no
    signature authenticates anyone (profile R1, section 9)."""
    code = "malformed-key"


class HttpSigUnknownKeyError(HttpSigError):
    """No key state for a transferable keyid."""
    code = "unknown-key"


class HttpSigUnsupportedSignerError(HttpSigError):
    """Key state without a single effective signer in canonical mode
    (profile R4), or, in legacy mode, without any key that satisfies the
    signing threshold alone (profile section 8)."""
    code = "unsupported-signer"


class HttpSigUnsupportedAlgorithmError(HttpSigError):
    """An alg other than ed25519, or one that disagrees with the key."""
    code = "unsupported-algorithm"


class HttpSigMissingComponentError(HttpSigError):
    """A covered component is absent from the message."""
    code = "missing-component"


class HttpSigSignatureMismatchError(HttpSigError):
    """The signature does not verify over the signature base."""
    code = "signature-mismatch"


class HttpSigSignatureStaleError(HttpSigError):
    """created is outside the freshness window."""
    code = "signature-stale"


class HttpSigSignatureExpiredError(HttpSigError):
    """expires is in the past."""
    code = "signature-expired"


class HttpSigMalformedDigestError(HttpSigError):
    """Content-Digest does not parse or has no recognized algorithm."""
    code = "malformed-digest"


class HttpSigDigestMismatchError(HttpSigError):
    """Content-Digest does not match the content."""
    code = "digest-mismatch"


class HttpSigUncoveredBodyError(HttpSigError):
    """Signer side only: a non-empty body without a covered content-digest."""
    code = "uncovered-body"


class HttpSigUnauthenticatedError(HttpSigError):
    """
    An unsigned 401 answering a canonical request (profile sections 8 and 9),
    including one whose Signature header is present but empty.
    Response only, and checked before any other response check: the server
    refused the request's authentication, and the body of its response is not
    to be trusted.
    """
    code = "unauthenticated"


# errors associated with databases
class DatabaseError(KeriError):
    """
    Error accessing database

    Usage:
        raise DatabaseError("error message")
    """


class MissingEntryError(DatabaseError):
    """
    Error Missing entry or entry not found in database

    Usage:
        raise MissingEntryError("error message")
    """




# Errors when initing cryptographic material
class MaterialError(KeriError):
    """
    Base class for errors related to initing cryptographic material object instances
    """


class RawMaterialError(MaterialError):
    """
    Invalid raw material
    Usage:
        raise RawMaterialError("error message")
    """


class SoftMaterialError(MaterialError):
    """
    Invalid soft material
    Usage:
        raise SoftMaterialError("error message")
    """


class EmptyMaterialError(MaterialError):
    """
    Empty or Missing Crypto Material
    Usage:
        raise EmptyMaterialError("error message")
    """


class InvalidVersionError(MaterialError):
    """
    Invalid, Unknown, or unrecognized CESR code table version encountered during
    crypto material init
    Usage:
        raise InvalidVersionError("error message")
    """


class InvalidCodeError(MaterialError):
    """
    Invalid, Unknown, or unrecognized code encountered during crypto material init
    Usage:
        raise InvalidCodeError("error message")
    """


class InvalidSoftError(MaterialError):
    """
    Invalid, Unknown, or unrecognized soft part encountered during crypto material init
    Usage:
        raise InvalidSoftError("error message")
    """


class InvalidTypeError(MaterialError):
    """
    Invalid material value type encountered during crypto material init
    Usage:
        raise InvalidTypeError("error message")
    """


class InvalidValueError(MaterialError):
    """
    Invalid material value encountered during crypto material init
    Usage:
        raise InvalidValueError("error message")
    """


class InvalidSizeError(MaterialError):
    """
    Invalid size encountered during crypto material init
    Usage:
        raise InvalidSizeError("error message")
    """


class InvalidCodeSizeError(InvalidSizeError):
    """
    Invalid code size encountered during crypto material init
    Usage:
        raise InvalidCodeSizeError("error message")
    """


class InvalidVarIndexError(InvalidSizeError):
    """
    Invalid code index encountered during crypto material init
    Usage:
        raise UnknownCodeError("error message")
    """


class InvalidVarSizeError(InvalidSizeError):
    """
    Invalid variable size encountered during crypto material init
    Usage:
        raise InvalidVarSizeError("error message")
    """


class InvalidVarRawSizeError(InvalidSizeError):
    """
    Invalid raw size encountered during crypto material init
    Usage:
        raise InvalidRawSizeError("error message")
    """


# Errors serializing messages
class SerializeError(KeriError):
    """
    Message creation and serialization errors

    Usage:
        raise MessageError("error message")
    """


# Errors validating  event messages and attachements
class ValidationError(KeriError):
    """
    Validation related errors
    Usage:
        raise ValidationError("error message")
    """


class MissingFieldError(ValidationError):
    """
    Missing a required element or field of message
    Usage:
        raise MissingElementError("error message")
    """


class ExtraFieldError(ValidationError):
    """
    Extra unallowed field in message
    Usage:
        raise ExtraFieldError("error message")
    """


class AlternateFieldError(ValidationError):
    """
    Unallowed alternate field in message

    Usage:
        raise AlternateFieldError("error message")
    """


class MissingSignatureError(ValidationError):
    """
    Error At least One but Missing Enough Signatures for Threshold
    Usage:
        raise MissingSignatureError("error message")
    """


class MissingDestinationError(ValidationError):
    """
    Destination field ("i") mising from exn message
    Usage:
        raise MissingDestinationError("error message")
    """


class MissingWitnessSignatureError(ValidationError):
    """
    Error Missing Enough Witness Signatures for Threshold
    Usage:
        raise MissingWitnessSignatureError("error message")
    """


class MissingDelegationError(ValidationError):
    """
    Error Missing Event with Delegation source attachments
    Usage:
        raise MissingDelegationError("error message")
    """


class OutOfOrderError(ValidationError):
    """
    Error prior event missing from log so can't verify sigs on this event
    Usage:
        raise OutOfOrderError("error message")
    """


class LikelyDuplicitousError(ValidationError):
    """
    Error event is likely duplicitous
    Usage:
        raise LikelyDuplicitousError("error message")
    """


class UnverifiedWitnessReceiptError(ValidationError):
    """
    Error witness receipt is unverfied  event not yet in database
    Usage:
        raise UnverifiedWitnessReceiptError("error message")
    """


class UnverifiedReceiptError(ValidationError):
    """
    Error receipt is unverfied because event not yet in database
    Usage:
        raise UnverifiedReceiptError("error message")
    """


class UnverifiedTransferableReceiptError(ValidationError):
    """
    Error reciept from transferable identifier (validator) is unverfied
    Usage:
        raise UnverifiedTransferableReceiptError("error message")
    """


class DerivationError(ValidationError):
    """
    Derivation related errors
    Usage:
        raise DerivationError("error message")
    """


class UnverifiedReplyError(ValidationError):
    """
    Error Reply message not verified usually missing sigs
    Usage:
        raise UnverifiedReplyError("error message")
    """


class EmptyListError(ValidationError):
    """
    Error Required non empty list is empty
    Usage:
        raise EmptyListError("error message")
    """


class MissingAnchorError(ValidationError):
    """
    Error TEL event missing anchor to validating KEL event
    Usage:
        raise MissingAnchorError("error message")
    """


class MissingRegistryError(ValidationError):
    """
    Error registry is missing from the Tevers
    Usage:
        raise MissingRegistryError("error message")
    """


class MissingIssuerError(ValidationError):
    """
    Error issuer is missing from the Tevers
    Usage:
        raise MissingIssuerError("error message")
    """


class InvalidCredentialStateError(ValidationError):
    """
    Error in state of credential, either has not been issued or has been revoked
    Usage:
        raise InvalidCredentialStateError("error message")
    """


class UnverifiedProofError(ValidationError):
    """
    Error signature from credential CESR proof is unverfied
    Usage:
        raise UnverifiedProofError("error message")
    """


class OutOfOrderKeyStateError(ValidationError):
    """
    Error referenced event missing from log so can't verify this key state event
    Usage:
        raise OutOfOrderKeyStateError("error message")
    """


class OutOfOrderTxnStateError(ValidationError):
    """
    Error referenced event missing from log so can't verify this txn state event
    Usage:
        raise OutOfOrderTxnStateError("error message")
    """


class MisfitEventSourceError(ValidationError):
    """
    Error referenced event missing from log so can't verify this txn state event
    Usage:
        raise MisfitEventSourceError("error message")
    """


class MissingDelegableApprovalError(ValidationError):
    """
    Error referenced event missing from log so can't verify this txn state event
    Usage:
        raise MissingDelegableApprovalError("error message")
    """


class MisdigestError(ValidationError):
    """
    Error event's prior event digest does not match the digest of the event it
    claims to follow, so the backward hash chain is broken at this event.

    Distinct from OutOfOrderError, where the prior event is merely absent and
    may still arrive: a mismatched prior digest is decided against events
    already in hand, so the event is not escrowed to await a predecessor.
    On a KEL this is not permanent, because a superseding recovery rotation
    can replace the accepted prior event, after which a redelivered event
    chained to that rotation may be accepted.

    Raised before signatures are verified, so it says nothing about who
    produced the event.

    Usage:
        raise MisdigestError("error message")
    """


class MissequenceError(ValidationError):
    """
    Error registry (TEL) event's sequence number breaks the strict chain rule:
    a rip whose n is not 0, or an update whose n is not exactly prior + 1.
    A gapped chain is decided malformed on the evidence in hand, so it is a
    permanent refusal, never an escrow candidate.

    Usage:
        raise MissequenceError("error message")
    """


class MisregistryError(ValidationError):
    """
    Error registry (TEL) update event's registry SAID, rd field, does not
    match the SAID of the registry inception (rip) event it is presented
    with, so the update belongs to some other registry. Permanent refusal.

    Usage:
        raise MisregistryError("error message")
    """


class MisanchorError(ValidationError):
    """
    Error registry (TEL) event's anchoring seal was found, but in a KEL whose
    controller AID is not the registry's issuer. A seal in a stranger's KEL
    is merely a nonrepudiable endorsement, not a duplicity-evident commitment
    by the issuer. Permanent refusal, distinct from MissingAnchorError where
    no seal has been found anywhere and one may yet arrive.

    Usage:
        raise MisanchorError("error message")
    """


class RootSealError(ValidationError):
    """
    Error the KEL event claimed to anchor a registry (TEL) event carries seal
    digest(s) that match no event in the presented TEL: an aggregate seal in
    the style of a Merkle/SMT root over many transaction events. Verifying
    such an anchor requires an inclusion proof, which is not supported, so
    this is its own named refusal, distinct from an anchor that is merely
    missing (MissingAnchorError).

    Usage:
        raise RootSealError("error message")
    """


class MisbindingError(ValidationError):
    """
    Error the binding equalities between a presented ACDC and its registry
    (TEL) evidence fail: the registry state's transaction ACDC SAID (td) does
    not equal the ACDC's SAID, or the ACDC's registry SAID (rd) does not
    equal the registry inception (rip) event's SAID. Each artifact may verify
    alone; the substitution lives in the binding between them. Permanent
    refusal.

    Usage:
        raise MisbindingError("error message")
    """


class DuplicitousRegistryError(ValidationError):
    """
    Error registry (TEL) duplicity: two distinct registry events at the same
    sequence number both chain-verify and are both anchored in the issuer's
    KEL. No ordering of the evidence may hide this. Permanent refusal.

    Usage:
        raise DuplicitousRegistryError("error message")
    """


class UnverifiedBlindError(ValidationError):
    """
    Error a disclosed blinded state attribute block does not reproduce the
    BLID (blinded state SAID) anchored by the blindable update (bup) event it
    is disclosed against, so the disclosure proves nothing about the
    registry's state.

    Usage:
        raise UnverifiedBlindError("error message")
    """


# Stream Parsing and Extraction Errors
class ExtractionError(KeriError):
    """
    Base class for errors related to extracting messages and attachments
    from message streams. Rasised in stream processing when extracted data
    does not meet expectations.
    """


class ShortageError(ExtractionError):
    """
    Not Enough bytes in buffer for complete message or material
    Usage:
        raise ShortageError("error message")
    """


class ColdStartError(ExtractionError):
    """
    Bad tritet in first byte of cold start of incoming message stream

    Usage:
        raise ColdStartError("error message")
    """


class SizedGroupError(ExtractionError):
    """
    Error while extracted within sized group. Assumes sized group already
    deleted from stream before raise

    Usage:
        raise SizedGroupError("error message")
    """


class TopLevelStreamError(ExtractionError):
    """
    Error while extracting top level of stream

    Usage:
        raise TopLevelStreamError("error message")
    """


class VersionError(ExtractionError):
    """
    Bad or Unsupported Version

    Usage:
        raise VersionError("error message")
    """


class ProtocolError(ExtractionError):
    """
    Bad or Unsupported Protocol type

    Usage:
        raise ProtocolError("error message")
    """


class KindError(ExtractionError):
    """
    Bad or Unsupported Serialization Kind

    Usage:
        raise KindError("error message")
    """


class IlkError(ExtractionError):
    """
    Bad or Unsupported Message Type (Ilk)

    Usage:
        raise IlkError("error message")
    """


class ConversionError(ExtractionError):
    """
    Problem with Base64 to Binary conversion

    Usage:
        raise ConversionError("error message")

    """


class DeserializeError(ExtractionError):
    """
    Error deserializing message
    Usage:
        raise DeserializeError("error message")
    """


class FieldError(DeserializeError):
    """
    Deserialized field error
    Usage:
        raise FieldError("error message")

    """


class ElementError(DeserializeError):
    """
    Deserialized element error
    Usage:
        raise ElementError("error message")
    """


class DerivationCodeError(ExtractionError):
    """
    Derivation Code crypto material conversion errors
    Usage:
        raise DerivationCodeError("error message")
    """


class UnexpectedCodeError(DerivationCodeError):
    """
    Unexpected or unknown or unsupported derivation code during extraction
    Usage:
        raise UnexpectedCodeError("error message")
    """


class UnexpectedCountCodeError(DerivationCodeError):
    """
    Encountered count code start char "-" unexpectantly
    Usage:
        raise DerivationCodeError("error message")
    """


class UnexpectedOpCodeError(DerivationCodeError):
    """
    Encountered opcode code start char "_" unexpectantly
    Usage:
        raise DerivationCodeError("error message")
    """


# Other errors
class ExchangeError(KeriError):
    """
    Error handling an `exn` message
    Usage:
        raise ExchangeError("error message")
    """


class InvalidEventTypeError(KeriError):
    """
    Error trying to process an unexpected event type
    Usage:
        raise InvalidEventTypeError("error message")
    """


class MissingAidError(KeriError):
    """
    Error trying to process a group identifier without having all the other group members
    Usage:
        raise MissingAidError("error message")
    """


class InvalidGroupError(KeriError):
    """
    Error trying to process a group identifier for an identifier that is not a participant in the group
    Usage:
        raise InvalidGroupError("error message")
    """


class GroupFormationError(KeriError):
    """
    Error trying to form a group rotation event
    Usage:
        raise GroupFormationError("error message")
    """


class MissingChainError(KeriError):
    """
    Error chain from AC/DC credential is not verified.

    Usage:
        raise MissingChainError("error message")
    """


class RevokedChainError(KeriError):
    """
    Error chain from AC/DC credential is not verified.

    Usage:
        raise RevokedChainError("error message")
    """


class EdgeRefusalError(ValidationError):
    """
    Error an ACDC edge's operator constraint is not satisfied, decided against
    evidence already in hand: the far node is untargeted where the operator
    requires a target, or the AIDs the operator compares do not match. Both
    sides of the comparison are fixed in SADs the Validator is holding, so no
    later arrival changes the answer.

    Distinct from MissingChainError, where the far node or its registry state is
    merely absent and may still arrive, and which therefore escrows. A refusal
    must not escrow: it would promise a retry that cannot succeed.

    Usage:
        raise EdgeRefusalError("error message")
    """


class UnsupportedOperatorError(ValidationError):
    """
    Error an ACDC edge or edge-group Operator is recognized but this
    implementation cannot evaluate it, so the edge's validity is unknown rather
    than false. Permanent for this Validator, since retrying the same evidence
    against the same code cannot help.

    Deliberately not a subclass of EdgeRefusalError. A reduction over member
    verdicts may not treat "cannot evaluate" as "does not hold": under a
    non-monotone Operator such as NAND or NOR, or under a unary NOT, that
    collapse inverts into acceptance, and the enclosing ACDC would be accepted
    precisely because one of its members could not be checked.

    Usage:
        raise UnsupportedOperatorError("error message")
    """


class MissingSchemaError(KeriError):
    """
    Error loading AC/DC credential schema from cache.

    Usage:
        raise MissingSchemaError("error message")
    """


class FailedSchemaValidationError(KeriError):
    """
    Error from AC/DC credential is not valid against its schema.

    Usage:
        raise FailedSchemaValidationError("error message")
    """


class UntrustedKeyStateSource(KeriError):
    """
    Error untrusted source of key state, not aid, aid's witness or our watcher
    Usage:
        raise UntrustedKeyStateSource("error message")
    """


class QueryNotFoundError(KeriError):
    """
    Error results for a qry message are not yet available
    Usage:
        raise QueryNotFoundError("error message")
    """


class KramError(KeriError):
    """
    Base class for KRAM (KERI Request Authentication Method) errors.

    Usage:
        raise KramError("error message")
    """

class KramConfigurationError(KramError):
    """
    Error when the configuration of KRAM is invalid
    Usage:
        raise KramConfigurationError("error message")
    """

class MissingAuthAttachmentError(KramError):
    """
    Error when a message lacks any authentication attachment (no seal
    reference and no signatures). The message cannot be processed by
    KRAM and must be dropped.

    Usage:
        raise MissingAuthAttachmentError("error message")
    """


class MissingSenderKeyStateError(KramError):
    """
    Error when the sender's KEL or required establishment event is not
    available to determine key state for authentication. Per KRAM spec,
    the message must be dropped (not escrowed) and a cue generated to
    retrieve the sender's KEL.

    Usage:
        raise MissingSenderKeyStateError("error message")
    """
