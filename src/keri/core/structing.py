# -*- coding: utf-8 -*-
"""
keri.core.structing module

Creates fixed field data structures
"""
from typing import NamedTuple
from collections import namedtuple
from collections.abc import Mapping
from dataclasses import dataclass, astuple

from ..kering import (Colds, ValidationError, InvalidCodeError,
                      InvalidValueError, EmptyMaterialError)
from ..help import helping

from .coring import (IceMapDom, Matter, Diger, DigDex, Prefixer, Number, Verser,
                     Labeler, Noncer, NonceDex, Texter, Dater, Tagger, Truther)
from .counting import Codens, Counter
from .signing import Tiers, Salter

"""Blindage Doc String
Blindage types used for the blinded transaction state 'ts' field bound to
registry events via the blindable attribute block, bound blinded attribute block,
or other blindable blocks whose said is referenced in the blid 'b' field of a
registry 'bup' event.

Values must strings using only Base64 characters

empty= '' is for empty vaccuous or placeholder state
issued = 'issued' is for the issued state
revoked = 'revoked' is for the revoked state
transferred = 'transferred' is for the transferred state
created = 'created' is for the created state
updated = 'updated' is for the updated state

"""
Blindage = namedtuple("Blindage", "empty issued revoked transferred created updated yea nay")
BTStates = Blindage(empty="", issued="issued", revoked='revoked', transferred='transferred',
                    created='created', updated='updated', yea='yea', nay='nay')


"""Sealage Doc String
SealKind types used for the proto field in Verser Versionage.
Values must be four Base64 characters. SealKind seals use CESR count code TypedSeals

Sparse Merkle tree root hash types as derived from the SMT algorithm
sit= 'SIT_' is for the sit Saided Info Tree library
kjf= 'KJF_' is for the sparse-kerkle-tree library impl of the JellyFish algorithm
"""
Sealage = namedtuple("Sealage", "sit kjf")
SealKinds = Sealage(sit="SIT_", kjf="KJF_")


"""Seal Doc String
Anchoring seal namedtuple types
The following Seal namedtuples use the ._asdict() method to convert to dict
when using in events. For example,
To convert seal namedtuple to dict use namedtuple._asdict() such as,
seal == SealEvent(i="abc",s="1",d="efg")
sealdict =seal._asdict()
To invert, convert dict to namedtuple use ** unpacking as in
seal = SealDigest(**sealdict)
To check if dict of seal matches fields of associted namedtuple use ._fields,
tuple(sealdict) == SealEvent._fields
"""

"""SealDigest Doc String
Digest Seal: uniple (d,)
d = digest qb64 of data  (usually SAID)
use DigestSealSingles as count code for CESR native
"""
SealDigest = namedtuple("SealDigest", 'd')

"""SealRoot DocString
Root Seal: uniple (rd,)
rd = Merkle tree root digest qb64 digest of anchored (sealed) data in Merkle tree
use MerkleRootSealSingles as count code for CESR native
"""
SealRoot = namedtuple("SealRoot", 'rd')

"""SealEvent Doc String
Event Seal: triple (i, s, d)
i = pre is qb64 of identifier prefix of KEL for event,
s = sn of event as lowercase hex string snh no leading zeros,
d = SAID digest qb64 of key event
use SealSourceTriples as count code for CESR native
"""
SealEvent = namedtuple("SealEvent", 'i s d')

"""SealSource Doc String
Source Seal: duple (s, d)  for Issuance, Delegation, or Transaction Event
where the AID pre of the issuer is implied by the context wherein the seal appears.
s = sn of event as lowercase hex string snh  no leading zeros,
d = SAID digest qb64 of event (issuance, delegation, or transaction)
the pre is provided in the 'i' field  qb64 of identifier prefix of KEL
use SealSourceCouples as count code for CESR native
"""
SealSource = namedtuple("SealSource", 's d')

"""SealLast Doc String
Last Establishment Event Seal: uniple (i,)
i = pre is qb64 of identifier prefix of KEL from which to get last est, event
used to indicate to get the latest keys available from KEL for 'i'
use SealSourceLastSingles as count code for CESR native
"""
SealLast = namedtuple("SealLast", 'i')

"""SealBack Doc String
Backer Seal: couple (bi, d)
bi = pre qb64 backer nontrans identifier prefix
d = digest qb64 of backer metadata anchored to event usually SAID of data (Diger)
use BackerRegistrarSealCouples as count code for CESR native
"""
SealBack = namedtuple("SealBack", 'bi d')

"""SealKind Doc String
Kind Digest Seal for typed versioned digests : duple (t, d)
t = type of digest as (Verser)moo
d = digest or nonce using custom derivation given by type field (Noncer)
use TypedDigestSealCouples count code for CESR Native
"""
SealKind = namedtuple("SealKind", 't d')

"""SealNonce Doc String
Nonce Seal: uniple (d,)
nd = nonce or digest qb64 as data
use NonceSealSingles as count code for CESR native
"""
SealNonce = namedtuple("SealNonce", 'nd')

# Following are only used in database but not as seals or attachments

"""StateEstEvent Doc String
State Establishment Event (latest current) : quadruple (s, d, br, ba)
s = sn of latest est event as lowercase hex string  no leading zeros,
d = SAID digest qb64  of latest establishment event
br = backer (witness) remove list (cuts) from latest est event
ba = backer (witness) add list (adds) from latest est event
"""
StateEstEvent = namedtuple("StateEstEvent", 's d br ba')

"""StateEvent Doc String
State Event   currently not used should this be depricated?
State Event (latest current) : triple (s, t, d)
s = sn of latest event as lowercase hex string  no leading zeros,
t = message type of latest event (ilk)
d = SAID digest qb64 of latest event
"""
StateEvent = namedtuple("StateEvent", 's t d')


# Following are attachments and may be used in a database but are not anchoring seals

"""FirstSeen Doc String
First seen event couple of fn and datetime
f = fn first seen number of event as lowercase hex string snh no leading zeros, (Number)
dt = date time stamp str of RFC-3339 profile of ISO-8601 (Dater)
use FirstSeenReplayCouples count code for CESR native
"""
FirstSeen = namedtuple("FirstSeen", 'f, dt')

"""TransSigs Doc String
Transferable Signatures
i = AID pre qb64 of signer (Prefixer)
n = sn of signing est event as lowercase hex string snh no leading zeros, (Number)
d = SAID digest qb64 of signing est event (Diger)
iss = signer indexed signatures qb64 list[Siger]
use TransIdxSigGroups count code for CESR native
"""
TransSigs = namedtuple("TransSigs", 'i, n, d, iss')

"""TransLastSigs Doc String
Transferable Last Signatures
i = AID pre qb64 of signer (Prefixer)
iss = signer indexed signatures qb64 list[Siger]
use TransLastIdxSigGroups count code for CESR native
"""
TransLastSigs = namedtuple("TransLastSigs", 'i, iss')



""" Other namedtuple (struct) classes to ser/des with Structor
Structor does ser/des with its .qb64 and .qb2 properties and qb64 and qb2 init
parameters given clan and cast. Where the ser/des is a concatenation of its
data fields .qb64 and .qb2 properties respectively.

These namedtuple (struct) ser/des to from database (in memory or on disk) using
only ser/des and a provided cast based on a provided Clan as class name, class
object reference or class instance.
"""

"""Nodage Doc String
A Nodage instance holds the per node fields where values use the appropriate
encoding depending on context.
For computation each field value is a Matter instance that enables convenient
access to the corresponding raw value of each instance.
For compact in memory storage each field value is serialized as the corresponding
.qb2 value of each instance.
For archival (disk) storage the field values are serialized as the corresponding
.qb64 value of each instance

Nodage fields:
    span is Number instance encoding 2 byte int of number of MSbits in node limb
        min 0 for root to max of 255 = MaxSpan-1
    limb is Noncer instance encoding the 256 bits of which the MS (big endian)
        span bits provide the child forks to node. Depth == limb span MSbits
    left is Noncer instance of left child's Saidage:
        node or leaf or empty (only root node children can be empty)
    right is Noncer instance of right child's Saidage:
        node or leaf or empty (only root node children can be empty)
"""
Nodage = namedtuple("Nodage", "span limb left right")

"""Leafage Doc String
A Leafage instance holds the per leaf fields where values use the appropriate
encoding depending on context.
For computation each field value is a Matter instance that enables convenient
access to the corresponding raw value of each instance.
For compact in memory storage each field value is serialized as the corresponding
.qb2 value of each instance.
For archival (disk) storage the field values are serialized as the corresponding
.qb64 value of each instance

Leafage Fields:
    span is Number instance encoding 2 byte int of number of MSbits in leaf limb
             always 256 == MaxSpan
    limb is Noncer instance encoding the 256 bits (big endian) of potential
        child forks to leaf. All 256 bits are meaningful but for any leaf attached
        to a given node only the MS node span+1 are used to address that leaf
        The limb digest is computed on leaf infos said which said is bound to
        actual leaf info. The info said algo may differ from the tree wide algo
        used to compute node and leaf saids.
"""
Leafage = namedtuple("Leafage", "span limb")

"""HierLeafage Doc String
A HierLeafage instance holds the per leaf fields for hierarchical SIT trees
where values use the appropriate encoding depending on context.
For computation each field value is a Matter instance that enables convenient
access to the corresponding raw value of each instance.
For compact in memory storage each field value is serialized as the corresponding
.qb2 value of each instance.
For archival (disk) storage the field values are serialized as the corresponding
.qb64 value of each instance

HierLeafage Fields:
    span is Number instance encoding 2 byte int of number of MSbits in leaf limb
             always 256 == MaxSpan
    limb is Noncer instance encoding the 256 bits (big endian) of potential
        child forks to leaf. All 256 bits are meaningful but for any leaf attached
        to a given node only the MS node span+1 are used to address that leaf
        The limb digest is computed on leaf infos said which said is bound to
        actual leaf info. The info said algo may differ from the tree wide algo
        used to compute node and leaf saids.
    stem is Noncer instance ecoding the said of root node of the hierarchically
        subordinate SIT stree attached at this leaf


"""
HierLeafage = namedtuple("HierLeafage", "span limb stem")

# Following are saided namedtuples (with one or more saidive fields)

"""BlindState Doc String
Blinded State quadruple for Blindable State Update Event 'bup' for Transaction
Event Registry
d = SAID digest qb64 of blindable state (Noncer)
u = UUID blind as deterministically derived from update sn and salty nonce (Noncer)
td = SAID of ACDC top-level 'd' field value (Noncer)
ts = state as string text (Labeler)
use BlindedStateQuadruples count code for CESR native
"""
BlindState = namedtuple("BlindState", 'd u td ts')

"""BoundState Doc String
Bound Blinded State sextuple for Blindable State Update Event 'bup' for Transaction
Event Registry. Binds the key state of the issue to the state update. This
effectively cross anchors the issuees key state to the issuers key state at
the time of the state update so that downstream issuances by issuee can be
verified against the delegated entitlements (authorizations) from issuer
d = SAID digest qb64 of blindable state (Noncer)
u = UUID blind as deterministically derived from update sn and salty nonce (Noncer)
td = SAID of ACDC top-level 'd' field value (Noncer)
ts = state as string text (Labeler)
bn = bound issuee key event hex sequence number bnh at time of state update
bd = bound issuee key event SAID at time of state update
use BoundStateSextuples count code for CESR native
"""
BoundState = namedtuple("BoundState", 'd u td ts bn bd')

"""TypeMedia Doc String
Typed and Blinded Media quadruple for IANA media-type media in attachment
d = SAID digest qb64 of blindable media  (Noncer)
u = UUID blind as salty nonce (Noncer)
mt = IANA media type text string (Labeler)
mv = media value as Text (Texter)
use TypedMediaQuadruples count code for CESR native
"""
TypeMedia = namedtuple("TypeMedia", 'd u mt mv')

# example provided as a pattern a namedtuple class cannot be subclassed
class SaidedTupleBase(namedtuple("SaidedTupleBase", "")):  # no fields
    """SaidedTupleBase is an example of how to create namedtuple subclasses
    with class fields and instance propretis that all instances share.
    In this case the class fields (and associated properties) indicate
    saidive-ness and saidive field labels and codes for said computation so that
    given such a  subclass a ser/des processor can calculate the said of the
    tuple instance without needing an external lookup table to figure it out.

    For example, overriding the class field .Saids allows using the field label
    'saids" instead of 'd' for the saidive field.

    Using a namedtuple subclass with these class fields and properties avoids
    the need for a custom python subclasses of Structor to assign custom
    saidive, saids, and/or dummy values in order to customize said computation.
    Instead a custom namedtuple subclass with these class fields is sufficient.

    Each namedtuple subclass much redefine the class fields and properties not
    inherit them from SaidedTupleBase

    Class Fields::
        Saidive (bool): True means compute saidive fields given by Saids
                        False do not compute. Default is True
        Saids (dict): labels are field names and values are digest codes used
                       to compute SAIDs in saidive fields
        Dummy (str):  Dummy character used to compute SAIDs

    Properties:
        _saidive (bool): gets value of .Saidive
        _saids (dict): gets copy of value of .Saids
        _dummy (str): get value of .Dummy
    """
    __slots__ = ()  # not per instance dict
    Saidive = True  # class field compute SAIDs for saidive fields from Saids
    Saids = dict(d=DigDex.Blake3_256)  # class field saidive fields/codes
    Dummy = "#"  # class field dummy character to compute SAIDs

    @property
    def _saidive(self):
        """Gets value of class field .Saidive"""
        return self.Saidive

    @property
    def _saids(self):
        """Gets copy of value of class field .Saids"""
        return dict(self.Saids)

    @property
    def _dummy(self):
        """Gets value of class field .Dummy"""
        return self.Dummy


"""Tabage Doc String
Tabage provides tab values for TABS (TypedAttributeBlocks) or tabbed structs
using CESR TypedStucts group counters when serialized as attachments.
A TABs first field is named 'tab' and has a Matter tag (Tagger) instance value
which tag value determines the remaining fields in the struct.  A field label
'tab' indicates a field whose Tagger instance tag value denotes the type of TAB.
Needed to ser/des groups using codes:
TypedStucts '-d'  and  BigTypedStucts: str = '--d'

Tabs (tab names and tab (tag) values denoting each TAB):
node = 'nod' means FullNode for SIT algorithm full node  (all fields for said)
leaf = 'lea' means FullLeaf for SIT algorithm full leaf (all fields for said)
hleaf = 'hfl' means HierFullLeaf for SIT algorithm full leaf (all fields for said)
proof = 'prf' means Proofage for SIT algorithm proof header
tree = 'tre' means Treeage for SIT algorithm tree header
pnode = 'pnd' means PartNode for SIT algorithm part node (per node fields)
pleaf = 'plf' means PartLeaf for SIT algorithm part leaf (per leaf fields)
hpleaf = 'hpl' means HierPartLeaf for SIT algorithm hier part leaf (per leaf fields)
info = 'ifo'  means Inforage for SIT algorithm info said bound to leaf limb
age = 'age' means BlindAge for blindable leaves in proof-of-age SIT
"""
Tabage = namedtuple("Tabage", "node leaf hleaf proof tree pnode pleaf hpleaf info age")
Tabs = Tabage(node='nod', leaf="lea", hleaf= "hfl", proof="prf", tree="tre",
              pnode='pnd', pleaf='plf', hpleaf='hpl', info='ifo', age='age')


"""Tabbed Structs (TypedAttributeBlocks) Doc String
These have an entry in Tabs so that deserializer of group code can lookup
the field  structure TabToClans. Also see above about Saidive Structs saids field
"""

class FullNode(namedtuple("FullNode", "tab tuid said span limb left right")):
    """FullNode is a namedtuple subclass for SIT nodes but with additional
    class fields and properties. It provides a full set of fields for a SIT node,
    (per part type, per tree, and per node). It also provides class fields
    used to compute the node's SAID. Instance field values are Matter instances.
    The 'said' field is computed using the .qb64 property of each instance

    Per part type fields: tab
    Per tree fields: tuid
    Per node fields: said, span, limb, left, right

   Class Fields::
        Saidive (bool): True means compute said usind said fields given by Saids
        Saids (dict):  labels are said field labels, values are digest codes used
                       to compute saided fields. Overrides base class here.
        Dummy (str): char used to calculate SAIDs

    Properties::
        _saidive (bool): gets value of .Saidive
        _saids (dict): gets copy of value of .Saids
        _dummy (str): get value of .Dummy

    Fields::
        tab (Tagger): Tabs.node value for node TAB tab tag
        tuid (Noncer): instance encoding the Tree Unique IDentifier.
            This default is a CESR encoded crypto strength 16 byte (128 bit) value.
            Because it is CESR encoded other namespacing information can be included
            in a bigger tuid value as long as it includes at least 128 bits of entropy
        said (Noncer): instance digesting FullNode content using SAID protocol
            said filled with dummy values for digest then replaced with computed SAID
            saided data = tab+tuid+saiddummy+span+limb+left+right
        span (Number): instance encoding 2 byte int of number of MSbits in node limb
                       min 0 for root to max of 255 = MaxSpan-1
        limb (Noncer): instance encoding of up to 256 bits with limb span MSbits
        left (Noncer): instance encoding said of left child (node, leaf or empty)
        right (Noncer): instance encoding said of right child (node, leaf or empty)

    Equivalent but without class fields and properties of:
    FullNode = namedtuple("FullNode", "tab tuid said span limb left right")
    """

    __slots__ = ()  # not per instance dict
    Saidive = True  # class field compute SAIDs for saidive fields from Saids
    Saids = dict(said=DigDex.Blake3_256)  # class field saidive fields/codes
    Dummy = "#"  # class field dummy character to compute SAIDs

    @property
    def _saidive(self):
        """Gets value of class field .Saidive"""
        return self.Saidive

    @property
    def _saids(self):
        """Gets copy of value of class field .Saids"""
        return dict(self.Saids)

    @property
    def _dummy(self):
        """Gets value of class field .Dummy"""
        return self.Dummy


class FullLeaf(namedtuple("FullLeaf", "tab tuid said span limb")):
    """FullLeaf is a namedtuple subclass for SIT leaves but with additional
    class fields and properties. It provides a full set of fields for a SIT leaf,
    (per part type, per tree, and per leaf). It also provides class fields
    used to compute the node's SAID. Instance field values are Matter instances.
    The 'said' field is computed using the .qb64 property of each instance

    Per part type fields: tab
    Per tree fields: tuid
    Per leaf fields: said, span, limb

   Class Fields::
        Saidive (bool): True means compute said usind said fields given by Saids
        Saids (dict):  labels are said field labels, values are digest codes used
                       to compute saided fields. Overrides base class here.
        Dummy (str): char used to calculate SAIDs

    Properties::
        _saidive (bool): gets value of .Saidive
        _saids (dict): gets copy of value of .Saids
        _dummy (str): get value of .Dummy

    Fields::
        tab (Tagger): Tabs.leaf value for leaf tab tag
        tuid (Noncer): instance encoding the Tree Unique IDentifier.
            This default is a CESR encoded crypto strength 16 byte (128 bit) value.
            Because it is CESR encoded other namespacing information can be included
            in a bigger tuid value as long as it includes at least 128 bits of entropy
        said (Noncer): instance digesting FullLeaf content using SAID protocol
            said filled with dummy values for digest then replaced with computed SAID
            saided data = tab+tuid+saiddummy+span+limb
        span (Number): instance encoding 2 byte int of number of MSbits in leaf limb
            always 256 == MaxSpan
        limb (Noncer): instance encoding of 256 bit branch path to leaf with MSbits
            always 256 == MaxSpan
            limb calculated on leaf info said using tree specific digest code so
            limb inhabits same hash space as all other parts of tree.
            Leaf info said may use different digest algo from tree wide digest algo.
            Because limb makes secure committment to leaf info there is no security
            need to store leaf info said per leaf. It may be stored in separate
            field map indexed by limb for convenience.

    Equivalent but without class fields and properties of:
    FullLeaf = namedtuple("FullLeaf", "tab tuid said span limb")
    """

    __slots__ = ()  # not per instance dict
    Saidive = True  # class field compute SAIDs for saidive fields from Saids
    Saids = dict(said=DigDex.Blake3_256)  # class field saidive fields/codes
    Dummy = "#"  # class field dummy character to compute SAIDs

    @property
    def _saidive(self):
        """Gets value of class field .Saidive"""
        return self.Saidive

    @property
    def _saids(self):
        """Gets copy of value of class field .Saids"""
        return dict(self.Saids)

    @property
    def _dummy(self):
        """Gets value of class field .Dummy"""
        return self.Dummy


class HierFullLeaf(namedtuple("HierFullLeaf", "tab tuid said span limb stem")):
    """HierFullLeaf is a namedtuple subclass for hierarchical SIT leaves but
    with additional class fields and properties. It provides a full set of fields
    for a hierarchical SIT leaf, (per part type, per tree, and per leaf).
    It also provides class fields used to compute the node's SAID.
    Instance field values are Matter instances.
    The 'said' field is computed using the .qb64 property of each instance

    Per part type fields: tab
    Per tree fields: tuid
    Per leaf fields: said, span, limb, stem

   Class Fields::
        Saidive (bool): True means compute said usind said fields given by Saids
        Saids (dict):  labels are said field labels, values are digest codes used
                       to compute saided fields. Overrides base class here.
        Dummy (str): char used to calculate SAIDs

    Properties::
        _saidive (bool): gets value of .Saidive
        _saids (dict): gets copy of value of .Saids
        _dummy (str): get value of .Dummy

    Fields::
        tab (Tagger): Tabs.leaf value for leaf tab tag
        tuid (Noncer): instance encoding the Tree Unique IDentifier.
            This default is a CESR encoded crypto strength 16 byte (128 bit) value.
            Because it is CESR encoded other namespacing information can be included
            in a bigger tuid value as long as it includes at least 128 bits of entropy
        said (Noncer): instance digesting HierFullLeaf content using SAID protocol
            said filled with dummy values for digest then replaced with computed SAID
            saided data = tab+tuid+saiddummy+span+limb+stem
        span (Number): instance encoding 2 byte int of number of MSbits in leaf limb
            always 256 == MaxSpan
        limb (Noncer): instance encoding of 256 bit branch path to leaf with MSbits
            always 256 == MaxSpan
            limb calculated on leaf info said using tree specific digest code so
            limb inhabits same hash space as all other parts of tree.
            Leaf info said may use different digest algo from tree wide digest algo.
            Because limb makes secure committment to leaf info there is no security
            need to store leaf info said per leaf. It may be stored in separate
            field map indexed by limb for convenience.
        stem (Noncer): instance encoding said of stem, root said of hier sub tree

    Equivalent but without class fields and properties of:
    HierFullLeaf = namedtuple("HierFullLeaf", "tab tuid said span limb stem")
    """

    __slots__ = ()  # not per instance dict
    Saidive = True  # class field compute SAIDs for saidive fields from Saids
    Saids = dict(said=DigDex.Blake3_256)  # class field saidive fields/codes
    Dummy = "#"  # class field dummy character to compute SAIDs

    @property
    def _saidive(self):
        """Gets value of class field .Saidive"""
        return self.Saidive

    @property
    def _saids(self):
        """Gets copy of value of class field .Saids"""
        return dict(self.Saids)

    @property
    def _dummy(self):
        """Gets value of class field .Dummy"""
        return self.Dummy


class BlindAge(namedtuple("BlindAge", "tab blid ue date age met")):
    """BindAge is a namedtuple subclass for blindable age threshold for the leaves
    of a proof-of-age SIT. Comes with additional class fields and properties
    to enable saidification in blid field.

    Instance field values are Matter instances.
    The SAID is in the 'blid' field which is computed using the .qb64 property
    of each instance

    Per part type fields: tab
    Per tree fields: tuid
    Per leaf fields: said, span, limb, stem

   Class Fields::
        Saidive (bool): True means compute said usind said fields given by Saids
        Saids (dict):  labels are said field labels, values are digest codes used
                       to compute saided fields. Overrides base class here.
        Dummy (str): char used to calculate SAIDs

    Properties::
        _saidive (bool): gets value of .Saidive
        _saids (dict): gets copy of value of .Saids
        _dummy (str): get value of .Dummy

    Fields::
        tab (Tagger): Tabs.age value for tab tag
        blid (Noncer): instance digesting BlindAge content using SAID protocol
            said filled with dummy values for digest then replaced with computed SAID
            saided data = tab+bliddummy+blind+date+age+met
        ue (Noncer): instance encoding unique entropy blinding factor as
            deterministically derived from high entropy shared secret salty-nonce
            (Noncer) and path based on date and age fields
        date (Dater): instance encoding legal date at which age threshold is
            evaluated wrt the birthdate for proof
        age (Number): instance encoding person age threshold. All thresholds are
            evaluated as >= to age as of the date.
        met (Labeler): instance encoding state of (met) age threshold.
            'yes' means person's true age >= age threshold at date
            'no' means person's true age < age threshold at date
            '' empty string means leaf is placeholder

    Equivalent but without class fields and properties of:
    BlindAge = namedtuple("BlindAge", "tab blid ue date age met")
    """

    __slots__ = ()  # not per instance dict
    Saidive = True  # class field compute SAIDs for saidive fields from Saids
    Saids = dict(blid=DigDex.Blake3_256)  # class field saidive fields/codes
    Dummy = "#"  # class field dummy character to compute SAIDs

    @property
    def _saidive(self):
        """Gets value of class field .Saidive"""
        return self.Saidive

    @property
    def _saids(self):
        """Gets copy of value of class field .Saids"""
        return dict(self.Saids)

    @property
    def _dummy(self):
        """Gets value of class field .Dummy"""
        return self.Dummy


"""Proofage Doc String
A Proofage instance is a tabbed stuct (tab clan) that provides the kind of
SIT Proof, either inclusion or exclusion, for a given SIT with tuid and code.
A serialized structor whose clan is Proofage is the first tabbed struct in a
TypedStructs group that indicates the kind, tuid, and code for a SIT proof
made from the set of nodes and leaves that follow in the remainder of the group.

For computation each field value is a Matter instance that enables convenient
access to the corresponding raw value of each instance.
For compact in memory storage each field value is serialized as the corresponding
.qb2 value of each instance.
For archival (disk) storage the field values are serialized as the corresponding
.qb64 value of each instance

Proofage Fields:
    tab (Tagger): Tabs.kind value for proof tab tag
    tuid (Noncer): instance encoding the Tree Unique IDentifier for SIT.
            This default is a CESR encoded crypto strength 16 byte (128 bit) value.
            Because it is CESR encoded other namespacing information can be included
            in a bigger tuid value as long as it includes at least 128 bits of entropy
    root (Noncer): instance encoding the root said of the tree used for proof
                   the root's CESR digest code provides tree wide digests in SIT
    kind (Truther): instance encoding boolean as:
                    MtrDex.Yes for inclusion or
                    MtrDex.No for exclusion

"""
Proofage = namedtuple("Proofage", "tab tuid root kind")


"""Treeage Doc String
A Treeage instance is a tabbed stuct (tab clan) that provides the root node said
of the SIT tree with tuid and digest code created by the set of leaves that follow.
A serialized structor whose clan is Treeage is the first tabbed struct in a
TypedStructs group that indicates the root said, tuid, and code for a SIT tree
made from the set of leaves that follow in the remainder of the group.

For computation each field value is a Matter instance that enables convenient
access to the corresponding raw value of each instance.
For compact in memory storage each field value is serialized as the corresponding
.qb2 value of each instance.
For archival (disk) storage the field values are serialized as the corresponding
.qb64 value of each instance

Proofage Fields:
    tab (Tagger): Tabs.root value for tree root tab tag
    tuid (Noncer): instance encoding the Tree Unique IDentifier.
            This default is a CESR encoded crypto strength 16 byte (128 bit) value.
            Because it is CESR encoded other namespacing information can be included
            in a bigger tuid value as long as it includes at least 128 bits of entropy
    root (Noncer): instance encoding the root said of the tree used created by
                   set of leaves that follow  (FullLeaf|PartLeaf|Infoage).
                   the root's CESR digest code provides tree wide digests in SIT
"""
Treeage = namedtuple("Treeage", "tab tuid root")


"""PartNode Doc String
A PartNode instance is a tabbed stuct (tab clan) that holds the per node fields
where values use the appropriate encoding depending on context.  This is the
tabbed clan (TypedStruct) version of Nodage.

For computation each field value is a Matter instance that enables convenient
access to the corresponding raw value of each instance.
For compact in memory storage each field value is serialized as the corresponding
.qb2 value of each instance.
For archival (disk) storage the field values are serialized as the corresponding
.qb64 value of each instance

PartNode fields:
    tab (Tagger): Tabs.pnode value for tab tag
    span is Number instance encoding 2 byte int of number of MSbits in node limb
        min 0 for root to max of 255 = MaxSpan-1
    limb is Diger instance encoding the 256 bits of which the MS (big endian)
        span bits provide the child forks to node. Depth == limb span MSbits
    left is Noncer instance of left child's Saidage:
        node or leaf or empty (only root node children can be empty)
    right is Noncer instance of right child's Saidage:
        node or leaf or empty (only root node children can be empty)
"""
PartNode = namedtuple("PartNode", "tab span limb left right")


"""PartLeaf Doc String
A PartLeaf instance is a tabbed stuct (tab clan) that holds the per leaf fields
where values use the appropriate encoding depending on context. This is the
tabbed clan (TypedStruct) version of Leafage.

For computation each field value is a Matter instance that enables convenient
access to the corresponding raw value of each instance.
For compact in memory storage each field value is serialized as the corresponding
.qb2 value of each instance.
For archival (disk) storage the field values are serialized as the corresponding
.qb64 value of each instance

PartLeaf Fields:
    tab (Tagger): Tabs.pleaf value for tab tag
    span is Number instance encoding 2 byte int of number of MSbits in leaf limb
             always 256 == MaxSpan
    limb is Noncer instance encoding the 256 bits (big endian) of potential
        child forks to leaf. All 256 bits are meaningful but for any leaf attached
        to a given node only the MS node span+1 are used to address that leaf
        The limb digest is computed on leaf infos said which said is bound to
        actual leaf info. The info said algo may differ from the tree wide algo
        used to compute node and leaf saids.
"""
PartLeaf = namedtuple("PartLeaf", "tab span limb")

"""HierPartLeaf Doc String
A HierPartLeaf instance is a tabbed stuct (tab clan) that holds the per leaf fields
for hierachical SIT tree leaf where values use the appropriate encoding depending
on context. This is the tabbed clan (TypedStruct) version of HierLeafage.

For computation each field value is a Matter instance that enables convenient
access to the corresponding raw value of each instance.
For compact in memory storage each field value is serialized as the corresponding
.qb2 value of each instance.
For archival (disk) storage the field values are serialized as the corresponding
.qb64 value of each instance

PartLeaf Fields:
    tab (Tagger): Tabs.pleaf value for tab tag
    span is Number instance encoding 2 byte int of number of MSbits in leaf limb
             always 256 == MaxSpan
    limb is Noncer instance encoding the 256 bits (big endian) of potential
        child forks to leaf. All 256 bits are meaningful but for any leaf attached
        to a given node only the MS node span+1 are used to address that leaf
        The limb digest is computed on leaf infos said which said is bound to
        actual leaf info. The info said algo may differ from the tree wide algo
        used to compute node and leaf saids.
    stem (Noncer): instance encoding said of stem, root said of hier sub tree
"""
HierPartLeaf = namedtuple("HierPartLeaf", "tab span limb stem")


"""Infoage Doc String
An Infoage instance is a tabbed stuct (tab clan) that holds the said of the
info for a SIT leaf. The info said is digested using the SIT tree wide digest
to compute the limb of the leaf.
Values use the appropriate encoding depending on context.

For computation each field value is a Matter instance that enables convenient
access to the corresponding raw value of each instance.
For compact in memory storage each field value is serialized as the corresponding
.qb2 value of each instance.
For archival (disk) storage the field values are serialized as the corresponding
.qb64 value of each instance

Infoage Fields:
    tab (Tagger): Tabs.pleaf value for tab tag
    info is Noncer instance encoding the said of the associated information to
                   be bound to the leaf whose limb is the tree wide digest of
                   this info said.
"""
Infoage = namedtuple("Infoage", "tab info")


# Cast conversion: duple (kls, ipn)
# kls = primitive class reference in order to cast as appropriate
#       namedtuple with values as primitive classes
# ipn = primitive __init__ keyword parameter name to use when casting
#        default None. When default then use qb64 or qb64b as appropriate.
Castage = namedtuple('Castage', "kls ipn", defaults=(None, )) # defaults apply rightmost


@dataclass(frozen=True)
class EmptyClanDom(IceMapDom):
    """EmptyClanDom is dataclass of namedtuple empty class references (clans) each
    indexed by its class name.

    Only provide defined classes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    Example: EmptyClanDom[name]
    """

    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

EClanDom = EmptyClanDom()  # create instance


@dataclass(frozen=True)
class EmptyCastDom(IceMapDom):
    """EmptyCastCodex is dataclass of namedtuple instances (empty casts) whose
    field values are Castage instances of named primitive class class references
    for those fields.

    indexed by its namedtuple class name.

    Only provide defined namedtuples casts.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    Example: EmptyCastDom[name]
    """

    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

ECastDom = EmptyCastDom()  # create instance


@dataclass(frozen=True)
class SealClanDom(IceMapDom):
    """SealClanDom is dataclass of namedtuple seal class references (clans) each
    indexed by its class name.

    Only provide defined classes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    Example: SealClanDom[name]
    """
    SealDigest: type[NamedTuple] = SealDigest  # SealDigest class reference (d,)
    SealRoot: type[NamedTuple] = SealRoot  # SealRoot class reference (rd,)
    SealSource: type[NamedTuple] = SealSource  # SealSource class reference couple (s,d)
    SealEvent: type[NamedTuple] = SealEvent  # SealEvent class reference triple (i,s,d)
    SealLast: type[NamedTuple] = SealLast  # SealLast class reference single (i,)
    SealBack: type[NamedTuple] = SealBack  # SealBack class reference (bi, d)
    SealKind: type[NamedTuple] = SealKind  # SealKind class reference (t, d)
    SealNonce: type[NamedTuple] = SealNonce  # SealNonce class reference (nd,)


    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

SClanDom = SealClanDom()  # create instance


@dataclass(frozen=True)
class SealCastDom(IceMapDom):
    """SealCastDom is dataclass of namedtuple instances (seal casts) whose
    field values are Castage instances of named primitive class class references for those fields.

    indexed by its namedtuple class name.

    Only provide defined namedtuples casts.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    Example: SealCastDom[name]
    """
    SealDigest: NamedTuple = SealDigest(d=Castage(Diger))  # SealDigest class reference
    SealRoot: NamedTuple = SealRoot(rd=Castage(Diger))  # SealRoot class reference
    SealSource: NamedTuple = SealSource(s=Castage(Number, 'numh'),
                                      d=Castage(Diger))  # SealSource class reference couple
    SealEvent: NamedTuple = SealEvent(i=Castage(Prefixer),
                                      s=Castage(Number, 'numh'),
                                      d=Castage(Diger))  # SealEvent class reference triple
    SealLast: NamedTuple = SealLast(i=Castage(Prefixer))  # SealLast class reference single
    SealBack: NamedTuple = SealBack(bi=Castage(Prefixer),
                                    d=Castage(Diger))  # SealBack class reference
    SealKind: NamedTuple = SealKind(t=Castage(Verser),
                                    d=Castage(Noncer))  # SealKind class reference
    SealNonce: NamedTuple = SealNonce(nd=Castage(Noncer))  # SealNonce class reference

    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

SCastDom = SealCastDom()  # create instance


@dataclass(frozen=True)
class BlindStateClanDom(IceMapDom):
    """BlindStateClanDom is dataclass of namedtuple blinded state class references
    (clans) each indexed by its class name.

    Only provide defined classes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    Example: BlindStateClanDom[name]
    """
    BlindState: type[NamedTuple] = BlindState  # BlindState class reference (d,u,td,ts)
    BoundState: type[NamedTuple] = BoundState  # BoundState class reference (d,u,td,ts,bn,bd)

    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

BSClanDom = BlindStateClanDom()  # create instance


@dataclass(frozen=True)
class BlindStateCastDom(IceMapDom):
    """BlindStateCastDom is dataclass of namedtuple instances (blind casts) whose
    field values are Castage instances of named primitive class class references
    for those fields.

    indexed by its namedtuple class name.

    Only provide defined namedtuples casts.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    Example: BlindStateCastDom[name]

    Note: the d, and td field values may be empty so instead of Diger users
    Noncer which allows all the Diger codes plus empty
    """
    BlindState: NamedTuple = BlindState(d=Castage(Noncer, 'nonce'),
                                        u=Castage(Noncer, 'nonce'),
                                        td=Castage(Noncer, 'nonce'),
                                        ts=Castage(Labeler, 'text'))  # BlindState instance
    BoundState: NamedTuple = BoundState(d=Castage(Noncer, 'nonce'),
                                        u=Castage(Noncer, 'nonce'),
                                        td=Castage(Noncer, 'nonce'),
                                        ts=Castage(Labeler, 'text'),
                                        bn=Castage(Number, 'numh'),
                                        bd=Castage(Noncer, 'nonce'))  # BoundState instance

    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

BSCastDom = BlindStateCastDom()  # create instance


@dataclass(frozen=True)
class TypeMediaClanDom(IceMapDom):
    """TypeMediaClanDom is dataclass of namedtuple blinded media class references
    (clans) each indexed by its class name.

    Only provide defined classes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    Example: TypeMediaClanDom[name]
    """
    TypeMedia: type[NamedTuple] = TypeMedia  # TypeMedia class reference (d,u,mt,mv)

    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

TMClanDom = TypeMediaClanDom()  # create instance


@dataclass(frozen=True)
class TypeMediaCastDom(IceMapDom):
    """TypeMediaCastDom is dataclass of namedtuple instances (blind casts) whose
    field values are Castage instances of named primitive class class references
    for those fields.

    indexed by its namedtuple class name.

    Only provide defined namedtuples casts.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    Example: TypeMediaCastDom[name]

    Note: the d field value is a SAID but so instead of Diger users Noncer which
    allows all the Diger codes plus empty
    """
    TypeMedia: NamedTuple = TypeMedia(d=Castage(Noncer, 'nonce'),
                                        u=Castage(Noncer, 'nonce'),
                                        mt=Castage(Labeler, 'text'),
                                        mv=Castage(Texter, 'text'))  # TypeMedia instance

    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

TMCastDom = TypeMediaCastDom()  # create instance

@dataclass(frozen=True)
class OtherClanDom(IceMapDom):
    """OtherClanDom is dataclass whose field values are class references for
    namedtuples indexed by the namedtuple class name. The namedtuple
    classes indexed by OtherClanDom do not have special functionality via their
    own subclass of Structor.

    Only provide defined classes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    Example: OtherClanDom[name]
    """
    FirstSeen: type[NamedTuple] = FirstSeen  # FirstSeen class reference (f,dt)
    Nodage: type[NamedTuple] = Nodage  # Nodage class reference (span, limb, left, right)
    Leafage: type[NamedTuple] = Leafage  # Leafage class reference (span, limb)
    HierLeafage: type[NamedTuple] = HierLeafage  # HierLeafage class reference (span, limb, stem)

    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

OClanDom = OtherClanDom()  # create instance


@dataclass(frozen=True)
class OtherCastDom(IceMapDom):
    """OtherCastDom is dataclass whose field values are Castage instances of
    named primitive class references for those fields. The Castage instances
    are indexed by the class name of an associated namedtuple. The namedtuple
    classes indexed by OtherCastDom do not have special functionality via their
    own subclass of Structor.

    Only provide defined namedtuples casts.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    Example: OtherCastDom[name]
    """
    FirstSeen: NamedTuple = FirstSeen(f=Castage(Number, 'numh'),
                                      dt=Castage(Dater, 'dts'))  # FirstSeen instance
    Nodage: NamedTuple = Nodage(span=Castage(Number, 'numh'),
                                limb=Castage(Noncer, 'nonce'),
                                left=Castage(Noncer, 'nonce'),
                                right=Castage(Noncer, 'nonce'))  # Nodage instance
    Leafage: NamedTuple = Leafage(span=Castage(Number, 'numh'),
                                  limb=Castage(Noncer, 'nonce'))  # Leafage instance
    HierLeafage: NamedTuple = HierLeafage(span=Castage(Number, 'numh'),
                                          limb=Castage(Noncer, 'nonce'),
                                          stem=Castage(Noncer, 'nonce'))  # HierLeafage instance

    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

OCastDom = OtherCastDom()  # create instance


@dataclass(frozen=True)
class TabClanDom(IceMapDom):
    """TabClanDom is dataclass whose field values are class references for
    namedtuples whose first field is always 'tab', i.e. tabbed namedtuples.
    TabClanDom fields are indexed by the namedtuple class name. The namedtuple
    classes indexed by TabClanDom may or may not have special functionality via
    their own subclass of Structor but do have special functionality when
    enclosing or extracting as a member of a counted group code.

    Only provide defined classes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    Example: TabClanDom[name]
    """
    FullNode: type[NamedTuple] = FullNode  # FullNode class reference (tab, tuid, said, span, limb, left, right)
    FullLeaf: type[NamedTuple] = FullLeaf  # FullLeaf class reference (tab, tuid, said, span, limb)
    HierFullLeaf: type[NamedTuple] = HierFullLeaf  # FullLeaf class reference (tab, tuid, said, span, limb, stem)
    Proofage: type[NamedTuple] = Proofage  # Proofage class reference (tab, tuid, root, kind)
    Treeage: type[NamedTuple] = Treeage  # Treeage class reference (tab, tuid, root)
    PartNode: type[NamedTuple] = PartNode  # PartNode class reference (tab, span, limb, left, right)
    PartLeaf: type[NamedTuple] = PartLeaf  # PartTree class reference (tab, span, limb)
    HierPartLeaf: type[NamedTuple] = HierPartLeaf  # HierPartTree class reference (tab, span, limb, stem)
    Infoage: type[NamedTuple] = Infoage  # Infoage class reference (tab, info)
    BlindAge: type[NamedTuple] = BlindAge  # BlindAge class reference (tab, blid, ue, date, age, met)

    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

TClanDom = TabClanDom()  # create instance


@dataclass(frozen=True)
class TabCastDom(IceMapDom):
    """TabCastDom is dataclass whose field values are Castage instances of
    named primitive class references for those fields. The Castage instances
    are indexed by the class name of an associated namedtuple whose first field
    is always 'tab', i.e. tabbed namedtuples. The namedtuple classes indexed
    by TabCastDom may or may not have special functionality via their own
    subclass of Structor but do have special functioality when enclosing or
    extracting as a member of a counted group code.

    Only provide defined namedtuples casts.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    Example: TabCastDom[name]
    """
    FullNode: NamedTuple = FullNode(tab=Castage(Tagger, 'tag'),
                                    tuid=Castage(Noncer, 'nonce'),
                                    said=Castage(Noncer, 'nonce'),
                                    span=Castage(Number, 'numh'),
                                    limb=Castage(Noncer, 'nonce'),
                                    left=Castage(Noncer, 'nonce'),
                                    right=Castage(Noncer, 'nonce'))  # FullNode instance
    FullLeaf: NamedTuple = FullLeaf(tab=Castage(Tagger, 'tag'),
                                    tuid=Castage(Noncer, 'nonce'),
                                    said=Castage(Noncer, 'nonce'),
                                    span=Castage(Number, 'numh'),
                                    limb=Castage(Noncer, 'nonce'))  # FullLeaf instance
    HierFullLeaf: NamedTuple = HierFullLeaf(tab=Castage(Tagger, 'tag'),
                                    tuid=Castage(Noncer, 'nonce'),
                                    said=Castage(Noncer, 'nonce'),
                                    span=Castage(Number, 'numh'),
                                    limb=Castage(Noncer, 'nonce'),
                                    stem=Castage(Noncer, 'nonce'))  # HierFullLeaf instance
    Proofage: NamedTuple = Proofage(tab=Castage(Tagger, 'tag'),
                                    tuid=Castage(Noncer, 'nonce'),
                                    root=Castage(Noncer, 'nonce'),
                                    kind=Castage(Truther, 'truth'))  # Proofage instance
    Treeage: NamedTuple = Treeage(tab=Castage(Tagger, 'tag'),
                                  tuid=Castage(Noncer, 'nonce'),
                                  root=Castage(Noncer, 'nonce'))  # Treeage instance
    PartNode: NamedTuple = PartNode(tab=Castage(Tagger, 'tag'),
                                    span=Castage(Number, 'numh'),
                                    limb=Castage(Noncer, 'nonce'),
                                    left=Castage(Noncer, 'nonce'),
                                    right=Castage(Noncer, 'nonce'))  # PartNode instance
    PartLeaf: NamedTuple = PartLeaf(tab=Castage(Tagger, 'tag'),
                                    span=Castage(Number, 'numh'),
                                    limb=Castage(Noncer, 'nonce'))  # PartLeaf instance
    HierPartLeaf: NamedTuple = HierPartLeaf(tab=Castage(Tagger, 'tag'),
                                            span=Castage(Number, 'numh'),
                                            limb=Castage(Noncer, 'nonce'),
                                            stem=Castage(Noncer, 'nonce'))  # HierPartLeaf instance
    Infoage: NamedTuple = Infoage(tab=Castage(Tagger, 'tag'),
                                  info=Castage(Noncer, 'nonce'))  # Infoage instance
    BlindAge: NamedTuple = BlindAge(tab=Castage(Tagger, 'tag'),
                                    blid=Castage(Noncer, 'nonce'),
                                    ue=Castage(Noncer, 'nonce'),
                                    date=Castage(Dater, 'ld'),
                                    age=Castage(Number, 'numh'),
                                    met=Castage(Labeler, 'text'))  # BindAge instance

    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

TCastDom = TabCastDom()  # create instance


# map Tab Clan names to counter code names for ser/dex as counted group of tabbed tuples
TabClanToCodens = dict()
TabClanToCodens[TClanDom.FullNode.__name__] = Codens.TypedStructs
TabClanToCodens[TClanDom.FullLeaf.__name__] = Codens.TypedStructs
TabClanToCodens[TClanDom.HierFullLeaf.__name__] = Codens.TypedStructs
TabClanToCodens[TClanDom.Proofage.__name__] = Codens.TypedStructs
TabClanToCodens[TClanDom.Treeage.__name__] = Codens.TypedStructs
TabClanToCodens[TClanDom.PartNode.__name__] = Codens.TypedStructs
TabClanToCodens[TClanDom.PartLeaf.__name__] = Codens.TypedStructs
TabClanToCodens[TClanDom.HierPartLeaf.__name__] = Codens.TypedStructs
TabClanToCodens[TClanDom.Infoage.__name__] = Codens.TypedStructs
TabClanToCodens[TClanDom.BlindAge.__name__] = Codens.TypedStructs

# two way maps of tabs to clan names and clan name to tab for tabbed namedtuples
TabToClans = dict()
TabToClans[Tabs.node] = TClanDom.FullNode.__name__
TabToClans[Tabs.leaf] = TClanDom.FullLeaf.__name__
TabToClans[Tabs.hleaf] = TClanDom.HierFullLeaf.__name__
TabToClans[Tabs.proof] = TClanDom.Proofage.__name__
TabToClans[Tabs.tree] = TClanDom.Treeage.__name__
TabToClans[Tabs.pnode] = TClanDom.PartNode.__name__
TabToClans[Tabs.pleaf] = TClanDom.PartLeaf.__name__
TabToClans[Tabs.hpleaf] = TClanDom.HierPartLeaf.__name__
TabToClans[Tabs.info] = TClanDom.Infoage.__name__
TabToClans[Tabs.age] = TClanDom.BlindAge.__name__

ClanToTabs = { val: key for key, val in TabToClans.items()}  # invert dict


@dataclass(frozen=True)
class AllClanDom(IceMapDom):
    """AllClanDom is dataclass of all namedtuple class references (clans) each
    indexed by its class name.

    Only provide defined classes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    As subclass of MapCodex can get class reference with item syntax using
    name variables.

    Example: AllClanDom[name]
    """
    SealDigest: type[NamedTuple] = SealDigest  # SealDigest class reference (d,)
    SealRoot: type[NamedTuple] = SealRoot  # SealRoot class reference (rd,)
    SealSource: type[NamedTuple] = SealSource  # SealSource class reference couple (s,d)
    SealEvent: type[NamedTuple] = SealEvent  # SealEvent class reference triple (i,s,d)
    SealLast: type[NamedTuple] = SealLast  # SealLast class reference single (i,)
    SealBack: type[NamedTuple] = SealBack  # SealBack class reference (bi, d)
    SealKind: type[NamedTuple] = SealKind  # SealKind class reference (t, d)
    SealNonce: type[NamedTuple] = SealNonce  # SealNonce class reference (nd,)
    BlindState: type[NamedTuple] = BlindState  # BlindState class reference (d,u,td,ts)
    BoundState: type[NamedTuple] = BoundState  # BoundState class reference (d,u,td,ts,bn,bd)
    TypeMedia: type[NamedTuple] = TypeMedia  # TypeMedia class reference (d,u,mt,mv)
    FirstSeen: type[NamedTuple] = FirstSeen  # FirstSeen class reference (f,dt)
    Nodage: type[NamedTuple] = Nodage  # Nodage class reference (span, limb, left, right)
    Leafage: type[NamedTuple] = Leafage  # Leafage class reference (span, limb)
    HierLeafage: type[NamedTuple] = HierLeafage  # HierLeafage class reference (span, limb,stem)
    FullNode: type[NamedTuple] = FullNode  # FullNode class reference (tab, tuid, said, span, limb, left, right)
    FullLeaf: type[NamedTuple] = FullLeaf  # FullLeaf class reference (tab, tuid, said, span, limb)
    HierFullLeaf: type[NamedTuple] = HierFullLeaf  # FullLeaf class reference (tab, tuid, said, span, limb, stem)
    Proofage: type[NamedTuple] = Proofage  # Proofage class reference (tab, tuid, root, kind)
    Treeage: type[NamedTuple] = Treeage  # Treeage class reference (tab, tuid, root)
    PartNode: type[NamedTuple] = PartNode  # PartNode class reference (tab, span, limb, left, right)
    PartLeaf: type[NamedTuple] = PartLeaf  # PartLeaf class reference (tab, span, limb)
    HierPartLeaf: type[NamedTuple] = HierPartLeaf  # HierPartLeaf class reference (tab, span, limb, stem)
    Infoage: type[NamedTuple] = Infoage  # Infoage class reference (tab, info)
    BlindAge: type[NamedTuple] = BlindAge  # BlindAge class reference (tab, blid, ue, date, age, met)

    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

AClanDom = AllClanDom()  # create instance


@dataclass(frozen=True)
class AllCastDom(IceMapDom):
    """AllCastDom is dataclass of namedtuple instances (casts) whose
    field values are Castage instances of named primitive class class references
    for those fields.

    indexed by its namedtuple class name.

    Only provide defined namedtuples casts.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.

    As subclass of MapCodex can get namedtuple instance with item syntax using
    name variables.

    Example: AllCastDom[name]
    """
    SealDigest: NamedTuple = SealDigest(d=Castage(Diger))  # SealDigest class reference
    SealRoot: NamedTuple = SealRoot(rd=Castage(Diger))  # SealRoot class reference
    SealSource: NamedTuple = SealSource(s=Castage(Number, 'numh'),
                                      d=Castage(Diger))  # SealSource class reference couple
    SealEvent: NamedTuple = SealEvent(i=Castage(Prefixer),
                                      s=Castage(Number, 'numh'),
                                      d=Castage(Diger))  # SealEvent class reference triple
    SealLast: NamedTuple = SealLast(i=Castage(Prefixer))  # SealLast class reference single
    SealBack: NamedTuple = SealBack(bi=Castage(Prefixer),
                                    d=Castage(Diger))  # SealBack class reference
    SealKind: NamedTuple = SealKind(t=Castage(Verser),
                                    d=Castage(Noncer))  # SealKind class reference
    SealNonce: NamedTuple = SealNonce(nd=Castage(Noncer))  # SealNonce class reference
    BlindState: NamedTuple = BlindState(d=Castage(Noncer, 'nonce'),
                                        u=Castage(Noncer, 'nonce'),
                                        td=Castage(Noncer, 'nonce'),
                                        ts=Castage(Labeler, 'text'))  # BlindState instance
    BoundState: NamedTuple = BoundState(d=Castage(Noncer, 'nonce'),
                                        u=Castage(Noncer, 'nonce'),
                                        td=Castage(Noncer, 'nonce'),
                                        ts=Castage(Labeler, 'text'),
                                        bn=Castage(Number, 'numh'),
                                        bd=Castage(Noncer, 'nonce'))  # BoundState instance
    TypeMedia: NamedTuple = TypeMedia(d=Castage(Noncer, 'nonce'),
                                        u=Castage(Noncer, 'nonce'),
                                        mt=Castage(Labeler, 'text'),
                                        mv=Castage(Texter, 'text'))  # TypeMedia instance
    FirstSeen: NamedTuple = FirstSeen(f=Castage(Number, 'numh'),
                                      dt=Castage(Dater, 'dts'))  # FirstSeen instance
    Nodage: NamedTuple = Nodage(span=Castage(Number, 'numh'),
                                limb=Castage(Noncer, 'nonce'),
                                left=Castage(Noncer, 'nonce'),
                                right=Castage(Noncer, 'nonce'))  # Nodage instance
    Leafage: NamedTuple = Leafage(span=Castage(Number, 'numh'),
                                  limb=Castage(Noncer, 'nonce'))  # Leafage instance
    HierLeafage: NamedTuple = HierLeafage(span=Castage(Number, 'numh'),
                                          limb=Castage(Noncer, 'nonce'),
                                          stem=Castage(Noncer, 'nonce'))  # HierLeafage instance
    FullNode: NamedTuple = FullNode(tab=Castage(Tagger, 'tag'),
                                    tuid=Castage(Noncer, 'nonce'),
                                    said=Castage(Noncer, 'nonce'),
                                    span=Castage(Number, 'numh'),
                                    limb=Castage(Noncer, 'nonce'),
                                    left=Castage(Noncer, 'nonce'),
                                    right=Castage(Noncer, 'nonce'))  # FullNode instance
    FullLeaf: NamedTuple = FullLeaf(tab=Castage(Tagger, 'tag'),
                                    tuid=Castage(Noncer, 'nonce'),
                                    said=Castage(Noncer, 'nonce'),
                                    span=Castage(Number, 'numh'),
                                    limb=Castage(Noncer, 'nonce'))  # FullLeaf instance
    HierFullLeaf: NamedTuple = HierFullLeaf(tab=Castage(Tagger, 'tag'),
                                    tuid=Castage(Noncer, 'nonce'),
                                    said=Castage(Noncer, 'nonce'),
                                    span=Castage(Number, 'numh'),
                                    limb=Castage(Noncer, 'nonce'),
                                    stem=Castage(Noncer, 'nonce'))  # HierFullLeaf instance
    Proofage: NamedTuple = Proofage(tab=Castage(Tagger, 'tag'),
                                    tuid=Castage(Noncer, 'nonce'),
                                    root=Castage(Noncer, 'nonce'),
                                    kind=Castage(Truther, 'truth'))  # Proofage instance
    Treeage: NamedTuple = Treeage(tab=Castage(Tagger, 'tag'),
                                  tuid=Castage(Noncer, 'nonce'),
                                  root=Castage(Noncer, 'nonce'))  # Treeage instance
    PartNode: NamedTuple = PartNode(tab=Castage(Tagger, 'tag'),
                                    span=Castage(Number, 'numh'),
                                    limb=Castage(Noncer, 'nonce'),
                                    left=Castage(Noncer, 'nonce'),
                                    right=Castage(Noncer, 'nonce'))  # PartNode instance
    PartLeaf: NamedTuple = PartLeaf(tab=Castage(Tagger, 'tag'),
                                    span=Castage(Number, 'numh'),
                                    limb=Castage(Noncer, 'nonce'))  # PartLeaf instance
    HierPartLeaf: NamedTuple = HierPartLeaf(tab=Castage(Tagger, 'tag'),
                                    span=Castage(Number, 'numh'),
                                    limb=Castage(Noncer, 'nonce'),
                                    stem=Castage(Noncer, 'nonce'))  # HierPartLeaf instance
    Infoage: NamedTuple = Infoage(tab=Castage(Tagger, 'tag'),
                                  info=Castage(Noncer, 'nonce'))  # Infoage instance
    BlindAge: NamedTuple = BlindAge(tab=Castage(Tagger, 'tag'),
                                    blid=Castage(Noncer, 'nonce'),
                                    ue=Castage(Noncer, 'nonce'),
                                    date=Castage(Dater, 'ld'),
                                    age=Castage(Number, 'numh'),
                                    met=Castage(Labeler, 'text'))  # BindAge instance

    def __iter__(self):
        return iter(astuple(self))  # enables value not key inclusion test with "in"

ACastDom = AllCastDom()  # create instance


# map Structor clan names to counter code names for ser/des as counted group
ClanToCodens = dict()
ClanToCodens[AClanDom.SealDigest.__name__] = Codens.DigestSealSingles
ClanToCodens[AClanDom.SealRoot.__name__] = Codens.MerkleRootSealSingles
ClanToCodens[AClanDom.SealSource.__name__] = Codens.SealSourceCouples
ClanToCodens[AClanDom.SealEvent.__name__] = Codens.SealSourceTriples
ClanToCodens[AClanDom.SealLast.__name__] = Codens.SealSourceLastSingles
ClanToCodens[AClanDom.SealBack.__name__] = Codens.BackerRegistrarSealCouples
ClanToCodens[AClanDom.SealKind.__name__] = Codens.TypedDigestSealCouples
ClanToCodens[AClanDom.SealNonce.__name__] = Codens.NonceSealSingles
ClanToCodens[AClanDom.BlindState.__name__] = Codens.BlindedStateQuadruples
ClanToCodens[AClanDom.BoundState.__name__] = Codens.BoundStateSextuples
ClanToCodens[AClanDom.TypeMedia.__name__] = Codens.TypedMediaQuadruples
ClanToCodens[AClanDom.FirstSeen.__name__] = Codens.FirstSeenReplayCouples


# map counter codename to Structor clan name for ser/des as counted group
CodenToClans = { val: key for key, val in ClanToCodens.items()}  # invert dict




class Structor:
    """Structor class instance holds a namedtuple .data of named instance values.
    Each field value in data is a primitive instance of a CESR primitive subclass
    that supports text (.qb64) and binary (.qb2) properties.

    Structor instances can be serialized to or deserialized from a concatenation
    of the qb64 or qb2 representations of the data values.

    Structor creation is polymorphic with smart data format values for the given
    namedtuple that accommodates the many ways that its values may appear in
    messages and or databases. Namely instead of data, the values may be
    provided via the crew where the crew may be provided as mapping with fields
    names that correspond to known namedtuple class and when not known a custom
    bespoke class created from those field names.
    This is because various serializations may provide the equivalent data values
    as a serialized mapping via crew instead of directly as the namedtuple data.
    When crew provided instead of data, instance creation infers the equivalent
    namedtuple class from the crew field names.

    A Python namedtuple is an efficient data storage mechanism of an ordered
    collection of values that allows reference to each value by name but where
    the names are not stored with each instance of the collection of values but
    only per class.  Because a tuple does not store its field names, the type
    of namedtuple class must be known in order to parse concatenated
    serializations of the tuple elements (fields). This approach to serialization
    is most like a struct in C or other languages. This makes Structor instances
    efficient for storage.  Structor is a Pythonic approach to structs and
    provides connvenient ways to access, store, serialize and deserialize
    collections of stuctured data while preserving the serialization efficiency.

    Instance Creation Patterns:

        Structor(data):
        Structor(crew): when known cast in .Casts for crew as qb64 fields mark

        Structor(clan, crew):  when known cast in .Casts for clan fields mark
        Structor(clan, qb64): when known cast in .Casts for clan fields mark
        Structor(clan, qb2):  when known cast in .Casts for clan fields mark

        Structor(cast, crew):
        Structor(cast, qb64):
        Structor(cast, qb2):

        Structor(clan, cast, crew):
        Structor(clan, cast, qb64):
        Structor(clan, cast, qb2):


    Class Attributes:
        Clans (type[Namedtuple]): each value is known NamedTuple class keyed
            by its own field names (tuple). Enables easy query of its values() to
            find known data types given field names tuple.
        Casts (NamedTuple): each value is primitive class of cast keyed by fields
            names of the associated NamedTuple class in .Clans. Enables finding
            known primitive classes given NamedTuple class of clan or instance
            of cast or crew.
        Names (dict):  maps tuple of clan/cast fields names to its namedtuple
                       class type name so can look up a know clan or cast
                       given a matching tuple
        ClanCodens (dict): map of clan class name to counter code name for
                            ser/des as group
        CodenClans (dict): map of counter code name to clan class name for
                            ser/des as group
        AllTabCoden (str): coden used for all TabClans
        TabClanCodens (dict): map (one way) of tab clan to group counter code name
        TabCodens (dict):  map (one way) of tab tag to group counter code name
        TabClans (dict): map of tab to clan class name
        ClanTabs (dict): mapt of clan class name to tab
        Saidive (bool): default for top level:
                       True means compute SAID(s) for toplevel fields in .saids
                       False means do not compute SAIDs
        Saids (dict):  default saidive fields at top-level. Assumes .mad already
                            in most compact form.
                        Each key is label of saidive field.
                        Each value is default primitive code of said digest
                            value to be computed from serialized dummied .mad
        Dummy (str): dummy character for computing SAIDs

    When known casts or provided in .Clans/.Casts then more flexible creation
    is supported for different types of provided cast and crew.
    When no clan is provided and an unknown cast and/or crew are provided as
    Mappings then Structor may create custom clan from the names given by the
    cast and/or crew keys(). Subclasses may override this behavior by raising
    an exception for unknown or custom clans.

    Properties:
        data (NamedTuple): instance whose fields are named instances of CESR primitives
        clan (type[NamedTuple]): .data's namedtuple class, class object reference
        cast (NamedTuple | None): values are Castage instances that each provide
            CESR primitive class references and primitive init parameters
            used to initialize .data's primitive instances.
        crew (NamedTuple): instance with .qb64 serialized values of .data's CESR
            primitives where data.x = Matter(qb64=crew.x).
            Use crew to deserialize values provided in qb64 form.
            Use cast to convert crew values to data CESR/Matter instance values
            when need Matter init parameter besides qb64. crew class is clan.
        gang (NamedTuple): instance of with .qb64 of data field values.
            Does not cast with .ipn from castage, gang holds serialized field
            values as if .cast had been created with naive with no special init
            parameter name casting. gang class is clan
        asdict (dict): .crew._asdict() as a field value map (dict) with
                serialized values of the data value Matter instances whose
                serializations respect the .cast Castage.ipn serialization formats
        qb64 (str): concatenated data values as qb64 str of data's primitives
        qb64b (bytes): concatenated data values as qb64b  of data's primitives
        qb2 (bytes): concatenated data values as qb2 bytes of data's primitives
        said (str): qb64 said given .saids given .saids as saidive .data.d.qb64
            primary said field value if any. None otherwise
            primary has same label as zeroth item in .saids
        saidb (bytes): qb64b said given .saids as saidive fields .data.d.qb64b
        saidive (bool): True means compute SAID(s) for toplevel fields in .saids
            False means do not compute SAIDs
        saids (dict):   default saidive field labels and codes at top-level.
            Assumes .mad already in most compact form.
            Each key is label of saidive field.
            Each value is default primitive code of said digest algo for field
                value to be computed from serialized dummied .mad
        dummy (str): char used to dummy saidive fields when computing said


    Methods:

    Hidden:
        _data (namedtuple): named CESR primitive instances
        _cast (namedtuple): named Castage instances
        _saids (dict): default top-level said fields and codes
        _saidive (bool): compute saids or not
        _dummy (str): char used to dummy saidive fields when computing said

    Requires that any Castage where castage.ipn is not None must have a
    matching property or attribute name (same as value of ipn) on its Matter
    subclass so it can round trip as a data field in a structor.crew

    For example:
    Given the cast for a structor of
    SealEvent(i=Castage(kls=<class 'keri.core.coring.Prefixer'>, ipn=None),
              s=Castage(kls=<class 'keri.core.coring.Number'>, ipn='numh'),
              d=Castage(kls=<class 'keri.core.coring.Diger'>, ipn=None))

    Then the castage.ipn = 'numh' for its field as a  Number instance,
    then number.numh must be property or attribute whose value is a
    serialization that would be the value of the same named __init__
    parameter 'numh', as in, getattr(number, ipn) == serialization value

    as in:
    number = Number(numh=value)
    getattr(number,'numh')== value

    Note that default of ipn='qb64' is already property of Matter base class as in:
        matter = Matter(qb64=value)
        matter.qb64 == value
    """

    Clans = AClanDom  # AClanDom all non-tabbed namedtuple clans. Override in subclass with non-empty
    Casts = ACastDom  # ACastDom all non-tabbed namedtuple casts. Override in subclass with non-empty
    # Create .Names dict that maps tuple of clan/cast fields names to its namedtuple
    # class type name so can look up a know clan or cast given a matching tuple
    # of either field names from a namedtuple or keys from a dict. The tuple of
    # field names is a mark of the structor type. This maps a mark to a class name
    Names = {tuple(clan._fields): clan.__name__ for clan in Clans}

    ClanCodens = ClanToCodens  # map of clan class name to counter code name
    CodenClans = CodenToClans  # map of counter code name to clan class name

    TClans = TClanDom
    TCasts = TCastDom
    AllTabCoden = Codens.TypedStructs  # coden used by all TabClans
    TabClanCodens = TabClanToCodens  # map (one way) of tab clan name to group counter code name
    TabClans = TabToClans  # map of tab to clan class name
    ClanTabs = ClanToTabs  # map of clan class name to tab

    Saidive = False  # default saidive value
    Saids = dict(d=DigDex.Blake3_256)  # default said field label with digestive code
    Dummy = '#'  # default dummy for computing SAIDS

    @classmethod
    def enclose(cls, structors, cold=Colds.txt):
        """Serializes a group of one or more structors all of same clan with a
        prepended counter code in either text or binary domain as bytes determined
        by cold where text='txt' qb64 or binary='bny' qb2.
        All structors must be of the same clan in order join into one group with
        one prepended group count code.

        Uses .clan of zeroth member of structor group to determine counter.code
        for all members of group from .ClanCodes

        Returns:
            enclosure (bytearray): encloses a group of serialized structors with
                leading group Counter using .clan of zeroth structor that maps to
                Counter code given by .ClanCodes.
                When cold==Colds.txt then enclosure is in qb64 text domain
                When cold==Colds.bny then enclosure is in qb2 binary domain

        Parameters:
            structors (Iterable[Structor]): of instances to be enclosed
                    When clan not in TClanDom then
                        all structors must share the same clan
                    When clan in TClanDom then all structors
                        must have a clan in TClanDom
            cold (str): Colds value, 'txt' means qb64b text domain
                        Colds value, 'bny' means qb2 binary domain
        """
        buf = bytearray()
        clan = None
        if structors:  # structor[0] determines clan or tabbed clan
            clan = structors[0].clan
            if clan in TClanDom:  # tabbed structor
                buf = cls._infilTab(structors, clan, cold)
            else:  # regular structor
                buf = cls._infil(structors, clan, cold)
        else:  # empty enclosure use default
            clan = list(cls.ClanCodens.keys())[0]  # use default as zeroth clan

        if clan.__name__ in cls.ClanCodens:
            coden = cls.ClanCodens[clan.__name__]
        elif clan.__name__ in cls.TabClanCodens:
            coden = cls.TabClanCodens[clan.__name__]  # all tab clans share same coden
        else:
            raise InvalidValueError(f"Invalid clan={clan.__name__}, maybe on-the-fly")

        if cold == Colds.txt:
            return Counter.enclose(qb64=buf, code=coden)
        elif cold == Colds.bny:
            return Counter.enclose(qb2=buf, code=coden)
        else:
            raise InvalidValueError(f"Invalid {cold=}, not {Colds.txt} or {Colds.bny}")

    @classmethod
    def _infil(cls, structors, clan, cold=Colds.txt):
        """Serialize the structors each whose .data must be of type clan.

        Returns:
           buf (bytearray): of concatenated serialized elements of each structor
                            in turn based on cold.
                            when cold = Colds.txt then qb64 serialization
                            when codl = Colds.bny then qb2 serialization

        Parameters:
            structors (Iterable[Structor]): of instances to be enclosed
                        all structors must share the same clan
            clan (type[NamedTuple]): structor instance .data's namedtuple class
                                     class object reference
            cold (str): Colds value, 'txt' means qb64b text domain
                        Colds value, 'bny' means qb2 binary domain

        """
        buf = bytearray()
        for structor in structors:
            if structor.clan != clan:  # all structors must be same clan
                raise InvalidValueError(f"Invalid  as clan={structor.clan.__name__}"
                                        f" not sames as clan={clan.__name__}")
            if cold == Colds.txt:
                buf.extend(structor.qb64b)
            elif cold == Colds.bny:
                buf.extend(structor.qb2)
            else:
                raise InvalidValueError(f"Invalid {cold=}, not {Colds.txt} or {Colds.bny}")
        return buf


    @classmethod
    def _infilTab(cls, structors, clan, cold=Colds.txt):
        """Serialize the structors each whose .data must be a clan in TClanDom
        and .data first field is labeld tab. A given tabbed struct (TAB) group
        can mix any tabbed clan type

        Returns:
           buf (bytearray): of concatenated serialized elements of each structor
                            in turn based on cold.
                            when cold = Colds.txt then qb64 serialization
                            when codl = Colds.bny then qb2 serialization

        Parameters:
            structors (Iterable[Structor]): of instances to be enclosed
                        all structors must have a clan in TClanDom
            clan (type[NamedTuple]): structor instance .data's namedtuple class
                                     class object reference
            cold (str): Colds value, 'txt' means qb64b text domain
                        Colds value, 'bny' means qb2 binary domain
        """
        buf = bytearray()
        for structor in structors:
            if structor.clan not in TClanDom:  # all must be in TClanDom
                raise InvalidValueError(f"Invalid  as clan={structor.clan.__name__}"
                                        f" not TAB clan")
            if structor.data.tab.tag not in Tabs:  # not a valid tab tag value
                raise InvalidValueError(f"Invalid TAB tab={stuctor.data.tab.tag}"
                                        f" tag while enclosing")
            if cold == Colds.txt:
                buf.extend(structor.qb64b)
            elif cold == Colds.bny:
                buf.extend(structor.qb2)
            else:
                raise InvalidValueError(f"Invalid {cold=}, not {Colds.txt} or {Colds.bny}")
        return buf


    @classmethod
    def extract(cls, qb64b=None, qb64=None, qb2=None, strip=False):
        """Returns List of Structor instances from  serialization of counted group

        Returns:
            structors (list[Structor]): extracts structor instances of type cls
                from qb64 or qb2 of encoded Counter and framed group that is
                structor uses counter.code that maps to clan given by .CodeClans

        Parameters:
            qb64b (str|bytes|bytearray|memoryview|None): text domain CESR
                serializaton of framed counter group (count code inclusive)
            qb64 (str|bytes|bytearray|memoryview|None): alias of qb64 for
                matter interface compatability
            qb2 (bytes|bytearray|memoryview|None): binary domain CESR
                serializaton of framed counter group (count code inclusive)
            strip (bool): when True and qb64 or qb2 is bytearray then strip
                    extracted group from qb64/qb2
                Otherwise  do not strip
        """
        qb64b = qb64b if qb64b is not None else qb64
        structors = []

        if qb64b is not None:
            if hasattr(qb64b, 'encode'):
                qb64b = qb64b.encode()

            ims = qb64b   # reference start of stream
            ctr = Counter(qb64b=qb64b)  # peek at counter
            cs = ctr.byteSize(cold=Colds.txt)  # counter byte size
            es = ctr.byteCount(cold=Colds.txt)  # enclosed content byte size
            gs = cs + es  # total group size including counter
            qb64b = bytearray(qb64b[cs:gs])  # copy contents as bytearray so can strip

            if ctr.name in cls.CodenClans:  # check for regular clan
                clan = cls.Clans[cls.CodenClans[ctr.name]]  # get clan from code name
                while qb64b:
                    structors.append(cls(clan=clan, qb64b=qb64b, strip=True))
            elif ctr.name == cls.AllTabCoden:  # check for tabbed clan
                while qb64b:
                    tagger = Tagger(qb64b=qb64b)  # peek at tagger no strip
                    if tagger.tag not in cls.TabClans:
                        raise InvalidValueError(f"Invalid TAB tab={tagger.tag} tag "
                                                f"while extracting")
                    clan = cls.TClans[cls.TabClans[tagger.tag]]
                    structors.append(cls(clan=clan, qb64b=qb64b, strip=True))
            else:
                raise InvalidCodeError(f"Invalid counter code={ctr.name} for a "
                                       f"structor namedtuple clan")
            if strip and isinstance(ims, bytearray):
                del ims[:gs]  # strip original

        elif qb2 is not None:
            ims = qb2   # reference start of stream
            ctr = Counter(qb2=qb2)  # peek at counter
            cs = ctr.byteSize(cold=Colds.bny)  # counter byte size
            es = ctr.byteCount(cold=Colds.bny)  # enclosed content byte size
            gs = cs + es  # total group size including counter
            qb2 = bytearray(qb2[cs:gs])  # copy contents as bytearray so can strip
            if ctr.name in cls.CodenClans:  # check for regular clan
                clan = cls.Clans[cls.CodenClans[ctr.name]]  # get clan from code name
                while qb2:
                    structors.append(cls(clan=clan, qb2=qb2, strip=True))
            elif ctr.name == cls.AllTabCoden:  # check for tabbed clan
                while qb2:
                    tagger = Tagger(qb2=qb2)  # peek at tagger no strip
                    if tagger.tag not in cls.TabClans:
                        raise InvalidValueError(f"Invalid TAB tab={tagger.tag} tag "
                                                        f"while extracting")
                    clan = cls.TClans[cls.TabClans[tagger.tag]]
                    structors.append(cls(clan=clan, qb2=qb2, strip=True))
            else:
                raise InvalidCodeError(f"Invalid counter code={ctr.name} for a "
                                           f"structor namedtuple clan")
            if strip and isinstance(ims, bytearray):
                del ims[:gs]  # strip original

        else:
            raise EmptyMaterialError(f"Missing qb64b or qb64 or qb2")

        return structors


    def __init__(self, data=None, *, clan=None, cast=None, crew=None, gang=None,
                                     naive=False, qb64b=None, qb64=None, qb2=None,
                                     strip=False, makify=False, verify=True,
                                     saidive=None, saids=None, dummy=None):
        """Initialize instance

        Parameters:
            data (NamedTuple|None): fields are named primitive instances for .data
                Given data can derive clan, cast, crew, qb64, and qb2
            clan (type[NamedTuple]): data's class reference for generating .data
                from crew or qb64 or qb2 when data missing.
            cast (NamedTuple|dict|Iterable|None):  field values are Castage
                instances that each provide CESR primitive class references
                and primitive init parameter applied to .data's primitive
                instances. None means use .data provided not modified through
                casting. Each value provides CESR  primitive subclass reference
                used to create primitive instances to generate .data. from crew
                or qb64 or qb2
                Can be used to infer namedtuple type of .data for clan when data
                and clan missing. Takes precendence over crew.
            crew (NamedTuple | dict | Iterable | None): each value provides qb64
                or ipn casting value of primitive for generating .data when
                data missing. Can be used to infer namedtuple type of .data
                for clan when data cast, and clan missing.
            gang (NamedTuple | dict | Iterable | None): each value provides qb64
                value only of primitive for generating .data without .cast when
                data missing. Can be used to infer namedtuple type of .data for
                clan when data, clan, and crew missing.
            naive (bool): False means when none of cast, clan, crew provided
                    then infer cast from namedtupe type of data in .Casts
                    otherwise create naive cast from fields in data
                True means when when none of cast, clan, crew provided
                    then create naive cast from fields in data
            qb64b (str|bytes|bytearray|None): concatenation of qb64b data values to
                generate .data when data and/or crew missing.
            qb64 (str|bytes|bytearray|None): alias for qb64b
            qb2 (bytes|bytearray|None): concatenation of qb2 data values to generate
                .data when data and crew and qb64 missing.
            strip (bool): False means do not strip each value from qb64 or qb2.
                Defaults to False. True means if qb64 or qb2 are bytearray then
                strip contained concatenated data values. Else convert qb64 or
                qb2 to bytearray so can strip inplace. Enables parser to extract
                data fields from front of CESR stream when stream is bytearray.
            makify (bool): True means compute saids when .saidive
                False means do not comput saids even when .saidive
            verify (bool): True means verify serialization against mad.
                False means do not verify
            saidive (bool): True means compute SAID(s) for toplevel fields in .saids
                False means do not compute SAIDs
            saids (dict):   default saidive fields at top-level.
                Assumes .mad already in most compact form.
                Each key is label of saidive field.
                Each value is default primitive code of said digest
                    value to be computed from serialized dummied .mad
            dummy (str): char used to dummy saidive fields when computing said

        """
        makify = bool(makify)
        verify = bool(verify)


        if data:
            if not (isinstance(data, tuple) and hasattr(data, "_fields")):
                raise InvalidValueError(f"Not namedtuple subclass {data=}.")

            for pi in data:  # check for primitive interface
                if not (hasattr(pi, "qb64") and hasattr(pi, "qb2")):
                    raise InvalidValueError(f"Non-primitive data member={pi}.")

            # get clan as data.__class__, use cast if provided else create custom below

        else:  # no data, can clan (namedtuple class) be inferred from cast or crew
            if not clan:  # attempt to get from cast and/or crew
                if cast and isinstance(cast, tuple) and hasattr(cast, "_fields"):
                    clan = cast.__class__  # use cast's namedtuple class

                if not clan:
                    if crew:
                        if isinstance(crew, tuple) and hasattr(crew, "_fields"):
                            clan = crew.__class__  # use crew's namedtuple class

                    elif gang:
                        if isinstance(crew, tuple) and hasattr(gang, "_fields"):
                            clan = gang.__class__  # use gangs's namedtuple class

                if not clan and isinstance(cast, Mapping):  # get clan from cast
                    # cast is mapping, make bespoke tuple mark from cast's field names
                    mark = tuple(cast)  # create custom clan based on cast mark
                    # check if bespoke mark is name of known namedtuple class
                    if (cname := self.Names.get(mark)):  # get known else None
                        clan = self.Clans[cname]
                        cast = self.Casts[cname]

                    else:  # create custom namedtuple class from cast mark for clan
                        clan = namedtuple("_".join(mark), mark)  # custom clan

                if not clan:
                    if isinstance(crew, Mapping):  # get clan from crew
                        # crew is mapping, make bespoke tuple mark from crew's field names
                        mark = tuple(crew)  # create custom clan based on crew mark
                        if (cname := self.Names.get(mark)):  # get known else None
                            clan = self.Clans[cname]
                            cast = self.Casts[cname]
                        else:  # create custom namedtuple class from crew mark for clan
                            clan = namedtuple("_".join(mark), mark)  # custom clan from mark keys
                    elif isinstance(gang, Mapping):  # get clan from gang
                        # gang is mapping, make bespoke tuple mark from gangs's field names
                        mark = tuple(gang)  # create custom clan based on gang mark
                        if (cname := self.Names.get(mark)):  # get known else None
                            clan = self.Clans[cname]
                            cast = self.Casts[cname]
                        else:  # create custom namedtuple class from gang mark for clan
                            clan = namedtuple("_".join(mark), mark)  # custom clan from mark keys

            if clan:
                if not (issubclass(clan, tuple) and hasattr(clan, "_fields")):
                    raise InvalidValueError(f"Not namedtuple subclass {clan=}.")
            else:
                raise InvalidValueError(f"Missing or unobtainable clan.")

            # have clan but may not have cast
            if cast:
                if not isinstance(cast, clan):
                    if isinstance(cast, tuple) and hasattr(cast, "_fields"):
                        if cast._fields != clan._fields:  # fields is mark
                            raise InvalidValueError(f"Mismatching fields clan="
                                                    f"{clan._fields} and cast="
                                                    f"{cast._fields}.")

                        cast = clan(**cast._asdict())  # convert to clan

                    elif isinstance(cast, Mapping):
                        if tuple(cast) != clan._fields:  # fields is mark
                            raise InvalidValueError(f"Mismatching fields clan="
                                                    f"{clan._fields} and keys cast="
                                                    f"{tuple(cast)}.")

                        cast = clan(**cast)  # convert to clan

                    elif isinstance(cast, helping.isNonStringSequence):
                        cast = clan(*cast)  # convert to clan assumes elements in correct order

                    else:
                        raise InvalidValueError(f"Invalid {cast=}.")

            else:  # get cast from known .Casts if possible
                if (cname := self.Names.get(clan._fields)):  # fields is mark
                    cast = self.Casts[cname]  # get known cast
                else:  # cast missing or unobtainable
                    raise InvalidValueError(f"Missing or unobtainable cast.")

            # have cast now of same namedtuple class clan used by data and crew
            for cstg in cast:
                if not (hasattr(cstg.kls, "qb64b") and hasattr(cstg.kls, "qb2")):
                    raise InvalidValueError(f"Cast member {cstg.kls=} not CESR"
                                            " Primitive.")

            qb64b = qb64b if qb64b is not None else qb64  # copy qb64 to qb64b
            if crew:  # have clan, cast, and crew so create data from them
                if not isinstance(crew, clan):
                    if isinstance(crew, tuple) and hasattr(crew, "_fields"):
                        if crew._fields != clan._fields:  # fields is mark
                            raise InvalidValueError(f"Mismatching fields clan="
                                                    f"{clan._fields} and crew="
                                                    f"{crew._fields}.")

                        crew = clan(**crew._asdict())  # apply clan class to crew

                    elif isinstance(crew, Mapping):
                        if tuple(crew) != clan._fields:  # fields is mark
                            raise InvalidValueError(f"Mismatching fields clan="
                                                    f"{clan._fields} and keys crew="
                                                    f"{tuple(crew)}.")

                        crew = clan(**crew)  # apply clan class to crew

                    elif isinstance(crew, helping.isNonStringSequence):
                        crew = clan(*crew)  # apply clan class assumes elements in correct order

                    else:
                        raise InvalidValueError(f"Invalid {crew=}.")

                # create data from crew using cast with ipn
                data = clan(*(cstg.kls(**{cstg.ipn if cstg.ipn is not None else 'qb64': val})
                              for cstg, val in zip(cast, crew)))

            elif gang:  # have clan, cast, and gang so create data from them
                if not isinstance(gang, clan):
                    if isinstance(gang, tuple) and hasattr(gang, "_fields"):
                        if gang._fields != clan._fields:  # fields is mark
                            raise InvalidValueError(f"Mismatching fields clan="
                                                    f"{clan._fields} and gang="
                                                    f"{gang._fields}.")

                        gang = clan(**gang._asdict())  # apply clan class to gang

                    elif isinstance(gang, Mapping):
                        if tuple(gang) != clan._fields:  # fields is mark
                            raise InvalidValueError(f"Mismatching fields clan="
                                                    f"{clan._fields} and keys gang="
                                                    f"{tuple(gang)}.")

                        gang = clan(**gang)  # apply clan class to gang

                    elif isinstance(gang, helping.isNonStringSequence):
                        gang = clan(*gang)  # apply clan class assumes elements in correct order

                    else:
                        raise InvalidValueError(f"Invalid {gang=}.")

                # create data from gang assumes all gang values are qb64
                data = clan(*(cstg.kls(**{'qb64': val})
                                          for cstg, val in zip(cast, gang)))

            elif qb64b:  # no crew but clan, cast and qb64 so make data from latter
                if hasattr(qb64b, "encode"):
                    qb64b = qb64b.encode()

                o = 0  # offset into memoryview of qb64
                pis = []  # primitive instances
                mv = memoryview(qb64b)
                for cstg in cast:  # Castage
                    pi = cstg.kls(qb64b=mv[o:])
                    pis.append(pi)
                    o += len(pi.qb64b)
                data = clan(*pis)  # make data

                if strip and isinstance(qb64b, bytearray):
                    del mv  # release memoryview ref count so can resize buffer
                    del qb64b[:o]  # strip original  to final offset

            elif qb2:  # no crew but clan, cast, and qb2 so make data from latter
                o = 0  # offset into memoryview of qb2
                pis = []  # primitive instances
                mv = memoryview(qb2)
                for cstg in cast:  # Castage
                    pi = cstg.kls(qb2=mv[o:])
                    pis.append(pi)
                    o += len(pi.qb2)
                data = clan(*pis)  # make data

                if strip and isinstance(qb2, bytearray):
                    del mv  # release memoryview ref count so can resize buffer
                    del qb2[:o]  # strip original  to final offset

            else:
                raise EmptyMaterialError(f"Need crew or qb64(b) or qb2 or "
                                         f"eqb64(b) or eqb2.")

        self._data = data  # now have self.clan which is self._data.__class__
        if cast is None:  # no cast but data and clan so make cast from latter
            if naive:  # force naive
                cast = self.clan(*(Castage(val.__class__) for val in self.data))
            elif cname := self.Names.get(self.clan._fields):  # fields is mark
                cast = self.Casts[cname]  # get known cast if possilbe
            else:  # naive cast as only recourse
                cast = self.clan(*(Castage(val.__class__) for val in self.data))
        self._cast = cast

        if saidive is None:
            if hasattr(self.data, "Saidive"):  # is data.__class__ a saidive tuple
                self._saidive = self.data._saidive  # use tuple ._saidive
            else:
                self._saidive = self.Saidive
        else:
            self._saidive = saidive
        #self._saidive = saidive if saidive is not None else self.Saidive

        if saids is None:
            if hasattr(self.data, "Saids"):  # is data.__class__ a saidive tuple
                self._saids = self.data._saids   # use tuple ._saids
            else:
                self._saids = self.Saids
        else:
            self._saids = saids
        #self._saids = dict(saids if saids is not None else self.Saids)  # make copy

        if dummy is None:
            if hasattr(self.data, "Dummy"):  # is data.__class__ a saidive tuple
                self._dummy = self.data._dummy   # use tuple ._saids
            else:
                self._dummy = self.Dummy
        else:
            self._dummy = dummy

        if makify and self.saidive:  # compute saids at top level
                # dummy serialization of data
            said = None
            dqb64 = {l: v.qb64 for l, v in data._asdict().items()}
            for l in self.saids:
                if l in self.data._fields:
                    v = getattr(self.data, l)
                    if isinstance(v, Noncer) and v.code in DigDex:
                        code = v.code
                    else:
                        code = self.saids[l]

                    if code != self.saids[l]:  # different than default
                        # remember actual code for field when not default so
                        # eventually computed said uses this code not default
                        self.saids[l] = code  # replace default with provided

                    size = Noncer._fullSize(code)
                    dqb64[l] = self.dummy * size

            ser = ''.join(dqb64.values())  # dummied ser
            said = Diger(ser=ser.encode(), code=code).qb64

            if said:
                replace = {}
                for l, code in self.saids.items():
                    if l in data._fields:  # has saidive field
                        noncer = Noncer(qb64=said)
                        replace[l] = noncer
                if replace:  # replace saidive field values with saided noncers
                    self._data = self.data._replace(**replace)  # data with saided noncers


        if self.saidive and not makify and verify:  # verify saids
            # dummy serialization of .data
            said = None
            dqb64 = {l: v.qb64 for l, v in self.data._asdict().items()}
            for l in self.saids:
                if l in self.data._fields:
                    v = getattr(self.data, l)
                    if isinstance(v, Noncer) and v.code in DigDex:
                        code = v.code
                    else:
                        code = self.saids[l]

                    if code != self.saids[l]:  # different than default
                        # remember actual code for field when not default so
                        # eventually computed said uses this code not default
                        self.saids[l] = code  # replace default with provided

                    size = Noncer._fullSize(code)
                    dqb64[l] = self.dummy * size

                    ser = ''.join(dqb64.values())  # dummied ser
                    said = Diger(ser=ser.encode(), code=code).qb64

            if said:
                for l, code in self.saids.items():
                    if l in self.data._fields:  # has saidive field
                        if getattr(self.data, l).qb64 != said:
                            raise ValidationError(f"Invalid SAID for structor"
                                                  f"={self.crew}")


    @property
    def data(self):
        """Property data

        Returns:
            data (NamedTuple): ._data namedtuple of primitive instances

        Getter for ._data makes it read only
        """
        return self._data


    @property
    def clan(self):
        """Property clan

        Returns:
            clan (type[NamedTuple]): class of .data
        """
        return self.data.__class__


    @property
    def name(self):
        """Property name

        Returns:
            name (str): name of class of .data
        """
        return self.data.__class__.__name__


    @property
    def cast(self):
        """Property cast

        Returns:
            cast (NamedTuple): named primitive classes in .data

        Getter for ._cast makes it read only when not None
        """
        return self._cast


    @property
    def crew(self):
        """Property crew

        Returns:
            crew (NamedTuple): named casted via .ipn field values from .data

        Requires that any Castage where castage.ipn is not None must have a
        matching property or attribute name (same as value of ipn) on its Matter
        subclass so it can round trip as a data field in a structor.crew

        For example:
        Given the cast for a structor of
        SealEvent(i=Castage(kls=<class 'keri.core.coring.Prefixer'>, ipn=None),
                  s=Castage(kls=<class 'keri.core.coring.Number'>, ipn='numh'),
                  d=Castage(kls=<class 'keri.core.coring.Diger'>, ipn=None))

        Then the castage.ipn = 'numh' for its field as a  Number instance,
        then number.numh must be property or attribute whose value is a
        serialization that would be the value of the same named __init__
        parameter 'numh', as in, getattr(number, ipn) == serialization value

        given:
        number = Number(numh=value)
        getattr(number,'numh')== value

        Note that default of ipn='qb64' is already property of Matter base class
        as in:
        matter = Matter(qb64=value)
        matter.qb64 == value
        """
        return (self.clan(*(getattr(val, cstg.ipn if cstg.ipn is not None else "qb64")
                    for cstg, val in zip(self.cast, self.data))))


    @property
    def gang(self):
        """Property plain

        Returns:
            plain (NamedTuple): version of crew with  .qb64 of field values
                               from .data. Does not cast with .ipn from castage,
                               plain returns crew as if .cast had been created
                               with naive so no special init parameter name.

        Requires each field have .qb64 property
        """
        return (self.clan(*(val.qb64 for val in self.data)))


    @property
    def asdict(self):
        """Property .asdict to ducktype with dict. Same as .crew._asdict() so
        round trips conversion for sad dict representation in Serder instances.

        Recall that .crew is namedtuple whose fields values are serializations
        of the data values that respect .cast Castage.ipn formats.

        Returns:
            dictcrew (dict): .crew._asdict() as a field value map (dict) with
                serialized values of the data value Matter instances whose
                serializations respect the .cast Castage.ipn serialization formats.
        """
        return self.crew._asdict()


    @property
    def qb64(self):
        """Property qb64  concatenated qb64 field values

        Returns:
            qb64 (str): concatenated qb64 of each primitive in .data
            """
        return (''.join(val.qb64 for val in self.data))


    @property
    def qb64b(self):
        """Property qb64b

        Returns:
            qb64b (bytes): concatenated qb64b of each primitive in .data
        """
        return (b''.join(val.qb64b for val in self.data))


    @property
    def qb2(self):
        """Property qb2  concatenated qb2 field values

        Returns:
            qb2 (bytes): concatenated qb2 of each primitive in .data
        """
        return (b''.join(val.qb2 for val in self.data))

    @property
    def said(self):
        """primary said field value if any. None otherwise

        Returns:
            said (str|None): primary said field value if any. None otherwise
                primary has same label as zeroth item in .saids
        """
        if self.saidive and self.saids:
            l = list(self.saids.keys())[0]  # primary said, zeroth entry in .saids
            v = getattr(self.data, l, None)
            return v.qb64 if v is not None else None

        return None


    @property
    def saidb(self):
        """primary said field value if any. None otherwise

        Returns:
            said (bytes|None): primary said field value if any. None otherwise
                primary has same label as zeroth item in .saids
        """
        return self.said.encode() if self.said is not None else None


    @property
    def saidive(self):
        """Getter for ._saidive

        Returns:
            saidive (bool): True means compute SAID(s) for toplevel fields in .saids
                False means do not compute SAIDs
        """
        return self._saidive


    @property
    def saids(self):
        """Getter for ._saids

        Returns:
            saids (dict): default saidive fields at top-level.
                Assumes .mad already in most compact form.
                Each key is label of saidive field.
                Each value is default primitive code of said digest
                    value to be computed from serialized dummied .mad
        """
        return self._saids

    @property
    def dummy(self):
        """Getter for ._dummy

        Returns:
            dummy (str): char used to dummy saidive fields when computing saids
        """
        return self._dummy



class Sealer(Structor):
    """Sealer is Structor subclass each instance holds a namedtuple .data of
    named values belonging to KERI Seals for anchoring in messages or adding
    to message attachments.

    See Structor class for more details.


    Inherited Class Attributes:
        Clans (type[Namedtuple]): each value is known NamedTuple class keyed
            by its own field names (tuple). Enables easy query of its values() to
            find known data types given field names tuple.
        Casts (NamedTuple): each value is primitive class of cast keyed by fields
            names of the associated NamedTuple class in .Clans. Enables finding
            known primitive classes given NamedTuple class of clan or instance
            of cast or crew.
        Names (dict):  maps tuple of clan/cast fields names to its namedtuple
                       class type name so can look up a know clan or cast
                       given a matching tuple
        ClanCodens (dict): map of clan namedtuple to counter code name for
                           ser/des as group
        CodenClans (dict): map of counter code name to clan named tuple for
                           ser/des as group
        Saidive (bool): default for top level:
                       True means compute SAID(s) for toplevel fields in .saids
                       False means do not compute SAIDs
        Saids (dict):  default saidive fields at top-level. Assumes .mad already
            in most compact form.
            Each key is label of saidive field.
            Each value is default primitive code of said digest value to be
                computed from serialized dummied .mad
        Dummy (str): dummy character for computing SAIDs



    When known casts are provided in .Clans/.Casts then more flexible creation
    is supported for different types of provided cast and crew.
    When no clan is provided and an unknown cast and/or crew are provided as
    Mappings then Structor may create custom clan from the names given by the
    cast and/or crew keys(). Subclasses may override this behavior by raising
    an exception for unknown or custom clans.


    Inherited Properties:
        data (NamedTuple): fields are named instances of CESR primitives
        clan (type[NamedTuple]): class reference of .data's class
        cast (NamedTuple): CESR primitive class references of .data's primitive
            instances
        crew (NamedTuple): named qb64 values of .data's primitive instances
        qb64 (str): concatenated data values as qb64 str of data's primitives
        qb64b (bytes): concatenated data values as qb64b  of data's primitives
        qb2 (bytes): concatenated data values as qb2 bytes of data's primitives
        said (str): qb64 said given .saids given .saids as saidive .data.d.qb64
            primary said field value if any. None otherwise
            primary has same label as zeroth item in .saids
        saidb (bytes): qb64b said given .saids as saidive fields .data.d.qb64b
        saidive (bool): True means compute SAID(s) for toplevel fields in .saids
            False means do not compute SAIDs
        saids (dict):   default saidive fields at top-level.
            Assumes .mad already in most compact form.
            Each key is label of saidive field.
            Each value is default primitive code of said digest
                value to be computed from serialized dummied .mad
        dummy (str): char used to dummy saidive fields when computing said

    Methods:

    Hidden:
        _data (NamedTuple): named CESR primitive instances

        Example:
            dig = 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'
            diger = Diger(qb64=dig)
            data = SealDigest(d=diger)
            name = SealDigest.__name__

            sealer = Sealer(data=data)
            assert sealer.data == data
            assert sealer.clan == SealDigest
            assert sealer.name == SealDigest.__name__
            assert sealer.cast == SealDigest(d=Castage(Diger))
            assert sealer.crew == SealDigest(d=dig)
            assert sealer.asdict == data._asdict() ==sealer.crew._asdict()
    """
    Clans = SClanDom  # known namedtuple clans. Override in subclass with non-empty
    Casts = SCastDom  # known namedtuple casts. Override in subclass with non-empty
    # Create .Names dict that maps clan/cast fields names to its namedtuple
    # class type name so can look up a know clan or cast given a matching set
    # of either field names from a namedtuple or keys from a dict.
    Names = {tuple(clan._fields): clan.__name__ for clan in Clans}

    # map clan names to counter code for ser/des as counted group
    ClanCodens = dict()
    ClanCodens[SClanDom.SealDigest.__name__] = Codens.DigestSealSingles
    ClanCodens[SClanDom.SealRoot.__name__] = Codens.MerkleRootSealSingles
    ClanCodens[SClanDom.SealEvent.__name__] = Codens.SealSourceTriples
    ClanCodens[SClanDom.SealSource.__name__] = Codens.SealSourceCouples
    ClanCodens[SClanDom.SealLast.__name__] = Codens.SealSourceLastSingles
    ClanCodens[SClanDom.SealBack.__name__] = Codens.BackerRegistrarSealCouples
    ClanCodens[SClanDom.SealKind.__name__] = Codens.TypedDigestSealCouples
    ClanCodens[SClanDom.SealNonce.__name__] = Codens.NonceSealSingles

    # map counter code to clan name for ser/des as counted group
    CodenClans = { val: key for key, val in ClanCodens.items()}  # invert dict


    def __init__(self, *pa, **kwa):
        """Initialize instance


        Inherited Parameters:
            data (NamedTuple): fields are named primitive instances for .data
                Given data can derive clan, cast, crew, qb64, and qb2
            clan (type[NamedTuple]): provides class reference for generated .data
                when data missing.
            cast (NamedTuple | dict | Iterable): each value provides CESR
                primitive subclass reference used to create primitive instances
                for generating .data. Can be used to infer namedtuple type of
                .data when data and clan missing. Takes precendence over crew.
            crew (NamedTuple | dict | Iterable): each value provides qb64 value
                of primitive for generating .data with .cast when data missing.
                Can be used to infer namedtuple type of .data when data and clan
                missing.
            qb64 (str | bytes | bytearray): concatenation of qb64 data values to
                generate .data with data and crew missing.
            qb2 (bytes | bytearray): concatenation of qb2 data values to generate
                .data when data and crew and qb64 missing.
            strip (bool): False means do not strip each value from qb64 or qb2.
                    Default is False.
                True means if qb64 or qb2 are bytearray then strip
                    contained concatenated data values. Enables parser
                    to extract data fields from front of CESR stream."""
        super(Sealer, self).__init__(*pa, **kwa)

        if self.clan not in self.Clans:
            raise InvalidValueError("Unrecognized clan={self.clan}")


class Blinder(Structor):
    """Blinder is Structor subclass each instance holds a namedtuple .data of
    named values belonging to some blinded state attribute.

    Typical use case is for ACDC blinded state attribute for blindable state
    registry for TEL for ACDC to unblind the state attribute via a message
    attachment. Supports both BlindState and BoundState blinded state.
    Could be used for any blinded state that is bound to a SAID provided in the
    `d` field.

    The field names for blind state are: 'd' 'u' 'td' 'ts'
    The field names for blind bound state are: 'd' 'u' 'td' 'ts' 'bn' 'bd'

    Blinder could be extended to support other struct field sets as long as there
    is a corresponding CESR group code to indicate the type of struct.

    See Structor class for more details.

    Inherited Class Attributes:
        Clans (type[Namedtuple]): each value is known NamedTuple class keyed
            by its own field names (tuple). Enables easy query of its values() to
            find known data types given field names tuple.
        Casts (NamedTuple): each value is primitive class of cast keyed by fields
            names of the associated NamedTuple class in .Clans. Enables finding
            known primitive classes given NamedTuple class of clan or instance
            of cast or crew.
        Names (dict):  maps tuple of clan/cast fields names to its namedtuple
                       class type name so can look up a know clan or cast
                       given a matching tuple
        ClanCodens (dict): map of clan namedtuple to counter code name for
                           ser/des as group
        CodenClans (dict): map of counter code name to clan named tuple for
                           ser/des as group
        Saidive (bool): default for top level:
                       True means compute SAID(s) for toplevel fields in .saids
                       False means do not compute SAIDs
        Saids (dict):  default saidive fields at top-level. Assumes .mad already
            in most compact form.
            Each key is label of saidive field.
            Each value is default primitive code of said digest value to be
                computed from serialized dummied .mad
        Dummy (str): dummy character for computing SAIDs

    Class Attributes:
        Tier (str): Tierage value used to compute blinding factor with Salter

    When known casts are provided in .Clans/.Casts then more flexible creation
    is supported for different types of provided cast and crew.
    When no clan is provided and an unknown cast and/or crew are provided as
    Mappings then Structor may create custom clan from the names given by the
    cast and/or crew keys(). Subclasses may override this behavior by raising
    an exception for unknown or custom clans.


    Inherited Properties:
        data (NamedTuple): fields are named instances of CESR primitives
        clan (type[NamedTuple]): class reference of .data's class
        cast (NamedTuple): CESR primitive class references of .data's primitive
            instances
        crew (NamedTuple): named qb64 values of .data's primitive instances
        qb64 (str): concatenated data values as qb64 str of data's primitives
        qb64b (bytes): concatenated data values as qb64b  of data's primitives
        qb2 (bytes): concatenated data values as qb2 bytes of data's primitives
        said (str): qb64 said given .saids given .saids as saidive .data.d.qb64
            primary said field value if any. None otherwise
            primary has same label as zeroth item in .saids
        saidb (bytes): qb64b said given .saids as saidive fields .data.d.qb64b
        saidive (bool): True means compute SAID(s) for toplevel fields in .saids
            False means do not compute SAIDs
        saids (dict):   default saidive fields at top-level.
            Assumes .mad already in most compact form.
            Each key is label of saidive field.
            Each value is default primitive code of said digest
                value to be computed from serialized dummied .mad
        dummy (str): char used to dummy saidive fields when computing said


    Properties:
        blid (str): alias of .said property
        blidb (bytes): alias .saidb property
        ue (str): qb64 uuid of BlindState CESR .data.u 'u' field
        ueb (bytes): qb64b uuid of BlindState CESR .data.u 'u' field
        uuid (str): qb64 uuid of BlindState CESR .data.u 'u' field (deprecated)
        uuidb (bytes): qb64b uuid of BlindState CESR .data.u 'u' field (deprecated)
        acdc (str): qb64 transaction acdc said or empty of
            BlindState CESR .data.td 'td' field
        acdcb (bytes): qb64b transaction acdc said of
            BlindState CESR .data.td 'td' field
        state (str):  transaction state string of
            BlindState CESR .data.ts 'ts' field
        stateb (bytes): transaction state string of
            BlindState CESR .data.ts 'ts' field
        bsn (int): bound key state sequence number of issuees key state at
            time of update
            BoundState CESR .data.bn 'bn' field
        bnh (str): bound key state  hex sequence number of issuees key state
            at time of update
            BoundState CESR .data.bn 'bn' field
        bnhb (bytes): bound key state hex sequence number of issuees key
            state at time of update
            BoundState CESR .data.bn 'bn' field
        bd (str): qb64 bound key state said  of issuee at time of update
            BoundState CESR .data.bd 'bd' field
        bdb (bytes): qb64b bound key state said of issuee at time of update
            BoundState CESR .data.bd 'bd' field

    Methods:

    Hidden:
        _data (namedtuple): named CESR primitive instances
        _cast (namedtuple): named Castage instances
        _saids (dict): default top-level said fields and codes
        _saidive (bool): compute saids or not

        Example:
            sdig = 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'
            sdiger = Diger(qb64=dig)
            noncer = Noncer(code=NonceDex.Salt_256)
            adig = 'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ'
            adiger = Diger(qb64=adig)
            labeler = Labeler(text="issued")
            data = BlindState(d=sdiger, u=noncer, td=adiger, ts=labeler)
            name = BlindState.__name__

            blinder = Blinder(data=data)
            assert blinder.data == data
            assert blinder.clan == BlindState
            assert blinder.name == BlindState.__name__
            assert blinder.cast == BlindState(d=Castage(Diger),
                    u=Castage(Noncer, 'nonce'),
                    td=Castage(Noncer, 'nonce'),
                    ts=Castage(Labeler, 'text'))
            assert blinder.crew == BlindState(d=sdig,
                u=noncer.nonce,
                td=adig,
                ts=labeler.text)
            assert blinder.asdict == data._asdict() == sealer.crew._asdict()
    """
    Clans = BSClanDom  # known namedtuple clans. Override in subclass to amend
    Casts = BSCastDom  # known namedtuple casts. Override in subclass to amend
    # Create .Names dict that maps clan/cast fields names to its namedtuple
    # class type name so can look up a know clan or cast given a matching set
    # of either field names from a namedtuple or keys from a dict.
    Names = {tuple(clan._fields): clan.__name__ for clan in Clans}

    # map clan names to counter code for ser/des as counted group
    ClanCodens = dict()
    ClanCodens[BSClanDom.BlindState.__name__] = Codens.BlindedStateQuadruples
    ClanCodens[BSClanDom.BoundState.__name__] = Codens.BoundStateSextuples

    # mapcounter code to clan name for ser/des as counted group
    CodenClans = { val: key for key, val in ClanCodens.items()}  # invert dict
    Saidive = True  # binded structors are saidive
    Tier = Tiers.low  # since used as blinding factor not authenticator

    @classmethod
    def makeUE(cls, raw=None, salt=None, sn=1, tier=None, slow=True):
        """Creates UE (unique entropy) salty nonce from provided parameters

        Returns:
            ue (str): blinding factor qb64

        Parameters:
            raw (bytes|None): raw bytes of 128 bit random crypto material as salt
            salt (str|None): qb64 of 128 bit random crypto material as salt
            sn (int): sequence number of blindable update message. Converted to
                Number.snh which is hex str no leading zeros
            tier (str|None): used to generate salt when not provided
            slow (bool): True means use Argon2 slow hash derivation at tier
                         False means use Blake3 KDF mode
        """
        tier = tier if tier is not None else cls.Tier
        salter = Salter(raw=raw, qb64=salt, tier=tier, slow=slow)
        path = Number(num=sn).snh
        return Noncer(raw=salter.stretch(path=path, slow=slow),
                      code=NonceDex.Salt_256).qb64


    @classmethod
    def blind(cls, *, raw=None, salt=None, sn=1, acdc='', state='',
              bound=False, bsn=0, bd='', tier=None, slow=True,):
        """Creates blinded blinder by generating blinding factor uuid given:
           either raw or salt as shared secret if both None then generate salt
           sn of blindable update event,
           acdc said (may be empty for placeholder
           state string (may be empty for placeholder)
           tier for generator salt when not provided

        Returns:
            blinder (Blinder): blinded blinder

        Parameters:
            raw (bytes|None): raw bytes of 128 bit random crypto material as salt
                              used to derive ue
            salt (str|None): qb64 of 128 bit random crypto material as salt
                             used to derive ue
            sn (int): sequence number of blindable update message. Converted to
                Number.snh which is hex str no leading zeros, used as the
                derivation path to generate uuid
            acdc (str): qb64 said of associated acdc (trans event acdc).
                Allows empty str for placeholder
            state (str): state string value.
                Allows empty str for placeholder
            bound (bool): True means use BoundState
                False means use BlindState default
            bsn (int): bound sequence number of latest key event of issuee at
                time of state update as (cross anchor)
                when bound==True and bsaid is not empty
                when bsaid is empty then bsn must be 0 as placeholder
            bd (str): bound key event said of latest issuee key event at
                time of state update as (cross anchor)
                    when bound==True and bsaid is not empty
                Empty string means placeholder and bsn must be 0
            tier (str|None): used to generate uuid
            slow (bool): True means use Argon2 slow hash derivation at tier
                         False means use Blake3 KDF mode
        """
        ue = cls.makeUE(raw=raw, salt=salt, sn=sn, tier=tier, slow=slow)

        if bound:
            crew = BoundState(d="", u=ue, td=acdc, ts=state, bn=bsn, bd=bd)
        else:
            crew = BlindState(d="", u=ue, td=acdc, ts=state)
        return cls(crew=crew, makify=True, saidive=True)


    @classmethod
    def unblind(cls, said, *, ue=None, acdc="", states=None,
                raw=None, salt=None, sn=1, bound=False, bounds=None,
                tier=None, slow=True):
        """Creates unblinded blinder given said, uuid, acdc said, and states
        list of possible state values. Always attempts to unblind against the
        empty placeholder "" state event wehen not already in states. Always
        attempts to unblind against the empty acdc placeholder "" in addition
        to the provided acdc SAID.

        unblind is agnostic about what the SAID provided by the acdc value is a
        SAID of, not only an ACDC SAID. Blinder may therefore be used for other
        applications where a blinded committment to so content is desirable.

        Returns:
            blinder (Blinder): unblinded blinder (.crew) when possbile
                               otherwise returns None

        Parameters:
            said (str): qb64 said of blinded blinder
            ue (str|None): qb64 blinding unique entropy hierarchically derived
                from blindable update sn and salty nonce
            acdc (str): qb64 said of associated acdc (trans event acdc)
            states (list[str]|None): list of possible state value string
            raw (bytes|None): random crypto material as salt
                used to create uuid when provided uuid is None
            salt (str|None): qb64 of 128 bit random salt
                used to create uuid when provided uuid is None
                and raw is none
            sn (int): sequence number of blindable update message. Converted to
                Number.snh which is hex str no leading zeros, used as the
                derivation path to create uuid when provided uuid is None
            bound (bool): True means use BoundState
                False means use BlindState default
            bounds (list[tuple[bsn, bd]]): possible (bsn, bd) pairs to try in
                computing possible bound blinded state where:
                bsn (int): possible bound issuee key event sequence number
                bd (str): bound issuee key event SAID qb64
            tier (str|None): used to create uuid when provided uuid is None
            slow (bool): True means use Argon2 slow hash derivation at tier
                         False means use Blake3 KDF mode


        Tests possible combinations of empty acdc, provided acdc,  with
        empty state string plus all states strings provided by states to find
        and unblinded blinder that verifies against the provided said and uuid.
        Empty combinations for placeholder blinder
        """
        if ue is None:  # rederive ue  from salt or raw and sn
            if salt is None and raw is None:
                raise InvalidValueError(f"Missing {salt=} and {raw=}")
            ue = cls.makeUE(raw=raw, salt=salt, sn=sn, tier=tier, slow=slow)

        acdcs = [acdc]
        if "" not in acdcs:
            acdcs.append('')
        states = list(states) if states is not None else []
        if "" not in states:
            states.append("")

        if bound:
            bounds = list(bounds) if bounds is not None else [(0, '')]
            if (0, '') not in bounds:
                bounds.append((0, ''))

            for bsn, bd in bounds:
                # bn = f"{bsn:x}"  # numh respects ints now
                for td in acdcs:
                    for ts in states:
                        crew = BoundState(d="", u=ue, td=td, ts=ts, bn=bsn, bd=bd)
                        blinder = cls(crew=crew, makify=True, saidive=True)
                        if blinder.crew.d == said:
                            return blinder

        else:
            for td in acdcs:
                for ts in states:
                    crew = BlindState(d="", u=ue, td=td, ts=ts)
                    blinder = cls(crew=crew, makify=True, saidive=True)
                    if blinder.crew.d == said:
                        return blinder
        return None


    def __init__(self, saidive=True, **kwa):
        """Initialize instance

        Inherited Parameters:  (see Structor)
            data (NamedTuple): fields are named primitive instances for .data
                Given data can derive clan, cast, crew, qb64, and qb2
            clan (type[NamedTuple]): provides class reference for generated .data
                when data missing.
            cast (NamedTuple | dict | Iterable): each value provides CESR
                primitive subclass reference used to create primitive instances
                for generating .data. Can be used to infer namedtuple type of
                .data when data and clan missing. Takes precendence over crew.
            crew (NamedTuple | dict | Iterable): each value provides qb64 value
                of primitive for generating .data with .cast when data missing.
                Can be used to infer namedtuple type of .data when data and clan
                missing.
            qb64b (str|bytes|bytearray|None): concatenation of qb64b data values to
                generate .data with data and crew missing.
            qb64 (str|bytes|bytearray|None): alias for qb64b
            qb2 (bytes|bytearray|None): concatenation of qb2 data values to generate
                .data when data and crew and qb64 missing.
            strip (bool): False means do not strip each value from qb64 or qb2.
                Default is False. True means if qb64 or qb2 are bytearray then
                strip contained concatenated data values. Else convert qb64 or
                qb2 to bytearray so can strip inplace. Enables parser to extract
                data fields from front of CESR stream when stream is bytearray.
            makify (bool): True means compute saids when .saidive
                           False means do not comput saids even when .saidive
            verify (bool): True means verify serialization against mad.
                           False means do not verify
            saids (dict):   default saidive fields at top-level.
                          Assumes .mad already in most compact form.
                          Each key is label of saidive field.
                          Each value is default primitive code of said digest
                              value to be computed from serialized dummied .mad
            saidive (bool): True means compute SAID(s) for toplevel fields in .saids
                        False means do not compute SAIDs
        """
        super(Blinder, self).__init__(saidive=saidive, **kwa)

        if self.clan not in self.Clans:
            raise InvalidValueError("Unrecognized clan={self.clan}")


    @property
    def blid(self):
        """blid property getter (alias of .said)

        Returns:
            blid (str): qb64 blid of BlindState CESR .data.d 'd' field
        """
        return self.said


    @property
    def blidb(self):
        """blidb property getter (alias of .saidb)

        Returns:
            blidb (bytes): qb64b blid of BlindState CESR .data.d 'd' field
        """
        return self.saidb

    @property
    def ue(self):
        """ue unique entropy property getter

        alias of uuid

        Returns:
            ue (str): ue (unique entropy) of BlindState CESR .data.u 'u' field
        """
        return self.data.u.nonce


    @property
    def ueb(self):
        """ueb unique entropy property getter

        alias of uuidb

        Returns:
            ueb (bytes): qb64b ue (unique entropy) of BlindState
                        CESR .data.u 'u' field
        """
        return self.data.u.nonceb


    @property
    def uuid(self):
        """uuid property getter

        alias of ue

        Returns:
            uuid (str): uuid of BlindState CESR .data.u 'u' field
        """
        return self.data.u.nonce


    @property
    def uuidb(self):
        """uuidb property getter

        alias of ueb

        Returns:
            uuidb (bytes): qb64b uuid of BlindState CESR .data.u 'u' field
        """
        return self.data.u.nonceb


    @property
    def acdc(self):
        """acdc property getter

        Returns:
            acdc (str): qb64 transaction acdc said or empty of
                BlindState CESR .data.td 'td' field"""
        return self.data.td.nonce


    @property
    def acdcb(self):
        """acdcb property getter

        Returns:
            acdcb (bytes): qb64b transaction acdc said of
                BlindState CESR .data.td 'td' field"""
        return self.data.td.nonceb


    @property
    def state(self):
        """state property getter

        Returns:
            state (str):  transaction state string of
                BlindState CESR .data.ts 'ts' field"""
        return self.data.ts.text


    @property
    def stateb(self):
        """stateb property getter

        Returns:
            stateb (bytes): transaction state string of
                BlindState CESR .data.ts 'ts' field"""
        return self.data.ts.text.encode()


    @property
    def bsn(self):
        """bsn property getter

        Returns:
            bsn (int): bound key state sequence number of issuees key state at
                time of update
                BoundState CESR .data.bn 'bn' field"""
        return self.data.bn.sn if self.clan is BoundState else None


    @property
    def bnh(self):
        """bnh property getter

        Returns:
            bnh (str): bound key state  hex sequence number of issuees key state
                at time of update
                BoundState CESR .data.bn 'bn' field"""
        return self.data.bn.snh if self.clan is BoundState else None

    @property
    def bnhb(self):
        """bnhb property getter

        Returns:
            bnhb (bytes): bound key state hex sequence number of issuees key
                state at time of update
                BoundState CESR .data.bn 'bn' field"""
        return self.data.bn.snh.encode() if self.clan is BoundState else None


    @property
    def bd(self):
        """bd property getter

        Returns:
            bd (str): qb64 bound key state said  of issuee at time of update
                BoundState CESR .data.bd 'bd' field"""
        return self.data.bd.nonce if self.clan is BoundState else None


    @property
    def bdb(self):
        """bdb property getter

        Returns:
            bdb (bytes): qb64b bound key state said of issuee at time of update
                BoundState CESR .data.bd 'bd' field"""
        return self.data.bd.nonceb if self.clan is BoundState else None


class Mediar(Structor):
    """Mediar is Structor subclass each instance holds a namedtuple .data of
    named values belonging to IANA media type media quadrule with blindable SAID
    (BLID)

    See Structor class for more details.

    Inherited Class Attributes:
        Clans (type[Namedtuple]): each value is known NamedTuple class keyed
            by its own field names (tuple). Enables easy query of its values() to
            find known data types given field names tuple.
        Casts (NamedTuple): each value is primitive class of cast keyed by fields
            names of the associated NamedTuple class in .Clans. Enables finding
            known primitive classes given NamedTuple class of clan or instance
            of cast or crew.
        Names (dict):  maps tuple of clan/cast fields names to its namedtuple
                       class type name so can look up a know clan or cast
                       given a matching tuple
        ClanCodens (dict): map of clan namedtuple to counter code name for
                           ser/des as group
        CodenClans (dict): map of counter code name to clan named tuple for
                           ser/des as group
        Saidive (bool): default for top level:
                       True means compute SAID(s) for toplevel fields in .saids
                       False means do not compute SAIDs
        Saids (dict):  default saidive fields at top-level. Assumes .mad already
            in most compact form.
            Each key is label of saidive field.
            Each value is default primitive code of said digest value to be
                computed from serialized dummied .mad
        Dummy (str): dummy character for computing SAIDs

    Class Attributes:

    When known casts are provided in .Clans/.Casts then more flexible creation
    is supported for different types of provided cast and crew.
    When no clan is provided and an unknown cast and/or crew are provided as
    Mappings then Structor may create custom clan from the names given by the
    cast and/or crew keys(). Subclasses may override this behavior by raising
    an exception for unknown or custom clans.


    Inherited Properties:
        data (NamedTuple): fields are named instances of CESR primitives
        clan (type[NamedTuple]): class reference of .data's class
        cast (NamedTuple): CESR primitive class references of .data's primitive
            instances
        crew (NamedTuple): named qb64 values of .data's primitive instances
        qb64 (str): concatenated data values as qb64 str of data's primitives
        qb64b (bytes): concatenated data values as qb64b  of data's primitives
        qb2 (bytes): concatenated data values as qb2 bytes of data's primitives
        said (str): qb64 said given .saids given .saids as saidive .data.d.qb64
            primary said field value if any. None otherwise
            primary has same label as zeroth item in .saids
        saidb (bytes): qb64b said given .saids as saidive fields .data.d.qb64b
        saidive (bool): True means compute SAID(s) for toplevel fields in .saids
            False means do not compute SAIDs
        saids (dict):   default saidive fields at top-level.
            Assumes .mad already in most compact form.
            Each key is label of saidive field.
            Each value is default primitive code of said digest
                value to be computed from serialized dummied .mad
        dummy (str): char used to dummy saidive fields when computing said

    Properties:
        ue (str): qb64 unique entropy of TypeMedia CESR .data.u.qb64 'u' field
        ueb (bytes): qb64b unique entropy of TypeMedia CESR .data.u.qb64b 'u' field
        uuid (str): qb64 of TypeMedia CESR .data.u.qb64 'u' field
        uuidb (bytes): qb64b of TypeMedia CESR .data.u.qb64b 'u' field
        mt (str): media type string TypeMedia  .data.mt.text 'mt' field
        mtb (bytes): media tytpe as bytes TypeMedia .data.mt.text 'mt' field
        mv (str):  media value string TypeMedia .data.mv.text 'mv' field
        mvb (bytes): media value as bytes TypeMedia .data.mv.text  'mv' field

    Methods:

    Hidden:
        _data (namedtuple): named CESR primitive instances
        _cast (namedtuple): named Castage instances
        _saids (dict): default top-level said fields and codes
        _saidive (bool): compute saids or not

    """
    Clans = TMClanDom  # known namedtuple clans. Override in subclass with non-empty
    Casts = TMCastDom  # known namedtuple casts. Override in subclass with non-empty
    # Create .Names dict that maps clan/cast fields names to its namedtuple
    # class type name so can look up a know clan or cast given a matching set
    # of either field names from a namedtuple or keys from a dict.
    Names = {tuple(clan._fields): clan.__name__ for clan in Clans}

    # map clan names to counter code for ser/des as counted group
    ClanCodens = dict()
    ClanCodens[TMClanDom.TypeMedia.__name__] = Codens.TypedMediaQuadruples

    # mapcounter code to clan name for ser/des as counted group
    CodenClans = { val: key for key, val in ClanCodens.items()}  # invert dict
    Saidive = True  # Mediars are saidive so they can be blinded


    def __init__(self, saidive=True, **kwa):
        """Initialize instance

        Inherited Parameters:  (see Structor)
            data (NamedTuple): fields are named primitive instances for .data
                Given data can derive clan, cast, crew, qb64, and qb2
            clan (type[NamedTuple]): provides class reference for generated .data
                when data missing.
            cast (NamedTuple | dict | Iterable): each value provides CESR
                primitive subclass reference used to create primitive instances
                for generating .data. Can be used to infer namedtuple type of
                .data when data and clan missing. Takes precendence over crew.
            crew (NamedTuple | dict | Iterable): each value provides qb64 value
                of primitive for generating .data with .cast when data missing.
                Can be used to infer namedtuple type of .data when data and clan
                missing.
            qb64b (str|bytes|bytearray|None): concatenation of qb64b data values to
                generate .data with data and crew missing.
            qb64 (str|bytes|bytearray|None): alias for qb64b
            qb2 (bytes|bytearray|None): concatenation of qb2 data values to generate
                .data when data and crew and qb64 missing.
            strip (bool): False means do not strip each value from qb64 or qb2.
                Default is False. True means if qb64 or qb2 are bytearray then
                strip contained concatenated data values. Else convert qb64 or
                qb2 to bytearray so can strip inplace. Enables parser to extract
                data fields from front of CESR stream when stream is bytearray.
            makify (bool): True means compute saids when .saidive
                           False means do not comput saids even when .saidive
            verify (bool): True means verify serialization against mad.
                           False means do not verify
            saidive (bool): True means compute SAID(s) for toplevel fields in .saids
                            False means do not compute SAIDs
            saids (dict):   default saidive fields at top-level.
                          Assumes .mad already in most compact form.
                          Each key is label of saidive field.
                          Each value is default primitive code of said digest
                              value to be computed from serialized dummied .mad
        """
        super(Mediar, self).__init__(saidive=saidive, **kwa)

        if self.clan not in self.Clans:
            raise InvalidValueError("Unrecognized clan={self.clan}")

    @property
    def ue(self):
        """ue unique entropy property getter

        alias of uuid

        Returns:
            ue (str): ue (unique entropy) of BlindState CESR .data.u 'u' field
        """
        return self.data.u.nonce


    @property
    def ueb(self):
        """ueb unique entropy property getter

        alias of uuidb

        Returns:
            ueb (bytes): qb64b ue (unique entropy) of BlindState
                        CESR .data.u 'u' field
        """
        return self.data.u.nonceb


    @property
    def uuid(self):
        """uuid property getter

        Returns:
            uuid (str): uuid of TypeMedia CESR .data.u 'u' field"""
        return self.data.u.nonce


    @property
    def uuidb(self):
        """uuidb property getter

        Returns:
            uuidb (bytes): qb64b uuid of TypeMedia CESR .data.u 'u' field"""
        return self.data.u.nonceb


    @property
    def mt(self):
        """mt property getter

        Returns:
            mt (str): media type string TypeMedia  .data.mt.text 'mt' field"""
        return self.data.mt.text


    @property
    def mtb(self):
        """mtb property getter

        Returns:
            mtb (bytes): media type as  bytes TypeMedia .data.mt.text 'mt' field"""
        return self.data.mt.text.encode()


    @property
    def mv(self):
        """mv property getter

        Returns:
            mv (str): media value string TypeMedia .data.mv.text 'mv' field"""
        return self.data.mv.text


    @property
    def mvb(self):
        """mvb property getter

        Returns:
            mvb (bytes): media value as bytes TypeMedia .data.mv.text 'mv' field"""
        return self.data.mv.text.encode()


class Blager(Structor):
    """Blager (blind ager) is Structor subclass each instance holds a namedtuple
    .data of named values belonging to a blindable leaf of a proof-of-age SIT.
    The data structure use a typed attribute block (TAB) namedtuple class to
    enable ser/des by looking up the tab field value and translating that into
    the appropriate namedtuple class.

    Typical use case is for proof-of-age SIT to create leaves that provide blinded
    threshold of person's age at at given date for a given age threshold.

    The field names for blindable age are : 'tab' 'blid' 'ue' 'date' 'age' 'met'

    Ager could be extended to support other TAB namedtuple classes.

    See Structor class for more details.

    Inherited Class Attributes:
        Clans (type[Namedtuple]): each value is known NamedTuple class keyed
            by its own field names (tuple). Enables easy query of its values() to
            find known data types given field names tuple.
        Casts (NamedTuple): each value is primitive class of cast keyed by fields
            names of the associated NamedTuple class in .Clans. Enables finding
            known primitive classes given NamedTuple class of clan or instance
            of cast or crew.
        Names (dict):  maps tuple of clan/cast fields names to its namedtuple
                       class type name so can look up a know clan or cast
                       given a matching tuple
        ClanCodens (dict): map of clan namedtuple to counter code name for
                           ser/des as group
        CodenClans (dict): map of counter code name to clan named tuple for
                           ser/des as group
        Saidive (bool): default for top level:
                       True means compute SAID(s) for toplevel fields in .saids
                       False means do not compute SAIDs
        Saids (dict):  default saidive fields at top-level. Assumes .mad already
            in most compact form.
            Each key is label of saidive field.
            Each value is default primitive code of said digest value to be
                computed from serialized dummied .mad
        Dummy (str): dummy character for computing SAIDs

    Class Attributes:
        Tier (str): Tierage value used to compute blinding factor with Salter

    When known casts are provided in .Clans/.Casts then more flexible creation
    is supported for different types of provided cast and crew.
    When no clan is provided and an unknown cast and/or crew are provided as
    Mappings then Structor may create custom clan from the names given by the
    cast and/or crew keys(). Subclasses may override this behavior by raising
    an exception for unknown or custom clans.


    Inherited Properties:
        data (NamedTuple): instance whose fields are named instances of CESR primitives
        clan (type[NamedTuple]): .data's namedtuple class, class object reference
        cast (NamedTuple | None): values are Castage instances that each provide
            CESR primitive class references and primitive init parameters
            used to initialize .data's primitive instances.
        crew (NamedTuple): instance with .qb64 serialized values of .data's CESR
            primitives where data.x = Matter(qb64=crew.x).
            Use crew to deserialize values provided in qb64 form.
            Use cast to convert crew values to data CESR/Matter instance values
            when need Matter init parameter besides qb64. Clan holds class.
        gang (NamedTuple): instance of with .qb64 of data field values.
            Does not cast with .ipn from castage, plain returns crew as if .cast
            had been created with naive so no special init parameter name casting.
        asdict (dict): .crew._asdict() as a field value map (dict) with
                serialized values of the data value Matter instances whose
                serializations respect the .cast Castage.ipn serialization formats
        qb64 (str): concatenated data values as qb64 str of data's primitives
        qb64b (bytes): concatenated data values as qb64b  of data's primitives
        qb2 (bytes): concatenated data values as qb2 bytes of data's primitives
        said (str): qb64 said given .saids given .saids as saidive .data.d.qb64
            primary said field value if any. None otherwise
            primary has same label as zeroth item in .saids
        saidb (bytes): qb64b said given .saids as saidive fields .data.d.qb64b
        saidive (bool): True means compute SAID(s) for toplevel fields in .saids
            False means do not compute SAIDs
        saids (dict):   default saidive field labels and codes at top-level.
            Assumes .mad already in most compact form.
            Each key is label of saidive field.
            Each value is default primitive code of said digest algo for field
                value to be computed from serialized dummied .mad
        dummy (str): char used to dummy saidive fields when computing said


    Properties:
        tab (str): value of tab field which indexes its .data namedtuple class
        tabb (bytes): value of tab field which indexes its .data namedtuple class
        blid (str): alias of .said property
        blidb (bytes): alias .saidb property
        ue (str): qb64 uuid of BlindState CESR .data.u 'u' field
        ueb (bytes): qb64b uuid of BlindState CESR .data.u 'u' field



    Methods:

    Hidden:
        _data (namedtuple): named CESR primitive instances
        _cast (namedtuple): named Castage instances
        _saids (dict): default top-level said fields and codes
        _saidive (bool): compute saids or not

        Example:

    """
    Saidive = True  # BlindAge structors are saidive
    Saids = dict(blid=DigDex.Blake3_256)
    Tier = Tiers.low  # since used as blinding factor not authenticator

    @classmethod
    def makeUE(cls, raw=None, salt=None, date=None, age=None, tier=None, slow=False):
        """Creates 256 bit, (32 byt3) UE (unique entropy) salty nonce from
        provided parameters

        Returns:
            ue (str): blinding factor qb64 (256 bit 32 byte)

        Parameters:
            raw (bytes|None): raw bytes of 128 bit random crypto material as salt
                              used to derive ue
            salt (str|None): qb64 of 128 bit random crypto material as salt
                             used to derive ue when raw not provided
            date (str): threshold date as legal date Dater.ls string 'YYYY-MM-DD'
            age (str): threshold age as Number.snh which is hex str
                        no leading zeros
            tier (str|None): used to generate salt when not provided
            slow (bool): True means use Argon2 slow hash derivation at tier
                         False means use Blake3 KDF mode
        """
        tier = tier if tier is not None else cls.Tier
        salter = Salter(raw=raw, qb64=salt, tier=tier, slow=slow)
        path = f"{date}.{age}"
        return Noncer(raw=salter.stretch(path=path, slow=slow),
                      code=NonceDex.Salt_256).qb64


    @classmethod
    def blind(cls, *, raw=None, salt=None, date=None, age=None, met=None,
                      tier=None, slow=False):
        """Creates blinded ager from derived blinding factor ue where ue is
        derived from shared secret provided via either raw or salt and path
        parameters date and age where:
            date is date of age threshold evaluation,
            age is age threshold
        The derivation algorithm is given by:
           tier is Argon2 hardness when slow
           slow is derivation algorithm, when True then use Argon2,
               Else Blake3 kdf mode

        Returns:
            ager (Ager): blinded ager

        Parameters:
            raw (bytes|None): raw bytes of 128 bit random crypto material as salt
                              used to derive ue
            salt (str|None): qb64 of 128 bit random crypto material as salt
                             used to derive ue when raw not provided
            date (str): threshold date as legal date, Dater.ls string 'YYYY-MM-DD'
            age (str): threshold age as Number.snh, hex str no leading zeros
            met (str): threshold met state as 'yea' or 'nay' or '' for True or False
                        or empty respectively.
                        BTStates.yea or BTStates.nay or BTStates.empty.
                        When empty then blinded ager serves as placeholder
                        whose presence is meant to defeat correlation
                        based on absence or presense of a leaf at a given date.
            tier (str|None): used to generate uuid
            slow (bool): True means use Argon2 slow hash derivation at tier
                         False means use Blake3 KDF mode
        """
        ue = cls.makeUE(raw=raw, salt=salt, date=date, age=age, tier=tier, slow=slow)

        crew = BlindAge(tab=Tabs.age, blid="", ue=ue, date=date, age=age, met=met)

        return cls(crew=crew, makify=True, saidive=True)  # clan from crew


    @classmethod
    def unblind(cls, said, *, raw=None, salt=None, ue=None, date=None, age=None,
                mets=None, tier=None, slow=False):
        """Creates unblinded bladger given said, raw or salt or ue, and
        date, age, and possible values for met.

        Always attempts to unblind against the empty '' placeholder value of met
        event when not included in mets.

        Returns:
            blager (Blager): unblinded blager when possbile
                             otherwise returns None

        Parameters:
            said (str): qb64 said (blid) of blinded blager
            raw (bytes|None): raw bytes of 128 bit random crypto material as salt
                              used to derive ue when ue not provided
            salt (str|None): qb64 of 128 bit random crypto material as salt
                             used to derive ue when both raw and ue not provided
            ue (str|None): qb64 blinding unique entropy hierarchically derived
                          from raw/salt and path from date and age (see makeUE)
            date (str): threshold date as legal date Dater.ls string 'YYYY-MM-DD'
            age (str): threshold age as Number.snh which is hex str
                        no leading zeros
            mets (list): possible met values from ("", "yea", "nay")
                        a value of '' empty means its a placeholder leaf at that
                        date and age
            tier (str|None): used to create uuid when provided uuid is None
            slow (bool): True means use Argon2 slow hash derivation at tier
                         False means use Blake3 KDF mode

        Tests possible combinations of provided  date and age with each met value
        to find unblinded blager that verifies against the provided said and ue.
        """
        if ue is None:  # rederive ue from raw or salt and date, age, met
            if salt is None and raw is None:
                raise InvalidValueError(f"Missing {salt=} and {raw=}")
            ue = cls.makeUE(raw=raw, salt=salt, date=date, age=age, tier=tier,
                            slow=slow)

        mets = list(mets) if mets is not None else []
        if "" not in mets:
            mets.append("")

        for met in mets:
            crew = BlindAge(tab=Tabs.age, blid="", ue=ue, date=date, age=age, met=met)
            blager = cls(crew=crew, makify=True, saidive=True)
            if blager.said == said:
                return blager
        return None


    def __init__(self, saidive=True, **kwa):
        """Initialize instance

        Inherited Parameters:  (see Structor)
            data (NamedTuple): fields are named primitive instances for .data
                Given data can derive clan, cast, crew, qb64, and qb2
            clan (type[NamedTuple]): provides class reference for generated .data
                when data missing.
            cast (NamedTuple | dict | Iterable): each value provides CESR
                primitive subclass reference used to create primitive instances
                for generating .data. Can be used to infer namedtuple type of
                .data when data and clan missing. Takes precendence over crew.
            crew (NamedTuple | dict | Iterable): each value provides qb64 value
                of primitive for generating .data with .cast when data missing.
                Can be used to infer namedtuple type of .data when data and clan
                missing.
            qb64b (str|bytes|bytearray|None): concatenation of qb64b data values to
                generate .data with data and crew missing.
            qb64 (str|bytes|bytearray|None): alias for qb64b
            qb2 (bytes|bytearray|None): concatenation of qb2 data values to generate
                .data when data and crew and qb64 missing.
            strip (bool): False means do not strip each value from qb64 or qb2.
                Default is False. True means if qb64 or qb2 are bytearray then
                strip contained concatenated data values. Else convert qb64 or
                qb2 to bytearray so can strip inplace. Enables parser to extract
                data fields from front of CESR stream when stream is bytearray.
            makify (bool): True means compute saids when .saidive
                           False means do not comput saids even when .saidive
            verify (bool): True means verify serialization against mad.
                           False means do not verify
            saids (dict):   default saidive fields at top-level.
                          Assumes .mad already in most compact form.
                          Each key is label of saidive field.
                          Each value is default primitive code of said digest
                              value to be computed from serialized dummied .mad
            saidive (bool): True means compute SAID(s) for toplevel fields in .saids
                        False means do not compute SAIDs
        """
        super().__init__(saidive=saidive, **kwa)

        if self.clan is not self.TClans.BlindAge:
            raise InvalidValueError("Invalid clan={self.clan} not BlindAge")

    @property
    def tab(self):
        """tab property getter

        Returns:
            tab (str): .data.tab.tag
        """
        return self.data.tab.tag


    @property
    def tabb(self):
        """tabb property getter

        Returns:
            tabb (bytes): .tab.encode()
        """
        return self.tab.encode()


    @property
    def blid(self):
        """blid property getter (alias of .said)

        Returns:
            blid (str): qb64 of BlindState CESR .data.blid 'blid' field
        """
        return self.said


    @property
    def blidb(self):
        """blidb property getter (alias of .saidb)

        Returns:
            blidb (bytes): qb64b of BlindState CESR .data.blid 'blidd' field
        """
        return self.saidb

    @property
    def ue(self):
        """ue unique entropy property getter

        Returns:
            ue (str): qb64 (unique entropy) of BlindAge CESR .data.ue 'ue' field
        """
        return self.data.ue.nonce


    @property
    def ueb(self):
        """ueb unique entropy property getter

        alias of uuidb

        Returns:
            ueb (bytes): qb64b (unique entropy) of BlindAge CESR .data.ue 'ue' field
        """
        return self.data.ue.nonceb

    @property
    def date(self):
        """date property getter

        Returns:
            date (str): .data.date.ld
        """
        return self.data.date.ld


    @property
    def dateb(self):
        """tabb property getter

        Returns:
            dateb (bytes): .date.encode()
        """
        return self.date.encode()


    @property
    def age(self):
        """age property getter int

        Returns:
            age (int): .data.age.num
        """
        return self.data.age.num


    @property
    def ageh(self):
        """ageh property getter hex str

        Returns:
            ageh (str): .data.age.numh
        """
        return self.data.age.numh


    @property
    def agehb(self):
        """agehb property getter  hex bytes

        Returns:
            agehb (bytes): .ageh.encode()
        """
        return self.ageh.encode()

    @property
    def met(self):
        """met property getter

        Returns:
            met (str): .data.met.text
        """
        return self.data.met.text


    @property
    def metb(self):
        """metb property getter

        Returns:
            metb (bytes): .met.encode()
        """
        return self.met.encode()


