# -*- encoding: utf-8 -*-
"""
tests.core.test_coring module

"""
import datetime
from dataclasses import dataclass, asdict, astuple
import hashlib
import json
from base64 import urlsafe_b64decode as decodeB64
from base64 import urlsafe_b64encode as encodeB64
from fractions import Fraction
from math import ceil

import blake3
import pysodium

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes

import pytest

from keri.kering import (EmptyMaterialError, RawMaterialError, ShortageError,
                         InvalidCodeSizeError, InvalidValueError, ValidationError,
                         InvalidVarRawSizeError, ConversionError, SoftMaterialError,
                         InvalidSoftError, InvalidCodeError, Version, Vrsn_1_0, Vrsn_2_0,
                         Protocols, Ilks, TraitDex, Kinds, versify)

from keri.help import sceil, intToB64, codeB64ToB2, DTS_BASE_0, DTS_BASE_1, Reld

from keri.core import (Saids, Tholder, Seqner, NumDex, Number, Decimer, DecDex,
                       Dater, Bexter, Texter, TagDex, Tagger, Ilker, Traitor,
                       Labeler, LabelDex, Truther, Verser, Versage,
                       Sizage, MtrDex, Matter, Verfer, Cigar, Saider,
                       DigDex, Diger, Prefixer, PreDex, Pather,
                       Noncer, NonceDex, MapDom, IceMapDom, SmallVrzDex,
                       LargeVrzDex, dumps, loads)


def test_icemapdom():
    """Test IceMapDom base dataclass"""

    @dataclass
    class TestIceMapDom(MapDom):
        """

        """
        xray: str = 'X'
        yankee: str = 'Y'
        zulu: str = 'Z'

        def __iter__(self):  # so value in dataclass not key in dataclass
            return iter(astuple(self))

    tmd = TestIceMapDom()

    assert 'X' in tmd
    assert 'Y' in tmd
    assert 'Z' in tmd

    assert tmd["xray"] == tmd.xray == 'X'
    assert tmd["yankee"] == tmd.yankee == 'Y'
    assert tmd["zulu"] == tmd.zulu == 'Z'


    tmd["xray"] = "x"
    assert tmd.xray == tmd["xray"] == "x"

    tmd["yankee"] = "y"
    assert tmd.yankee == tmd["yankee"] == "y"

    tmd["zulu"] = "z"
    assert tmd.zulu == tmd["zulu"] == "z"

    delattr(tmd, "zulu")  # deletes instance attribute
    assert tmd.zulu == "Z"  # so returns so class attribute default  value

    tmd["zulu"] = "z"
    assert tmd["zulu"] == "z"

    del tmd["zulu"]  # deletes instance attribute
    assert tmd.zulu == "Z"  # so returns so class attribute default  value

    # create dynamic attribute
    with pytest.raises(AttributeError):
        assert tmd.alpha == None

    with pytest.raises(IndexError):
        assert tmd["alpha"] == None

    tmd["alpha"] = "A"  # add new attribute but without default
    assert tmd.alpha == tmd["alpha"] == "A"

    del tmd["alpha"]  # deletes instance attribute and no class default

    with pytest.raises(AttributeError):
        assert tmd.alpha == "A"

    with pytest.raises(IndexError):
        assert tmd["alpha"] == "A"

    # another dynamic attribut but delattr instead of del
    with pytest.raises(AttributeError):
        assert tmd.beta == None

    with pytest.raises(IndexError):
        assert tmd["beta"] == None

    tmd["beta"] = "B"  # add new attribute but without default
    assert tmd.beta == tmd["beta"] == "B"

    delattr(tmd, "beta")  # deletes instance attribute and no class default

    with pytest.raises(AttributeError):
        assert tmd.beta == "B"

    with pytest.raises(IndexError):
        assert tmd["beta"] == "B"

    # attempt to delete non-existing
    with pytest.raises(IndexError):
        del tmd["gamma"]

    with pytest.raises(AttributeError):
        delattr(tmd, "gamma")

    """ Done Test"""


def test_mapcodex():
    """Test MapCodex base dataclass frozen"""


    @dataclass(frozen=True)
    class TestMapCodex(IceMapDom):
        """

        """
        xray: str = 'X'
        yankee: str = 'Y'
        zulu: str = 'Z'

        def __iter__(self):  # so value in dataclass not key in dataclass
            return iter(astuple(self))

    tmc = TestMapCodex()

    assert 'X' in tmc
    assert 'Y' in tmc
    assert 'Z' in tmc

    assert tmc.xray == tmc["xray"] == 'X'
    assert tmc.yankee == tmc["yankee"] == 'Y'
    assert tmc.zulu == tmc["zulu"] == 'Z'

    with pytest.raises(IndexError):
        tmc["xray"] = "x"

    with pytest.raises(AttributeError):
        tmc.xray = "x"

    with pytest.raises(IndexError):
        del tmc["xray"]

    with pytest.raises(AttributeError):
        delattr(tmc, "xray")

    with pytest.raises(IndexError):
        tmc["alpha"] = "A"

    with pytest.raises(AttributeError):
        tmc.alpha = "A"

    # attempt to delete non-existing
    with pytest.raises(IndexError):
        del tmc["gamma"]

    with pytest.raises(AttributeError):
        delattr(tmc, "gamma")

    """ Done Test"""


def test_matter_class():
    """
    Test Matter class attributes
    """
    assert Matter.Codex == MtrDex

    assert Matter.Pad == '_'

    assert Matter.Codes == \
    {
        'Ed25519_Seed': 'A',
        'Ed25519N': 'B',
        'X25519': 'C',
        'Ed25519': 'D',
        'Blake3_256': 'E',
        'Blake2b_256': 'F',
        'Blake2s_256': 'G',
        'SHA3_256': 'H',
        'SHA2_256': 'I',
        'ECDSA_256k1_Seed': 'J',
        'X448_Seed': 'K',
        'X448': 'L',
        'Short': 'M',
        'Big': 'N',
        'X25519_Private': 'O',
        'X25519_Cipher_Seed': 'P',
        'ECDSA_256r1_Seed': 'Q',
        'Tall': 'R',
        'Large': 'S',
        'Great': 'T',
        'Vast': 'U',
        'Label1': 'V',
        'Label2': 'W',
        'Tag3': 'X',
        'Tag7': 'Y',
        'Tag11': 'Z',
        'Salt_256': 'a',
        'GramHead': 'b',
        'Salt_128': '0A',
        'Ed25519_Sig': '0B',
        'ECDSA_256k1_Sig': '0C',
        'Blake3_512': '0D',
        'Blake2b_512': '0E',
        'SHA3_512': '0F',
        'SHA2_512': '0G',
        'Long': '0H',
        'ECDSA_256r1_Sig': '0I',
        'Tag1': '0J',
        'Tag2': '0K',
        'Tag5': '0L',
        'Tag6': '0M',
        'Tag9': '0N',
        'Tag10': '0O',
        'ECDSA_384r1N': '0P',
        'ECDSA_384r1': '0Q',
        'ECDSA_521r1N': '0R',
        'ECDSA_521r1': '0S',
        'LegalDate': '0T',
        'ECDSA_256k1N': '1AAA',
        'ECDSA_256k1': '1AAB',
        'Ed448N': '1AAC',
        'Ed448': '1AAD',
        'Ed448_Sig': '1AAE',
        'Tag4': '1AAF',
        'DateTime': '1AAG',
        'X25519_Cipher_Salt': '1AAH',
        'ECDSA_256r1N': '1AAI',
        'ECDSA_256r1': '1AAJ',
        'Null': '1AAK',
        'No': '1AAL',
        'Yes': '1AAM',
        'Tag8': '1AAN',
        'Escape': '1AAO',
        'Empty': '1AAP',
        'Ed448_Seed': '1AAQ',
        'ECDSA_384r1_Seed': '1AAR',
        'ECDSA_384r1_Sig': '1AAS',
        'ECDSA_521r1_Seed': '1AAT',
        'ECDSA_521r1_Sig': '1AAU',
        'MLDSA_65_Sig': '1AAV',
        'MLDSA_87N': '1AAW',
        'MLDSA_87': '1AAX',
        'TBD0S': '1__-',
        'TBD0': '1___',
        'MLDSA_44_Seed': '2AAA',
        'MLDSA_44_Sig': '2AAB',
        'MLDSA_65_Seed': '2AAC',
        'MLDSA_65N': '2AAD',
        'MLDSA_65': '2AAE',
        'MLDSA_87_Seed': '2AAF',
        'TBD1S': '2__-',
        'TBD1': '2___',
        'MLDSA_44N': '3AAA',
        'MLDSA_44': '3AAB',
        'MLDSA_87_Sig': '3AAC',
        'TBD2S': '3__-',
        'TBD2': '3___',
        'StrB64_L0': '4A',
        'StrB64_L1': '5A',
        'StrB64_L2': '6A',
        'StrB64_Big_L0': '7AAA',
        'StrB64_Big_L1': '8AAA',
        'StrB64_Big_L2': '9AAA',
        'Bytes_L0': '4B',
        'Bytes_L1': '5B',
        'Bytes_L2': '6B',
        'Bytes_Big_L0': '7AAB',
        'Bytes_Big_L1': '8AAB',
        'Bytes_Big_L2': '9AAB',
        'X25519_Cipher_L0': '4C',
        'X25519_Cipher_L1': '5C',
        'X25519_Cipher_L2': '6C',
        'X25519_Cipher_Big_L0': '7AAC',
        'X25519_Cipher_Big_L1': '8AAC',
        'X25519_Cipher_Big_L2': '9AAC',
        'X25519_Cipher_QB64_L0': '4D',
        'X25519_Cipher_QB64_L1': '5D',
        'X25519_Cipher_QB64_L2': '6D',
        'X25519_Cipher_QB64_Big_L0': '7AAD',
        'X25519_Cipher_QB64_Big_L1': '8AAD',
        'X25519_Cipher_QB64_Big_L2': '9AAD',
        'X25519_Cipher_QB2_L0': '4E',
        'X25519_Cipher_QB2_L1': '5E',
        'X25519_Cipher_QB2_L2': '6E',
        'X25519_Cipher_QB2_Big_L0': '7AAE',
        'X25519_Cipher_QB2_Big_L1': '8AAE',
        'X25519_Cipher_QB2_Big_L2': '9AAE',
        'HPKEBase_Cipher_L0': '4F',
        'HPKEBase_Cipher_L1': '5F',
        'HPKEBase_Cipher_L2': '6F',
        'HPKEBase_Cipher_Big_L0': '7AAF',
        'HPKEBase_Cipher_Big_L1': '8AAF',
        'HPKEBase_Cipher_Big_L2': '9AAF',
        'Decimal_L0': '4H',
        'Decimal_L1': '5H',
        'Decimal_L2': '6H',
        'Decimal_Big_L0': '7AAH',
        'Decimal_Big_L1': '8AAH',
        'Decimal_Big_L2': '9AAH',
    }

    assert Matter.Names == \
    {
        'A': 'Ed25519_Seed',
        'B': 'Ed25519N',
        'C': 'X25519',
        'D': 'Ed25519',
        'E': 'Blake3_256',
        'F': 'Blake2b_256',
        'G': 'Blake2s_256',
        'H': 'SHA3_256',
        'I': 'SHA2_256',
        'J': 'ECDSA_256k1_Seed',
        'K': 'X448_Seed',
        'L': 'X448',
        'M': 'Short',
        'N': 'Big',
        'O': 'X25519_Private',
        'P': 'X25519_Cipher_Seed',
        'Q': 'ECDSA_256r1_Seed',
        'R': 'Tall',
        'S': 'Large',
        'T': 'Great',
        'U': 'Vast',
        'V': 'Label1',
        'W': 'Label2',
        'X': 'Tag3',
        'Y': 'Tag7',
        'Z': 'Tag11',
        'a': 'Salt_256',
        'b': 'GramHead',
        '0A': 'Salt_128',
        '0B': 'Ed25519_Sig',
        '0C': 'ECDSA_256k1_Sig',
        '0D': 'Blake3_512',
        '0E': 'Blake2b_512',
        '0F': 'SHA3_512',
        '0G': 'SHA2_512',
        '0H': 'Long',
        '0I': 'ECDSA_256r1_Sig',
        '0J': 'Tag1',
        '0K': 'Tag2',
        '0L': 'Tag5',
        '0M': 'Tag6',
        '0N': 'Tag9',
        '0O': 'Tag10',
        '0P': 'ECDSA_384r1N',
        '0Q': 'ECDSA_384r1',
        '0R': 'ECDSA_521r1N',
        '0S': 'ECDSA_521r1',
        '0T': 'LegalDate',
        '1AAA': 'ECDSA_256k1N',
        '1AAB': 'ECDSA_256k1',
        '1AAC': 'Ed448N',
        '1AAD': 'Ed448',
        '1AAE': 'Ed448_Sig',
        '1AAF': 'Tag4',
        '1AAG': 'DateTime',
        '1AAH': 'X25519_Cipher_Salt',
        '1AAI': 'ECDSA_256r1N',
        '1AAJ': 'ECDSA_256r1',
        '1AAK': 'Null',
        '1AAL': 'No',
        '1AAM': 'Yes',
        '1AAN': 'Tag8',
        '1AAO': 'Escape',
        '1AAP': 'Empty',
        '1AAQ': 'Ed448_Seed',
        '1AAR': 'ECDSA_384r1_Seed',
        '1AAS': 'ECDSA_384r1_Sig',
        '1AAT': 'ECDSA_521r1_Seed',
        '1AAU': 'ECDSA_521r1_Sig',
        '1AAV': 'MLDSA_65_Sig',
        '1AAW': 'MLDSA_87N',
        '1AAX': 'MLDSA_87',
        '1__-': 'TBD0S',
        '1___': 'TBD0',
        '2AAA': 'MLDSA_44_Seed',
        '2AAB': 'MLDSA_44_Sig',
        '2AAC': 'MLDSA_65_Seed',
        '2AAD': 'MLDSA_65N',
        '2AAE': 'MLDSA_65',
        '2AAF': 'MLDSA_87_Seed',
        '2__-': 'TBD1S',
        '2___': 'TBD1',
        '3AAA': 'MLDSA_44N',
        '3AAB': 'MLDSA_44',
        '3AAC': 'MLDSA_87_Sig',
        '3__-': 'TBD2S',
        '3___': 'TBD2',
        '4A': 'StrB64_L0',
        '5A': 'StrB64_L1',
        '6A': 'StrB64_L2',
        '7AAA': 'StrB64_Big_L0',
        '8AAA': 'StrB64_Big_L1',
        '9AAA': 'StrB64_Big_L2',
        '4B': 'Bytes_L0',
        '5B': 'Bytes_L1',
        '6B': 'Bytes_L2',
        '7AAB': 'Bytes_Big_L0',
        '8AAB': 'Bytes_Big_L1',
        '9AAB': 'Bytes_Big_L2',
        '4C': 'X25519_Cipher_L0',
        '5C': 'X25519_Cipher_L1',
        '6C': 'X25519_Cipher_L2',
        '7AAC': 'X25519_Cipher_Big_L0',
        '8AAC': 'X25519_Cipher_Big_L1',
        '9AAC': 'X25519_Cipher_Big_L2',
        '4D': 'X25519_Cipher_QB64_L0',
        '5D': 'X25519_Cipher_QB64_L1',
        '6D': 'X25519_Cipher_QB64_L2',
        '7AAD': 'X25519_Cipher_QB64_Big_L0',
        '8AAD': 'X25519_Cipher_QB64_Big_L1',
        '9AAD': 'X25519_Cipher_QB64_Big_L2',
        '4E': 'X25519_Cipher_QB2_L0',
        '5E': 'X25519_Cipher_QB2_L1',
        '6E': 'X25519_Cipher_QB2_L2',
        '7AAE': 'X25519_Cipher_QB2_Big_L0',
        '8AAE': 'X25519_Cipher_QB2_Big_L1',
        '9AAE': 'X25519_Cipher_QB2_Big_L2',
        '4F': 'HPKEBase_Cipher_L0',
        '5F': 'HPKEBase_Cipher_L1',
        '6F': 'HPKEBase_Cipher_L2',
        '7AAF': 'HPKEBase_Cipher_Big_L0',
        '8AAF': 'HPKEBase_Cipher_Big_L1',
        '9AAF': 'HPKEBase_Cipher_Big_L2',
        '4H': 'Decimal_L0',
        '5H': 'Decimal_L1',
        '6H': 'Decimal_L2',
        '7AAH': 'Decimal_Big_L0',
        '8AAH': 'Decimal_Big_L1',
        '9AAH': 'Decimal_Big_L2',
    }


    # first character of code with hard size of code
    assert Matter.Hards == {
        'A': 1, 'B': 1, 'C': 1, 'D': 1, 'E': 1, 'F': 1, 'G': 1, 'H': 1, 'I': 1,
        'J': 1, 'K': 1, 'L': 1, 'M': 1, 'N': 1, 'O': 1, 'P': 1, 'Q': 1, 'R': 1,
        'S': 1, 'T': 1, 'U': 1, 'V': 1, 'W': 1, 'X': 1, 'Y': 1, 'Z': 1,
        'a': 1, 'b': 1, 'c': 1, 'd': 1, 'e': 1, 'f': 1, 'g': 1, 'h': 1, 'i': 1,
        'j': 1, 'k': 1, 'l': 1, 'm': 1, 'n': 1, 'o': 1, 'p': 1, 'q': 1, 'r': 1,
        's': 1, 't': 1, 'u': 1, 'v': 1, 'w': 1, 'x': 1, 'y': 1, 'z': 1,
        '0': 2, '1': 4, '2': 4, '3': 4, '4': 2, '5': 2, '6': 2, '7': 4,
        '8': 4, '9': 4,
    }

    # Codes table with sizes of code (hard) and full primitive material
    assert Matter.Sizes == \
    {
        'A': Sizage(hs=1, ss=0, xs=0, fs=44, ls=0),
        'B': Sizage(hs=1, ss=0, xs=0, fs=44, ls=0),
        'C': Sizage(hs=1, ss=0, xs=0, fs=44, ls=0),
        'D': Sizage(hs=1, ss=0, xs=0, fs=44, ls=0),
        'E': Sizage(hs=1, ss=0, xs=0, fs=44, ls=0),
        'F': Sizage(hs=1, ss=0, xs=0, fs=44, ls=0),
        'G': Sizage(hs=1, ss=0, xs=0, fs=44, ls=0),
        'H': Sizage(hs=1, ss=0, xs=0, fs=44, ls=0),
        'I': Sizage(hs=1, ss=0, xs=0, fs=44, ls=0),
        'J': Sizage(hs=1, ss=0, xs=0, fs=44, ls=0),
        'K': Sizage(hs=1, ss=0, xs=0, fs=76, ls=0),
        'L': Sizage(hs=1, ss=0, xs=0, fs=76, ls=0),
        'M': Sizage(hs=1, ss=0, xs=0, fs=4, ls=0),
        'N': Sizage(hs=1, ss=0, xs=0, fs=12, ls=0),
        'O': Sizage(hs=1, ss=0, xs=0, fs=44, ls=0),
        'P': Sizage(hs=1, ss=0, xs=0, fs=124, ls=0),
        'Q': Sizage(hs=1, ss=0, xs=0, fs=44, ls=0),
        'R': Sizage(hs=1, ss=0, xs=0, fs=8, ls=0),
        'S': Sizage(hs=1, ss=0, xs=0, fs=16, ls=0),
        'T': Sizage(hs=1, ss=0, xs=0, fs=20, ls=0),
        'U': Sizage(hs=1, ss=0, xs=0, fs=24, ls=0),
        'V': Sizage(hs=1, ss=0, xs=0, fs=4, ls=1),
        'W': Sizage(hs=1, ss=0, xs=0, fs=4, ls=0),
        'X': Sizage(hs=1, ss=3, xs=0, fs=4, ls=0),
        'Y': Sizage(hs=1, ss=7, xs=0, fs=8, ls=0),
        'Z': Sizage(hs=1, ss=11, xs=0, fs=12, ls=0),
        'a': Sizage(hs=1, ss=0, xs=0, fs=44, ls=0),
        'b': Sizage(hs=1, ss=3, xs=0, fs=8, ls=0),
        '0A': Sizage(hs=2, ss=0, xs=0, fs=24, ls=0),
        '0B': Sizage(hs=2, ss=0, xs=0, fs=88, ls=0),
        '0C': Sizage(hs=2, ss=0, xs=0, fs=88, ls=0),
        '0D': Sizage(hs=2, ss=0, xs=0, fs=88, ls=0),
        '0E': Sizage(hs=2, ss=0, xs=0, fs=88, ls=0),
        '0F': Sizage(hs=2, ss=0, xs=0, fs=88, ls=0),
        '0G': Sizage(hs=2, ss=0, xs=0, fs=88, ls=0),
        '0H': Sizage(hs=2, ss=0, xs=0, fs=8, ls=0),
        '0I': Sizage(hs=2, ss=0, xs=0, fs=88, ls=0),
        '0J': Sizage(hs=2, ss=2, xs=1, fs=4, ls=0),
        '0K': Sizage(hs=2, ss=2, xs=0, fs=4, ls=0),
        '0L': Sizage(hs=2, ss=6, xs=1, fs=8, ls=0),
        '0M': Sizage(hs=2, ss=6, xs=0, fs=8, ls=0),
        '0N': Sizage(hs=2, ss=10, xs=1, fs=12, ls=0),
        '0O': Sizage(hs=2, ss=10, xs=0, fs=12, ls=0),
        '0P': Sizage(hs=2, ss=0, xs=0, fs=68, ls=0),
        '0Q': Sizage(hs=2, ss=0, xs=0, fs=68, ls=0),
        '0R': Sizage(hs=2, ss=0, xs=0, fs=92, ls=0),
        '0S': Sizage(hs=2, ss=0, xs=0, fs=92, ls=0),
        '0T': Sizage(hs=2, ss=10, xs=0, fs=12, ls=0),
        '1AAA': Sizage(hs=4, ss=0, xs=0, fs=48, ls=0),
        '1AAB': Sizage(hs=4, ss=0, xs=0, fs=48, ls=0),
        '1AAC': Sizage(hs=4, ss=0, xs=0, fs=80, ls=0),
        '1AAD': Sizage(hs=4, ss=0, xs=0, fs=80, ls=0),
        '1AAE': Sizage(hs=4, ss=0, xs=0, fs=156, ls=0),
        '1AAF': Sizage(hs=4, ss=4, xs=0, fs=8, ls=0),
        '1AAG': Sizage(hs=4, ss=0, xs=0, fs=36, ls=0),
        '1AAH': Sizage(hs=4, ss=0, xs=0, fs=100, ls=0),
        '1AAI': Sizage(hs=4, ss=0, xs=0, fs=48, ls=0),
        '1AAJ': Sizage(hs=4, ss=0, xs=0, fs=48, ls=0),
        '1AAK': Sizage(hs=4, ss=0, xs=0, fs=4, ls=0),
        '1AAL': Sizage(hs=4, ss=0, xs=0, fs=4, ls=0),
        '1AAM': Sizage(hs=4, ss=0, xs=0, fs=4, ls=0),
        '1AAN': Sizage(hs=4, ss=8, xs=0, fs=12, ls=0),
        '1AAO': Sizage(hs=4, ss=0, xs=0, fs=4, ls=0),
        '1AAP': Sizage(hs=4, ss=0, xs=0, fs=4, ls=0),
        '1AAQ': Sizage(hs=4, ss=0, xs=0, fs=80, ls=0),
        '1AAR': Sizage(hs=4, ss=0, xs=0, fs=68, ls=0),
        '1AAS': Sizage(hs=4, ss=0, xs=0, fs=132, ls=0),
        '1AAT': Sizage(hs=4, ss=0, xs=0, fs=92, ls=0),
        '1AAU': Sizage(hs=4, ss=0, xs=0, fs=180, ls=0),
        '1AAV': Sizage(hs=4, ss=0, xs=0, fs=4416, ls=0),
        '1AAW': Sizage(hs=4, ss=0, xs=0, fs=3460, ls=0),
        '1AAX': Sizage(hs=4, ss=0, xs=0, fs=3460, ls=0),
        '1__-': Sizage(hs=4, ss=2, xs=0, fs=12, ls=0),
        '1___': Sizage(hs=4, ss=0, xs=0, fs=8, ls=0),
        '2AAA': Sizage(hs=4, ss=0, xs=0, fs=48, ls=1),
        '2AAB': Sizage(hs=4, ss=0, xs=0, fs=3232, ls=1),
        '2AAC': Sizage(hs=4, ss=0, xs=0, fs=48, ls=1),
        '2AAD': Sizage(hs=4, ss=0, xs=0, fs=2608, ls=1),
        '2AAE': Sizage(hs=4, ss=0, xs=0, fs=2608, ls=1),
        '2AAF': Sizage(hs=4, ss=0, xs=0, fs=48, ls=1),
        '2__-': Sizage(hs=4, ss=2, xs=1, fs=12, ls=1),
        '2___': Sizage(hs=4, ss=0, xs=0, fs=8, ls=1),
        '3AAA': Sizage(hs=4, ss=0, xs=0, fs=1756, ls=2),
        '3AAB': Sizage(hs=4, ss=0, xs=0, fs=1756, ls=2),
        '3AAC': Sizage(hs=4, ss=0, xs=0, fs=6176, ls=2),
        '3__-': Sizage(hs=4, ss=2, xs=0, fs=12, ls=2),
        '3___': Sizage(hs=4, ss=0, xs=0, fs=8, ls=2),
        '4A': Sizage(hs=2, ss=2, xs=0, fs=None, ls=0),
        '5A': Sizage(hs=2, ss=2, xs=0, fs=None, ls=1),
        '6A': Sizage(hs=2, ss=2, xs=0, fs=None, ls=2),
        '7AAA': Sizage(hs=4, ss=4, xs=0, fs=None, ls=0),
        '8AAA': Sizage(hs=4, ss=4, xs=0, fs=None, ls=1),
        '9AAA': Sizage(hs=4, ss=4, xs=0, fs=None, ls=2),
        '4B': Sizage(hs=2, ss=2, xs=0, fs=None, ls=0),
        '5B': Sizage(hs=2, ss=2, xs=0, fs=None, ls=1),
        '6B': Sizage(hs=2, ss=2, xs=0, fs=None, ls=2),
        '7AAB': Sizage(hs=4, ss=4, xs=0, fs=None, ls=0),
        '8AAB': Sizage(hs=4, ss=4, xs=0, fs=None, ls=1),
        '9AAB': Sizage(hs=4, ss=4, xs=0, fs=None, ls=2),
        '4C': Sizage(hs=2, ss=2, xs=0, fs=None, ls=0),
        '5C': Sizage(hs=2, ss=2, xs=0, fs=None, ls=1),
        '6C': Sizage(hs=2, ss=2, xs=0, fs=None, ls=2),
        '7AAC': Sizage(hs=4, ss=4, xs=0, fs=None, ls=0),
        '8AAC': Sizage(hs=4, ss=4, xs=0, fs=None, ls=1),
        '9AAC': Sizage(hs=4, ss=4, xs=0, fs=None, ls=2),
        '4D': Sizage(hs=2, ss=2, xs=0, fs=None, ls=0),
        '5D': Sizage(hs=2, ss=2, xs=0, fs=None, ls=1),
        '6D': Sizage(hs=2, ss=2, xs=0, fs=None, ls=2),
        '7AAD': Sizage(hs=4, ss=4, xs=0, fs=None, ls=0),
        '8AAD': Sizage(hs=4, ss=4, xs=0, fs=None, ls=1),
        '9AAD': Sizage(hs=4, ss=4, xs=0, fs=None, ls=2),
        '4E': Sizage(hs=2, ss=2, xs=0, fs=None, ls=0),
        '5E': Sizage(hs=2, ss=2, xs=0, fs=None, ls=1),
        '6E': Sizage(hs=2, ss=2, xs=0, fs=None, ls=2),
        '7AAE': Sizage(hs=4, ss=4, xs=0, fs=None, ls=0),
        '8AAE': Sizage(hs=4, ss=4, xs=0, fs=None, ls=1),
        '9AAE': Sizage(hs=4, ss=4, xs=0, fs=None, ls=2),
        '4F': Sizage(hs=2, ss=2, xs=0, fs=None, ls=0),
        '5F': Sizage(hs=2, ss=2, xs=0, fs=None, ls=1),
        '6F': Sizage(hs=2, ss=2, xs=0, fs=None, ls=2),
        '7AAF': Sizage(hs=4, ss=4, xs=0, fs=None, ls=0),
        '8AAF': Sizage(hs=4, ss=4, xs=0, fs=None, ls=1),
        '9AAF': Sizage(hs=4, ss=4, xs=0, fs=None, ls=2),
        '4H': Sizage(hs=2, ss=2, xs=0, fs=None, ls=0),
        '5H': Sizage(hs=2, ss=2, xs=0, fs=None, ls=1),
        '6H': Sizage(hs=2, ss=2, xs=0, fs=None, ls=2),
        '7AAH': Sizage(hs=4, ss=4, xs=0, fs=None, ls=0),
        '8AAH': Sizage(hs=4, ss=4, xs=0, fs=None, ls=1),
        '9AAH': Sizage(hs=4, ss=4, xs=0, fs=None, ls=2),
    }


    assert Matter.Sizes['A'].hs == 1  # hard size
    assert Matter.Sizes['A'].ss == 0  # soft size
    assert Matter.Sizes['A'].xs == 0  # xtra size
    assert Matter.Sizes['A'].fs == 44  # full size
    assert Matter.Sizes['A'].ls == 0  # lead size


    #  verify all Codes
    for code, val in Matter.Sizes.items():  # hard code
        hs = val.hs
        ss = val.ss
        xs = val.xs
        fs = val.fs
        ls = val.ls
        cs = hs + ss

        assert (isinstance(hs, int) and isinstance(ss, int) and
                isinstance(ls, int))
        assert hs > 0 and ss >= 0 and xs in (0, 1, 2) and ls in (0, 1, 2)
        assert len(code) == hs

        if fs is None:  # variable sized
            assert ss > 0 and xs == 0 and not (cs % 4)  # full code is 24 bit aligned
            # assumes that Matter methods also ensure (ls + rs) % 3 == 0 i.e.
            # variable raw with lead is 24 bit aligned, where rs is raw size.
            assert code[0] in SmallVrzDex or code[0] in LargeVrzDex

            with pytest.raises(InvalidCodeSizeError):
                Matter._fullSize(code)

            if code[0] in SmallVrzDex:  # small variable sized code
                assert hs == 2 and ss == 2 and fs is None
                assert code[0] == astuple(SmallVrzDex)[ls]
                if code[0] in '4':
                    assert ls == 0
                elif code[0] in '5':
                    assert ls == 1
                elif code[0] in '6':
                    assert ls == 2
                else:
                    assert False

            elif code[0] in LargeVrzDex: # large veriable sized code
                assert val.hs == 4 and val.ss == 4 and val.fs is None
                assert code[0] == astuple(LargeVrzDex)[ls]
                if code[0] in '7':
                    assert ls == 0
                elif code[0] in '8':
                    assert ls == 1
                elif code[0] in '9':
                    assert ls == 2
                else:
                    assert False

            else:
                assert False

        else:  # fixed size
            assert not (code[0] in SmallVrzDex or code[0] in LargeVrzDex)
            assert isinstance(fs, int) and fs > 0 and not fs % 4
            assert fs >= cs
            assert Matter._fullSize(code) == fs
            assert xs <= ss  # xs must be zero if ss is
            assert cs % 4 != 3  # prevent ambiguous conversion
            if ss > 0 and fs == cs:  # special soft value with raw empty
                assert ls == 0  # no lead
                assert Matter._rawSize(code) == 0
                assert xs < ss  # soft must not be empty, not all prepad

            # verify correct sizes given raw size. Assumes properties above
            rs = ((fs - cs) * 3 // 4) - ls  # raw size bytes sans lead
            assert sceil((rs + ls) * 4 / 3) + cs == fs  # sextets add up
            ps = (3 - ((rs + ls) % 3)) % 3  # net pad size given raw with lead
            assert ps == (cs % 4)  # ensure correct midpad zero bits for cs

            if code[0] in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz':
                assert len(code) == 1
            elif code[0] in '0':
                assert len(code) == 2
            elif code[0] in '1':
                assert len(code) == 4 and ls == 0
            elif code[0] in '2':
                assert len(code) == 4 and ls == 1
            elif code[0] in '3':
                assert len(code) == 4 and ls == 2
            else:
                assert code[0] not in '456789-_'  # count or op code


    # Test .Hards
    # verify first hs Sizes matches hs in Codes for same first char
    for ckey in Matter.Sizes.keys():
        assert Matter.Hards[ckey[0]] == Matter.Sizes[ckey].hs

    # Test .Bards
    # verify equivalents of items for Sizes and Bizes
    for skey, sval in Matter.Hards.items():
        ckey = codeB64ToB2(skey)
        assert Matter.Bards[ckey] == sval

    assert Matter._rawSize(MtrDex.Ed25519) == 32
    assert Matter._fullSize(MtrDex.Ed25519) == 44
    assert Matter._leadSize(MtrDex.Ed25519) == 0
    assert Matter._xtraSize(MtrDex.Ed25519) == 0
    assert not Matter._special(MtrDex.Ed25519)
    assert Matter._special(MtrDex.Tag3)


def test_matter():
    """Test Matter instances"""
    # verkey,  sigkey = pysodium.crypto_sign_keypair()
    verkey = b'iN\x89Gi\xe6\xc3&~\x8bG|%\x90(L\xd6G\xddB\xef`\x07\xd2T\xfc\xe1\xcd.\x9b\xe4#'
    prefix = 'BGlOiUdp5sMmfotHfCWQKEzWR91C72AH0lT84c0um-Qj'  # str
    prefixb = prefix.encode("utf-8")  # bytes
    prebin = (b'\x04iN\x89Gi\xe6\xc3&~\x8bG|%\x90(L\xd6G\xddB\xef`\x07\xd2T\xfc\xe1'
              b'\xcd.\x9b\xe4#')


    with pytest.raises(EmptyMaterialError):
        matter = Matter()

    with pytest.raises(EmptyMaterialError):
        matter = Matter(raw=verkey, code=None)

    with pytest.raises(EmptyMaterialError):
        matter = Matter(raw=verkey, code='')

    # test from raw
    matter = Matter(raw=verkey)  # default code is MtrDex.Ed25519N
    assert matter.raw == verkey
    assert matter.code == MtrDex.Ed25519N == matter.hard
    assert matter.name == 'Ed25519N'
    assert matter.soft == ""
    assert matter.both == MtrDex.Ed25519N
    assert matter.size == None
    assert matter.fullSize == 44
    assert matter.qb64 == prefix
    matter._exfil(prefixb)
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey
    assert matter.qb2 == prebin
    matter._bexfil(prebin)
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey
    assert matter.transferable == False
    assert matter.digestive == False
    assert matter.prefixive == True
    assert not matter.special
    assert matter.composable


    # test round trip
    assert matter.qb64 == encodeB64(matter.qb2).decode("utf-8")
    assert matter.qb2 == decodeB64(matter.qb64.encode("utf-8"))
    assert matter.composable

    # Test from qb64b
    matter = Matter(qb64b=prefixb)
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey

    # Test from qb64b as str
    matter = Matter(qb64b=prefix)
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey

    # Test from qb64
    matter = Matter(qb64=prefix)
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey

    # Test from qb64 as bytes
    matter = Matter(qb64=prefixb)  # works for either
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey

    # test non-zero pad bits in qb64 init ps == 1
    badprefix1 = 'B_AAY2RlZmdoaWprbG1ub3BxcnN0dXYwMTIzNDU2Nzg5'
    with pytest.raises(ConversionError) as ex:
        matter = Matter(qb64=badprefix1)
    #assert str(ex.value) == "Non zeroed prepad bits = 110000 in b'_'."
    assert str(ex.value) == 'Nonzero midpad bytes=0x03.'

    # test non-zero pad bits in qb64 init ps == 2
    badprefix2 = '0A_wMTIzNDU2Nzg5YWJjZGVm'
    with pytest.raises(ConversionError) as ex:
        matter = Matter(qb64=badprefix2)
    #assert str(ex.value) == "Non zeroed prepad bits = 111100 in b'_'."
    assert str(ex.value) == 'Nonzero midpad bytes=0x000f.'

    # test truncates extra bytes from qb64 parameter
    longprefix = prefix + "ABCD"  # extra bytes in size
    matter = Matter(qb64=longprefix)
    assert len(matter.qb64) == Matter.Sizes[matter.code].fs

    # test raises ShortageError if not enough bytes in qb64 parameter
    shortprefix = prefix[:-4]  # too few bytes in  size
    with pytest.raises(ShortageError):
        matter = Matter(qb64=shortprefix)

    # test from qb2
    matter = Matter(qb2=prebin)
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey

    # test truncates extra bytes from qb2 parameter
    longprebin = prebin + bytearray([1, 2, 3, 4, 5])  # extra bytes in size
    matter = Matter(qb2=longprebin)
    assert len(matter.qb64) == Matter.Sizes[matter.code].fs
    assert isinstance(matter.raw, bytes)

    # test non-zero pad bits in qb2 init ps ==1
    badprebin1 = decodeB64(badprefix1)  # b'\x07\xf0\x00cdefghijklmnopqrstuv0123456789'
    with pytest.raises(ConversionError) as ex:
        matter = Matter(qb2=badprebin1)
    #assert str(ex.value) == 'Non zeroed pad bits = 00000011 in 0x07.'
    assert str(ex.value) == 'Nonzero code mid pad bits=0b11.'

    # test non-zero pad bits in qb2 init ps ==2
    badprebin2 = decodeB64(badprefix2)  # b'\xd0\x0f\xf0123456789abcdef'
    with pytest.raises(ConversionError) as ex:
        matter = Matter(qb2=badprebin2)
    #assert str(ex.value) == 'Non zeroed pad bits = 00001111 in 0x0f.'
    assert str(ex.value) == 'Nonzero code mid pad bits=0b1111.'


    # test raises ShortageError if not enough bytes in qb2 parameter
    shortprebin = prebin[:-4]  # too few bytes in  size
    with pytest.raises(ShortageError):
        matter = Matter(qb2=shortprebin)


    matter = Matter(qb64=prefix.encode("utf-8"))  # test bytes not str
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey
    assert matter.qb64 == prefix
    assert matter.qb64b == prefix.encode("utf-8")

    # test truncates extra bytes from raw parameter
    longverkey = verkey + bytes([10, 11, 12])  # extra bytes
    matter = Matter(raw=longverkey)

    # test raises ShortageError if not enough bytes in raw parameter
    shortverkey = verkey[:-3]  # not enough bytes
    with pytest.raises(RawMaterialError):
        matter = Matter(raw=shortverkey)

    # test prefix on full identifier
    both = prefix + ":mystuff/mypath/toresource?query=what#fragment"
    matter = Matter(qb64=both)
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey
    assert matter.qb64 == prefix
    assert matter.qb2 == prebin
    assert matter.transferable == False
    assert matter.digestive == False
    assert matter.prefixive == True

    # test nongreedy prefixb on full identifier
    both = prefixb + b":mystuff/mypath/toresource?query=what#fragment"
    matter = Matter(qb64b=both)
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey
    assert matter.qb64 == prefix
    assert matter.qb2 == prebin
    assert matter.transferable == False
    assert matter.digestive == False
    assert matter.prefixive == True

    # Test ._bexfil
    matter = Matter(qb64=prefix)  #
    raw = matter.raw
    code = matter.code
    qb2 = matter.qb2
    matter._bexfil(qb2)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == prefix
    assert matter.qb2 == qb2

    # Test ._binfil
    test = matter._binfil()
    assert test == qb2

    # Test strip
    verkey = b'iN\x89Gi\xe6\xc3&~\x8bG|%\x90(L\xd6G\xddB\xef`\x07\xd2T\xfc\xe1\xcd.\x9b\xe4#'
    prefix = 'BGlOiUdp5sMmfotHfCWQKEzWR91C72AH0lT84c0um-Qj'  # str
    prefixb = prefix.encode("utf-8")  # bytes
    prebin = (b'\x04iN\x89Gi\xe6\xc3&~\x8bG|%\x90(L\xd6G\xddB\xef`\x07\xd2T\xfc\xe1'
              b'\xcd.\x9b\xe4#')

    # strip ignored if qb64
    matter = Matter(qb64=prefix, strip=True)
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey
    assert isinstance(matter.raw, bytes)
    assert matter.qb64b == prefixb
    assert matter.qb64 == prefix
    assert matter.qb2 == prebin
    assert matter.transferable == False
    assert matter.digestive == False
    assert matter.prefixive == True

    ims = bytearray(prefixb)  # strip from ims qb64b
    matter = Matter(qb64b=ims, strip=True)
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey
    assert isinstance(matter.raw, bytes)
    assert matter.qb64b == prefixb
    assert matter.qb64 == prefix
    assert matter.qb2 == prebin
    assert matter.transferable == False
    assert matter.digestive == False
    assert matter.prefixive == True
    assert not ims  # stripped

    ims = bytearray(prebin)
    matter = Matter(qb2=ims, strip=True)  # strip from ims qb2
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey
    assert isinstance(matter.raw, bytes)
    assert matter.qb64b == prefixb
    assert matter.qb64 == prefix
    assert matter.qb2 == prebin
    assert matter.transferable == False
    assert matter.digestive == False
    assert matter.prefixive == True
    assert not ims  # stripped

    # test strip with extra q64b
    extra = bytearray(b"ABCD")
    ims = bytearray(prefixb) + extra
    matter = Matter(qb64b=ims, strip=True)
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey
    assert isinstance(matter.raw, bytes)
    assert matter.qb64b == prefixb
    assert matter.qb64 == prefix
    assert matter.qb2 == prebin
    assert matter.transferable == False
    assert matter.digestive == False
    assert matter.prefixive == True
    assert ims == extra  # stripped not include extra

    # test strip with extra qb2
    extra = bytearray([1, 2, 3, 4, 5])  # extra bytes in size
    ims = bytearray(prebin) + extra
    matter = Matter(qb2=ims, strip=True)
    assert matter.code == MtrDex.Ed25519N
    assert matter.raw == verkey
    assert isinstance(matter.raw, bytes)
    assert matter.qb64b == prefixb
    assert matter.qb64 == prefix
    assert matter.qb2 == prebin
    assert matter.transferable == False
    assert matter.digestive == False
    assert matter.prefixive == True
    assert ims == extra  # stripped not include extra

    # test fixed size with leader 0
    # TBD0 = '1___'  # Testing purposes only fixed with lead size 0

    code = MtrDex.TBD0  # '1___'
    assert Matter._rawSize(code) == 3
    assert Matter._leadSize(code) == 0
    raw = b'abc'
    qb64 = '1___YWJj'  #
    qb2 = decodeB64(qb64)
    matter = Matter(raw=raw, code=code)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.both == code
    assert matter.size == None
    assert matter.fullSize == 8
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False
    assert not matter.special
    assert matter.composable

    assert matter.qb64 == encodeB64(matter.qb2).decode("utf-8")
    assert matter.qb2 == decodeB64(matter.qb64.encode("utf-8"))

    matter._exfil(qb64.encode("utf-8"))
    assert matter.code == code
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2

    matter = Matter(qb64b=qb64.encode("utf-8"))
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64=qb64)
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64=qb64.encode("utf-8"))  # works for either
    assert matter.code == code
    assert matter.raw == raw

    # Test ._bexfil
    matter._bexfil(qb2)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2

    matter = Matter(qb2=qb2)
    assert matter.code == code
    assert matter.raw == raw
    assert matter.qb64b == qb64.encode("utf-8")
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False

    matter = Matter(raw=raw, code=code)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.both == code
    assert matter.size == None
    assert matter.fullSize == 8
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # Can't have bad pad because cs % 4 == 0
    # Can't habe bad lead because ls ==0

    # test fix sized with leader 1
    # TBD1 = '2___'  # Testing purposes only fixed with lead size 1

    code = MtrDex.TBD1  # '2___'
    assert Matter._rawSize(code) == 2
    assert Matter._leadSize(code) == 1
    raw = b'ab'
    qb64 = '2___AGFi'  # '2___' + encodeB64(b'\x00ab').decode("utf-8")
    qb2 = decodeB64(qb64)
    matter = Matter(raw=raw, code=code)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.name == 'TBD1'
    assert matter.both == code
    assert matter.size == None
    assert matter.fullSize == 8
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False
    assert not matter.special
    assert matter.composable

    assert matter.qb64 == encodeB64(matter.qb2).decode("utf-8")
    assert matter.qb2 == decodeB64(matter.qb64.encode("utf-8"))

    matter._exfil(qb64.encode("utf-8"))
    assert matter.code == code
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2

    matter = Matter(qb64b=qb64.encode("utf-8"))
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64=qb64)
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64=qb64.encode("utf-8"))  # works for either
    assert matter.code == code
    assert matter.raw == raw

    # Test ._bexfil
    matter._bexfil(qb2)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2

    matter = Matter(qb2=qb2)
    assert matter.code == code
    assert matter.raw == raw
    assert matter.qb64b == qb64.encode("utf-8")
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False

    matter = Matter(raw=raw, code=code)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.both == code
    assert matter.size == None
    assert matter.fullSize == 8
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test with bad pad or lead
    badqb64 = '2____2Fi'  # '2___' + encodeB64(b'\xffab').decode("utf-8")
    badqb2 = decodeB64(badqb64)  # b'\xd8\x00\x00\xffab'

    with pytest.raises(ConversionError) as  ex:
        matter = Matter(qb64=badqb64)
    #assert str(ex.value) ==  'Non zeroed lead byte = 0xff.'
    assert str(ex.value) == 'Nonzero midpad bytes=0xff.'

    with pytest.raises(ConversionError) as  ex:
        matter = Matter(qb2=badqb2)
    #assert str(ex.value) == 'Non zeroed lead byte = 0xff.'
    assert str(ex.value) == 'Nonzero lead midpad bytes=0xff.'


    # test fix sized with leader 2
    # TBD2 = '3___'  # Testing purposes only of fixed with lead size 2
    code = MtrDex.TBD2  # '3AAA'
    assert Matter._rawSize(code) == 1
    assert Matter._leadSize(code) == 2
    raw = b'z'
    qb64 = '3___AAB6'
    qb2 = decodeB64(qb64)
    matter = Matter(raw=raw, code=code)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.both == code
    assert matter.size == None
    assert matter.fullSize == 8
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False
    assert not matter.special
    assert matter.composable

    assert matter.qb64 == encodeB64(matter.qb2).decode("utf-8")
    assert matter.qb2 == decodeB64(matter.qb64.encode("utf-8"))

    matter._exfil(qb64.encode("utf-8"))
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64b=qb64.encode("utf-8"))
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64=qb64)
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64=qb64.encode("utf-8"))  # works for either
    assert matter.code == code
    assert matter.raw == raw

    # Test ._bexfil
    matter._bexfil(qb2)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2

    matter = Matter(qb2=qb2)
    assert matter.code == code
    assert matter.raw == raw
    assert matter.qb64b == qb64.encode("utf-8")
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test with bad pad or lead
    badqb64 = '3_____96'  # '3AAA' + encodeB64(b'\xff\xffz').decode("utf-8")
    badqb2 = decodeB64(badqb64)  #b'\xdc\x00\x00\xff\xffz'

    with pytest.raises(ConversionError) as  ex:
        matter = Matter(qb64=badqb64)
    #assert str(ex.value) ==  'Non zeroed lead bytes = 0xffff.'
    assert str(ex.value) == 'Nonzero midpad bytes=0xffff.'

    with pytest.raises(ConversionError) as  ex:
        matter = Matter(qb2=badqb2)
    #assert str(ex.value) == 'Non zeroed lead bytes = 0xffff.'
    assert str(ex.value) == 'Nonzero lead midpad bytes=0xffff.'

    # test variable sized with leader 1
    code = MtrDex.Bytes_L1
    with pytest.raises(InvalidCodeSizeError):
        assert Matter._rawSize(code) == 2
    assert Matter._leadSize(code) == 1
    raw = b'abcde'  # 5 bytes two triplets with lead 1
    both = '5BAC'  # full code both hard and soft parts two quadlets/triplets
    soft = 'AC'
    qb64 = '5BACAGFiY2Rl'
    qb2 = b'\xe4\x10\x02\x00abcde'
    matter = Matter(raw=raw, code=code)
    assert matter.raw == raw
    assert matter.code == code == matter.hard
    assert matter.size == 2  # quadlets
    assert matter.soft == soft
    assert matter.both == both
    assert matter.fullSize == 12  # chars
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable is True
    assert matter.digestive is False
    assert matter.prefixive == False

    assert matter.qb64 == encodeB64(matter.qb2).decode("utf-8")
    assert matter.qb2 == decodeB64(matter.qb64.encode("utf-8"))

    matter._exfil(qb64.encode("utf-8"))
    assert matter.code == code
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2

    matter = Matter(qb64=qb64)
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64=qb64.encode("utf-8"))  # works for either
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64b=qb64.encode("utf-8"))
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64b=qb64)  # works for either
    assert matter.code == code
    assert matter.raw == raw

    # test strip
    matter = Matter(qb64b=bytearray(qb64.encode("utf-8")), strip=True)
    assert matter.code == code
    assert matter.raw == raw

    # Test ._bexfil
    matter._bexfil(qb2)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2

    matter = Matter(qb2=qb2)
    assert matter.code == code
    assert matter.raw == raw
    assert matter.qb64b == qb64.encode("utf-8")
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test strip
    matter = Matter(qb2=bytearray(qb2), strip=True)
    assert matter.code == code
    assert matter.raw == raw

    # test with bad lead 1
    # 5 bytes with lead 1 = two triplets = b'\xffabcde'
    badqb64 = '5BAC_2FiY2Rl'  # '5BAC' + encodeB64(b'\xffabcde').decode("utf-8")
    badqb2 = decodeB64(badqb64)  # b'\xe4\x10\x02\xffabcde'

    with pytest.raises(ConversionError) as  ex:
        matter = Matter(qb64=badqb64)
    #assert str(ex.value) ==  'Non zeroed lead byte = 0xff.'
    assert str(ex.value) == 'Nonzero midpad bytes=0xff.'

    with pytest.raises(ConversionError) as  ex:
        matter = Matter(qb2=badqb2)
    #assert str(ex.value) == 'Non zeroed lead byte = 0xff.'
    assert str(ex.value) == 'Nonzero lead midpad bytes=0xff.'

    # test variable sized with leader 1 with code replacement
    code0 = MtrDex.Bytes_L0  # use leader 0 code but with lead size 1 raw
    code = MtrDex.Bytes_L1
    with pytest.raises(InvalidCodeSizeError):
        assert Matter._rawSize(code) == 2
    assert Matter._leadSize(code) == 1
    raw = b'abcde'  # 5 bytes two triplets with lead 1
    both = '5BAC'  # full code both hard and soft parts two quadlets/triplets
    qb64 = '5BACAGFiY2Rl'
    qb2 = b'\xe4\x10\x02\x00abcde'
    matter = Matter(raw=raw, code=code0)
    assert matter.raw == raw
    assert matter.code == code  # replaced
    assert matter.both == both
    assert matter.size == 2  # quadlets
    assert matter.fullSize == 12  # chars
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test variable sized with leader 1 with code replacement
    code2 = MtrDex.Bytes_L2  # use leader 0 code but with lead size 1 raw
    code = MtrDex.Bytes_L1
    with pytest.raises(InvalidCodeSizeError):
        assert Matter._rawSize(code) == 2
    assert Matter._leadSize(code) == 1
    raw = b'abcde'  # 5 bytes two triplets with lead 1
    both = '5BAC'  # full code both hard and soft parts two quadlets/triplets
    qb64 = '5BACAGFiY2Rl'
    qb2 = b'\xe4\x10\x02\x00abcde'
    matter = Matter(raw=raw, code=code2)
    assert matter.raw == raw
    assert matter.code == code  # replaced
    assert matter.both == both
    assert matter.size == 2  # quadlets
    assert matter.fullSize == 12  # chars
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test rize parameter to extract portion of raw passed in
    raw = b'abcdefghijk'  # extra bytes in raw
    both = '5BAC'  # full code both hard and soft parts two quadlets/triplets
    qb64 = '5BACAGFiY2Rl'
    qb2 = b'\xe4\x10\x02\x00abcde'
    matter = Matter(raw=raw, code=code, rize=5)
    assert matter.raw == raw[:5]
    assert matter.code == code
    assert matter.both == both
    assert matter.size == 2  # quadlets
    assert matter.fullSize == 12  # chars
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test variable sized with leader 2
    code = MtrDex.Bytes_L2
    with pytest.raises(InvalidCodeSizeError):
        assert Matter._rawSize(code) == 2
    assert Matter._leadSize(code) == 2
    raw = b'abcd'  # 4 bytes two triplets with lead 2
    both = '6BAC'  # full code both hard and soft parts two quadlets/triplets
    qb64 = '6BACAABhYmNk'
    qb2 = b'\xe8\x10\x02\x00\x00abcd'
    matter = Matter(raw=raw, code=code)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.both == both
    assert matter.size == 2  # quadlets
    assert matter.fullSize == 12  # chars
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    assert matter.qb64 == encodeB64(matter.qb2).decode("utf-8")
    assert matter.qb2 == decodeB64(matter.qb64.encode("utf-8"))

    matter._exfil(qb64.encode("utf-8"))
    assert matter.code == code
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2

    matter = Matter(qb64b=qb64.encode("utf-8"))
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64=qb64)
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64=qb64.encode("utf-8"))  # works for either
    assert matter.code == code
    assert matter.raw == raw

    # Test ._bexfil
    matter._bexfil(qb2)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2

    matter = Matter(qb2=qb2)
    assert matter.code == code
    assert matter.raw == raw
    assert matter.qb64b == qb64.encode("utf-8")
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test with bad lead 2
    # 4 bytes with lead 2 = two triplets = b'\xff\xffabcd'
    badqb64 = '6BAC__9hYmNk'  # '5BAC' + encodeB64(b'\xff\xffabcd').decode("utf-8")
    badqb2 = decodeB64(badqb64)  # b'\xe8\x10\x02\xff\xffabcd'

    with pytest.raises(ConversionError) as  ex:
        matter = Matter(qb64=badqb64)
    #assert str(ex.value) ==  'Non zeroed lead bytes = 0xffff.'
    assert str(ex.value) == 'Nonzero midpad bytes=0xffff.'

    with pytest.raises(ConversionError) as  ex:
        matter = Matter(qb2=badqb2)
    #assert str(ex.value) == 'Non zeroed lead bytes = 0xffff.'
    assert str(ex.value) == 'Nonzero lead midpad bytes=0xffff.'

    # test variable sized with leader 2 with code replacement
    code0 = MtrDex.Bytes_L0  # use leader 0 code but with lead size 2 raw
    code = MtrDex.Bytes_L2
    with pytest.raises(InvalidCodeSizeError):
        assert Matter._rawSize(code) == 2
    assert Matter._leadSize(code) == 2
    raw = b'abcd'  # 4 bytes two triplets with lead 2
    both = '6BAC'  # full code both hard and soft parts two quadlets/triplets
    qb64 = '6BACAABhYmNk'
    qb2 = b'\xe8\x10\x02\x00\x00abcd'
    matter = Matter(raw=raw, code=code0)
    assert matter.raw == raw
    assert matter.code == code  # replaced
    assert matter.both == both
    assert matter.size == 2  # quadlets
    assert matter.fullSize == 12  # chars
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test variable sized with leader 2 with code replacement
    code1 = MtrDex.Bytes_L1  # use leader 1 code but with lead size 2 raw
    code = MtrDex.Bytes_L2
    with pytest.raises(InvalidCodeSizeError):
        assert Matter._rawSize(code) == 2
    assert Matter._leadSize(code) == 2
    raw = b'abcd'  # 6 bytes two triplets with lead 2
    both = '6BAC'  # full code both hard and soft parts two quadlets/triplets
    qb64 = '6BACAABhYmNk'
    qb2 = b'\xe8\x10\x02\x00\x00abcd'
    matter = Matter(raw=raw, code=code1)
    assert matter.raw == raw
    assert matter.code == code  # replaced
    assert matter.both == both
    assert matter.size == 2  # quadlets
    assert matter.fullSize == 12  # chars
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test rize parameter to extract portion of raw passed in
    raw = b'abcdefghijk'  # extra bytes in raw
    both = '6BAC'  # full code both hard and soft parts two quadlets/triplets
    qb64 = '6BACAABhYmNk'
    qb2 = b'\xe8\x10\x02\x00\x00abcd'
    matter = Matter(raw=raw, code=code, rize=4)
    assert matter.raw == raw[:4]
    assert matter.code == code
    assert matter.both == both
    assert matter.size == 2  # quadlets
    assert matter.fullSize == 12  # chars
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test variable sized with leader 0
    code = MtrDex.Bytes_L0
    with pytest.raises(InvalidCodeSizeError):
        assert Matter._rawSize(code) == 0
    assert Matter._leadSize(code) == 0
    raw = b'abcdef'  # 6 bytes two triplets with lead 0
    both = '4BAC'  # full code both hard and soft parts two quadlets/triplets
    qb64 = '4BACYWJjZGVm'
    qb2 = b'\xe0\x10\x02abcdef'
    matter = Matter(raw=raw, code=code)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.both == both
    assert matter.size == 2  # quadlets
    assert matter.fullSize == 12  # chars
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    assert matter.qb64 == encodeB64(matter.qb2).decode("utf-8")
    assert matter.qb2 == decodeB64(matter.qb64.encode("utf-8"))

    matter._exfil(qb64.encode("utf-8"))
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64b=qb64.encode("utf-8"))
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64=qb64)
    assert matter.code == code
    assert matter.raw == raw

    matter = Matter(qb64=qb64.encode("utf-8"))  # works for either
    assert matter.code == code
    assert matter.raw == raw

    # Test ._bexfil
    matter._bexfil(qb2)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2

    matter = Matter(qb2=qb2)
    assert matter.code == code
    assert matter.raw == raw
    assert matter.qb64b == qb64.encode("utf-8")
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test variable sized with leader 0 with code replacement
    code1 = MtrDex.Bytes_L1  # use leader 1 code but with lead size 0 raw
    code = MtrDex.Bytes_L0
    with pytest.raises(InvalidCodeSizeError):
        assert Matter._rawSize(code) == 2
    assert Matter._leadSize(code) == 0
    raw = b'abcdef'  # 6 bytes two triplets with lead 0
    both = '4BAC'  # full code both hard and soft parts two quadlets/triplets
    qb64 = '4BACYWJjZGVm'
    qb2 = b'\xe0\x10\x02abcdef'
    matter = Matter(raw=raw, code=code0)
    assert matter.raw == raw
    assert matter.code == code  # replaced
    assert matter.both == both
    assert matter.size == 2  # quadlets
    assert matter.fullSize == 12  # chars
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test variable sized with leader 0 with code replacement
    code1 = MtrDex.Bytes_L2  # use leader 2 code but with lead size 0 raw
    code = MtrDex.Bytes_L0
    with pytest.raises(InvalidCodeSizeError):
        assert Matter._rawSize(code) == 2
    assert Matter._leadSize(code) == 0
    raw = b'abcdef'  # 6 bytes two triplets with lead 0
    both = '4BAC'  # full code both hard and soft parts two quadlets/triplets
    qb64 = '4BACYWJjZGVm'
    qb2 = b'\xe0\x10\x02abcdef'
    matter = Matter(raw=raw, code=code1)
    assert matter.raw == raw
    assert matter.code == code  # replaced
    assert matter.both == both
    assert matter.size == 2  # quadlets
    assert matter.fullSize == 12  # chars
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test rize parameter to extract portion of raw passed in
    raw = b'abcdefghijk'  # extra bytes in raw
    both = '4BAC'  # full code both hard and soft parts two quadlets/triplets
    qb64 = '4BACYWJjZGVm'
    qb2 = b'\xe0\x10\x02abcdef'
    matter = Matter(raw=raw, code=code, rize=6)
    assert matter.raw == raw[:6]
    assert matter.code == code
    assert matter.both == both
    assert matter.size == 2  # quadlets
    assert matter.fullSize == 12  # chars
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # text big code substitution for size bigger than 4095  4k
    code0 = MtrDex.Bytes_L0
    code = MtrDex.Bytes_Big_L0
    with pytest.raises(InvalidCodeSizeError):
        assert Matter._rawSize(code) == 2
    assert Matter._leadSize(code) == 0
    raw = b'ABCDEFGHIJKLMNOPabcdefghijklmnop' * 129 * 3
    assert len(raw) == 32 * 129 * 3 == 12384
    assert len(raw) > (64 ** 2 - 1) * 3  # 12282
    assert not len(raw) % 3
    both = '7AABABAg'  # full code both hard and soft parts two quadlets/triplets
    matter = Matter(raw=raw, code=code0)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.both == both
    assert matter.size == 4128 == len(raw) / 3  # quadlets
    assert matter.fullSize == 16520  # chars

    # text big code substitution for size bigger than 4095  4k replacement
    code1 = MtrDex.Bytes_L1
    code = MtrDex.Bytes_Big_L0
    with pytest.raises(InvalidCodeSizeError):
        assert Matter._rawSize(code) == 2
    assert Matter._leadSize(code) == 0
    matter = Matter(raw=raw, code=code1)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.both == both
    assert matter.size == 4128 == len(raw) / 3  # quadlets
    assert matter.fullSize == 16520  # chars

    # text big code substitution for size bigger than 4095  4k
    code2 = MtrDex.Bytes_L2
    code = MtrDex.Bytes_Big_L0
    with pytest.raises(InvalidCodeSizeError):
        assert Matter._rawSize(code) == 2
    assert Matter._leadSize(code) == 0
    matter = Matter(raw=raw, code=code2)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.both == both
    assert matter.size == 4128 == len(raw) / 3  # quadlets
    assert matter.fullSize == 16520  # chars

    #  add crypt for encrypted x25519

    # test other codes
    sig = (b"\x99\xd2<9$$0\x9fk\xfb\x18\xa0\x8c@r\x122.k\xb2\xc7\x1fp\x0e'm\x8f@"
           b'\xaa\xa5\x8c\xc8n\x85\xc8!\xf6q\x91p\xa9\xec\xcf\x92\xaf)\xde\xca'
           b'\xfc\x7f~\xd7o|\x17\x82\x1d\xd4<o"\x81&\t')

    sig64b = encodeB64(sig)
    assert sig64b == b'mdI8OSQkMJ9r-xigjEByEjIua7LHH3AOJ22PQKqljMhuhcgh9nGRcKnsz5KvKd7K_H9-1298F4Id1DxvIoEmCQ=='
    sig64 = sig64b.decode("utf-8")
    assert sig64 == 'mdI8OSQkMJ9r-xigjEByEjIua7LHH3AOJ22PQKqljMhuhcgh9nGRcKnsz5KvKd7K_H9-1298F4Id1DxvIoEmCQ=='

    qsig64 = '0BCZ0jw5JCQwn2v7GKCMQHISMi5rsscfcA4nbY9AqqWMyG6FyCH2cZFwqezPkq8p3sr8f37Xb3wXgh3UPG8igSYJ'
    #'0BmdI8OSQkMJ9r-xigjEByEjIua7LHH3AOJ22PQKqljMhuhcgh9nGRcKnsz5KvKd7K_H9-1298F4Id1DxvIoEmCQ'
    qsig64b = qsig64.encode("utf-8")
    #b'0BmdI8OSQkMJ9r-xigjEByEjIua7LHH3AOJ22PQKqljMhuhcgh9nGRcKnsz5KvKd7K_H9-1298F4Id1DxvIoEmCQ'
    qsigB2 = (b"\xd0\x10\x99\xd2<9$$0\x9fk\xfb\x18\xa0\x8c@r\x122.k\xb2\xc7\x1fp\x0e'm"
              b'\x8f@\xaa\xa5\x8c\xc8n\x85\xc8!\xf6q\x91p\xa9\xec\xcf\x92\xaf)'
              b'\xde\xca\xfc\x7f~\xd7o|\x17\x82\x1d\xd4<o"\x81&\t')

    #(b'\xd0\x19\x9d#\xc3\x92BC\t\xf6\xbf\xb1\x8a\x08\xc4\x07!#"\xe6\xbb,q\xf7'
              #b'\x00\xe2v\xd8\xf4\n\xaaX\xcc\x86\xe8\\\x82\x1fg\x19\x17\n\x9e\xcc'
              #b'\xf9*\xf2\x9d\xec\xaf\xc7\xf7\xedv\xf7\xc1x!\xddC\xc6\xf2(\x12`\x90')

    matter = Matter(raw=sig, code=MtrDex.Ed25519_Sig)
    assert matter.raw == sig
    assert matter.code == MtrDex.Ed25519_Sig
    assert matter.qb64 == qsig64
    assert matter.qb64b == qsig64b
    assert matter.qb2 == qsigB2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    matter = Matter(qb64b=qsig64b)
    assert matter.raw == sig
    assert matter.code == MtrDex.Ed25519_Sig
    assert matter.qb64 == qsig64
    assert matter.qb64b == qsig64b
    assert matter.qb2 == qsigB2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    matter = Matter(qb64=qsig64)
    assert matter.raw == sig
    assert matter.code == MtrDex.Ed25519_Sig
    assert matter.qb64 == qsig64
    assert matter.qb64b == qsig64b
    assert matter.qb2 == qsigB2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    matter = Matter(qb2=qsigB2)
    assert matter.raw == sig
    assert matter.code == MtrDex.Ed25519_Sig
    assert matter.qb64 == qsig64
    assert matter.qb64b == qsig64b
    assert matter.qb2 == qsigB2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test short
    val = int("F77F", 16)
    assert val == 63359
    raw = val.to_bytes(2, 'big')
    assert raw == b'\xf7\x7f'
    cs = len(MtrDex.Short)
    assert cs == 1
    ps = cs % 4
    assert ps == 1
    txt = encodeB64(bytes([0]*ps) + raw)
    assert txt == b'APd_'  # b'938='
    qb64b = MtrDex.Short.encode("utf-8") + txt[ps:]
    assert qb64b == b'MPd_'  # b'M938'
    qb64 = qb64b.decode("utf-8")
    qb2 = decodeB64(qb64b)
    assert qb2 == b'0\xf7\x7f'  # b'3\xdd\xfc'
    bs = ceil((cs * 3) / 4)
    assert qb2[bs:] == raw  # stable value in qb2
    assert encodeB64(qb2) == qb64b

    matter = Matter(raw=raw, code=MtrDex.Short)
    assert matter.raw == raw
    assert matter.code == MtrDex.Short
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    bs = ceil((len(matter.code) * 3) / 4)
    assert matter.qb2[bs:] == matter.raw
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    matter = Matter(qb64b=qb64b)
    assert matter.raw == raw
    assert matter.code == MtrDex.Short
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    bs = ceil((len(matter.code) * 3) / 4)
    assert matter.qb2[bs:] == matter.raw
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    matter = Matter(qb64=qb64)
    assert matter.raw == raw
    assert matter.code == MtrDex.Short
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    bs = ceil((len(matter.code) * 3) / 4)
    assert matter.qb2[bs:] == matter.raw
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    matter = Matter(qb2=qb2)
    assert matter.raw == raw
    assert matter.code == MtrDex.Short
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    bs = ceil((len(matter.code) * 3) / 4)
    assert matter.qb2[bs:] == matter.raw
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test long
    val = int("F7F33F7F", 16)
    assert val == 4159913855
    raw = val.to_bytes(4, 'big')
    assert raw == b'\xf7\xf3?\x7f'
    cs = len(MtrDex.Long)
    assert cs == 2
    ps = cs % 4
    assert ps == 2
    txt = encodeB64(bytes([0]*ps) + raw)
    assert txt == b'AAD38z9_'  # b'9_M_fw=='
    qb64b = MtrDex.Long.encode("utf-8") + txt[ps:]
    assert qb64b == b'0HD38z9_'  # b'0H9_M_fw'
    qb64 = qb64b.decode("utf-8")
    qb2 = decodeB64(qb64b)
    assert qb2 == b'\xd0p\xf7\xf3?\x7f'  # b'\xd0\x7f\x7f3\xf7\xf0'
    bs = ceil((cs * 3) / 4)
    assert qb2[cs:] == raw  # stable value in qb2
    assert encodeB64(qb2) == qb64b

    matter = Matter(raw=raw, code=MtrDex.Long)
    assert matter.raw == raw
    assert matter.code == MtrDex.Long
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    bs = ceil((len(matter.code) * 3) / 4)
    assert matter.qb2[bs:] == matter.raw
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    matter = Matter(qb64b=qb64b)
    assert matter.raw == raw
    assert matter.code == MtrDex.Long
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    bs = ceil((len(matter.code) * 3) / 4)
    assert matter.qb2[bs:] == matter.raw
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    matter = Matter(qb64=qb64)
    assert matter.raw == raw
    assert matter.code == MtrDex.Long
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    bs = ceil((len(matter.code) * 3) / 4)
    assert matter.qb2[bs:] == matter.raw
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    matter = Matter(qb2=qb2)
    assert matter.raw == raw
    assert matter.code == MtrDex.Long
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    bs = ceil((len(matter.code) * 3) / 4)
    assert matter.qb2[bs:] == matter.raw
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False

    # test Label1
    code = MtrDex.Label1
    raw = b'*'
    qb64 = 'VAAq'
    qb64b = qb64.encode("utf-8")
    qb2 = decodeB64(qb64b)

    matter = Matter(raw=raw, code=code)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False
    assert not matter.special
    assert matter.composable

    matter = Matter(qb64b=qb64b)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False
    assert not matter.special
    assert matter.composable

    matter = Matter(qb64=qb64)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False
    assert not matter.special
    assert matter.composable

    matter = Matter(qb2=qb2)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False
    assert not matter.special
    assert matter.composable

    # test Label2
    code = MtrDex.Label2
    raw = b'@&'
    qb64 = 'WEAm'
    qb64b = qb64.encode("utf-8")
    qb2 = decodeB64(qb64b)

    matter = Matter(raw=raw, code=code)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False
    assert not matter.special
    assert matter.composable

    matter = Matter(qb64b=qb64b)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False
    assert not matter.special
    assert matter.composable

    matter = Matter(qb64=qb64)
    assert matter.raw == raw
    assert matter.code == code
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False
    assert not matter.special
    assert matter.composable

    matter = Matter(qb2=qb2)
    assert matter.raw == raw
    assert matter.code ==code
    assert matter.qb64 == qb64
    assert matter.qb64b == qb64b
    assert matter.qb2 == qb2
    assert matter.transferable == True
    assert matter.digestive == False
    assert matter.prefixive == False
    assert not matter.special
    assert matter.composable




    """ Done Test """


def test_matter_special():
    """
    Test Matter instances using code with special soft values
    """
    # test Tag3
    code = MtrDex.Tag3
    soft = 'icp'
    qb64 = 'Xicp'
    qb2 = b"^')"
    raw = b''

    matter = Matter(code=code, soft=soft)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    code = matter.code
    soft = matter.soft
    qb2 = matter.qb2
    qb64 = matter.qb64

    matter = Matter(qb2=qb2)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    matter = Matter(qb64=qb64)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    # Test corner conditions
    # Empty raw
    matter = Matter(raw=b'', code=code, soft=soft)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    #non empty raw ignored since code special, forces empty raw
    badraw = b'abcdefg'
    matter = Matter(raw=badraw, code=code, soft=soft)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    #raw None
    matter = Matter(code=code, soft=soft)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    # soft extra chars ignored
    bigsoft = 'icprot'
    matter = Matter(code=code, soft=bigsoft)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    # soft bytes not str
    bigsoft = b'icprot'
    matter = Matter(code=code, soft=bigsoft)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    # soft too small
    weesoft = 'ic'
    with pytest.raises(SoftMaterialError):
        matter = Matter(code=code, soft=weesoft)

    # soft not B64 chars
    badsoft = b'#@$%^&*!'
    with pytest.raises(InvalidSoftError):
        matter = Matter(code=code, soft=badsoft)

    #non empty raw and badsoft
    badraw = b'abcdefg'
    badsoft = b'#@$%^&*!'
    with pytest.raises(InvalidSoftError):
        matter = Matter(raw=badraw, code=code, soft=badsoft)

    # soft but not special code
    numraw = b'\xf7\x7f'
    matter = Matter(raw=numraw, code=MtrDex.Short, soft=soft)
    assert matter.code == matter.hard == MtrDex.Short
    assert matter.soft == ''
    assert matter.raw == numraw
    assert not matter.special
    assert matter.composable

    # test GramHead
    code = MtrDex.GramHead
    assert code == 'b'

    p = 'm'  # protocol
    v = 'B' # version
    i = 'D'  # ilk
    soft = p + v + i
    assert soft == 'mBD'

    cnt = 37
    raw = cnt.to_bytes(3)
    assert raw == b'\x00\x00%'
    textb = encodeB64(raw)
    assert textb == b'AAAl'
    codeb = code.encode()
    softb = soft.encode()
    qb64b = codeb + softb + textb
    assert qb64b == b'bmBDAAAl'
    qb64 = qb64b.decode()
    qb2 = decodeB64(qb64b)
    assert qb2 == b'n`C\x00\x00%'

    header = Matter(raw=raw, code=code, soft=soft)
    assert header.code == code
    assert header.soft == soft
    assert header.raw == raw
    assert header.qb64 == qb64
    assert header.qb64b == qb64b
    assert header.qb2 == qb2
    assert header.transferable
    assert not header.digestive
    assert not header.prefixive
    assert header.special
    assert header.composable

    header = Matter(qb64b=qb64b)
    assert header.code == code
    assert header.soft == soft
    assert header.raw == raw
    assert header.qb64 == qb64
    assert header.qb64b == qb64b
    assert header.qb2 == qb2
    assert header.transferable
    assert not header.digestive
    assert not header.prefixive
    assert header.special
    assert header.composable

    header = Matter(qb64=qb64)
    assert header.code == code
    assert header.soft == soft
    assert header.raw == raw
    assert header.qb64 == qb64
    assert header.qb64b == qb64b
    assert header.qb2 == qb2
    assert header.transferable
    assert not header.digestive
    assert not header.prefixive
    assert header.special
    assert header.composable

    header = Matter(qb2=qb2)
    assert header.code == code
    assert header.soft == soft
    assert header.raw == raw
    assert header.qb64 == qb64
    assert header.qb64b == qb64b
    assert header.qb2 == qb2
    assert header.transferable
    assert not header.digestive
    assert not header.prefixive
    assert header.special
    assert header.composable


    # Test escape code
    code = MtrDex.Escape
    rs = Matter._rawSize(code)  # raw size
    soft = ''
    qb64 = '1AAO'
    qb2 = b'\xd4\x00\x0e'
    raw = b''

    assert rs == 0  # empty raw only hard code

    matter = Matter(raw=raw, code=code)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert not matter.special
    assert matter.composable

    matter = Matter(qb2=qb2)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert not matter.special
    assert matter.composable

    matter = Matter(qb64=qb64)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert not matter.special
    assert matter.composable


    # Test TBD0S  '1__-'
    # soft special but valid non-empty raw as part of primitive
    code = MtrDex.TBD0S  # sizes '1__-': Sizage(hs=4, ss=2, xs=0, fs=12, ls=0),
    rs = Matter._rawSize(code)  # raw size
    soft = 'TG'
    qb64 = '1__-TGB1dnd4'
    qb2 = b'\xd7\xff\xfeL`uvwx'
    raw = b'uvwx'

    assert rs == 4

    bigsoft = 'TGIF'
    extraw = b'uvwxyz'

    matter = Matter(raw=extraw, code=code, soft=bigsoft)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    matter = Matter(qb2=qb2)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    matter = Matter(qb64=qb64)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    # Same as above but raw all zeros

    qb64 = '1__-TGAAAAAA'
    qb2 = b'\xd7\xff\xfeL`\x00\x00\x00\x00'
    raw = b'\x00\x00\x00\x00'

    assert rs == 4

    bigsoft = 'TGIF'
    extraw = bytearray([0] * 7)

    matter = Matter(raw=extraw, code=code, soft=bigsoft)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    # Test TBD1S  '2__-'
    # soft special but valid non-empty raw as part of primitive
    code = MtrDex.TBD1S  # sizes '2__-': Sizage(hs=4, ss=2, xs=1, fs=12, ls=1),
    rs = Matter._rawSize(code)  # raw size
    soft = 'T'
    qb64 = '2__-_TAAdXZ3'  # see prepad and see lead byte
    qb2 = b'\xdb\xff\xfe\xfd0\x00uvw'
    raw = b'uvw'

    assert rs == 3

    bigsoft = 'TGIF'
    extraw = b'uvwxyz'

    matter = Matter(raw=extraw, code=code, soft=bigsoft)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    matter = Matter(qb2=qb2)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    matter = Matter(qb64=qb64)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    # Same as above but raw all zeros

    qb64 = '2__-_TAAAAAA'
    qb2 = b'\xdb\xff\xfe\xfd0\x00\x00\x00\x00'
    raw = b'\x00\x00\x00'

    assert rs == 3

    bigsoft = 'TGIF'
    extraw = bytearray([0] * 7)

    matter = Matter(raw=extraw, code=code, soft=bigsoft)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    # Test TBD2S  '3__-'
    # soft special but valid non-empty raw as part of primitive
    code = MtrDex.TBD2S  # sizes '2__-': Sizage(hs=4, ss=2, fs=12, ls=1),
    rs = Matter._rawSize(code)  # raw size
    soft = 'TG'
    qb64 = '3__-TGAAAHV2'  # see lead byte
    qb2 = b'\xdf\xff\xfeL`\x00\x00uv'
    raw = b'uv'

    assert rs == 2

    bigsoft = 'TGIF'
    extraw = b'uvwxyz'

    matter = Matter(raw=extraw, code=code, soft=bigsoft)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    matter = Matter(qb2=qb2)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    matter = Matter(qb64=qb64)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable

    # Same as above but raw all zeros

    qb64 = '3__-TGAAAAAA'
    qb2 = b'\xdf\xff\xfeL`\x00\x00\x00\x00'
    raw = b'\x00\x00'

    assert rs == 2

    bigsoft = 'TGIF'
    extraw = bytearray([0] * 7)

    matter = Matter(raw=extraw, code=code, soft=bigsoft)
    assert matter.code == matter.hard == code
    assert matter.soft == soft
    assert matter.raw == raw
    assert matter.qb64 == qb64
    assert matter.qb2 == qb2
    assert matter.special
    assert matter.composable


    """ Done Test """


def test_seqner():
    """
    Test Seqner sequence number subclass Matter
    """
    number = Seqner()  # defaults to zero
    assert number.raw == b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
    assert number.code == MtrDex.Salt_128
    assert number.sn == 0
    assert number.snh == '0'
    assert number.qb64 == '0AAAAAAAAAAAAAAAAAAAAAAA'
    assert number.qb64b == b'0AAAAAAAAAAAAAAAAAAAAAAA'
    assert number.qb2 == b'\xd0\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'

    snraw = b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
    snqb64b = b'0AAAAAAAAAAAAAAAAAAAAAAA'
    snqb64 = '0AAAAAAAAAAAAAAAAAAAAAAA'
    snqb2 = b'\xd0\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'

    with pytest.raises(RawMaterialError):
        number = Seqner(raw=b'')

    with pytest.raises(InvalidValueError):  # negative
        number = Seqner(sn=-1)

    with pytest.raises(ValidationError): # too big
        number = Seqner(sn=(256 ** 16))

    number = Seqner(qb64b=snqb64b)
    assert number.raw == snraw
    assert number.code == MtrDex.Salt_128
    assert number.sn == 0
    assert number.snh == '0'
    assert number.qb64 == snqb64
    assert number.qb64b == snqb64b
    assert number.qb2 == snqb2

    number = Seqner(qb64=snqb64)
    assert number.raw == snraw
    assert number.code == MtrDex.Salt_128
    assert number.sn == 0
    assert number.snh == '0'
    assert number.qb64 == snqb64
    assert number.qb64b == snqb64b
    assert number.qb2 == snqb2

    number = Seqner(qb2=snqb2)
    assert number.raw == snraw
    assert number.code == MtrDex.Salt_128
    assert number.sn == 0
    assert number.snh == '0'
    assert number.qb64 == snqb64
    assert number.qb64b == snqb64b
    assert number.qb2 == snqb2

    number = Seqner(raw=snraw)
    assert number.raw == snraw
    assert number.code == MtrDex.Salt_128
    assert number.sn == 0
    assert number.snh == '0'
    assert number.qb64 == snqb64
    assert number.qb64b == snqb64b
    assert number.qb2 == snqb2

    # test priority lower for sn and snh
    number = Seqner(qb64b=snqb64b, sn=5, snh='a')
    assert number.raw == snraw
    assert number.code == MtrDex.Salt_128
    assert number.sn == 0
    assert number.snh == '0'
    assert number.qb64 == snqb64
    assert number.qb64b == snqb64b
    assert number.qb2 == snqb2

    number = Seqner(qb64=snqb64, sn=5, snh='a')
    assert number.raw == snraw
    assert number.code == MtrDex.Salt_128
    assert number.sn == 0
    assert number.snh == '0'
    assert number.qb64 == snqb64
    assert number.qb64b == snqb64b
    assert number.qb2 == snqb2

    number = Seqner(qb2=snqb2, sn=5, snh='a')
    assert number.raw == snraw
    assert number.code == MtrDex.Salt_128
    assert number.sn == 0
    assert number.snh == '0'
    assert number.qb64 == snqb64
    assert number.qb64b == snqb64b
    assert number.qb2 == snqb2

    number = Seqner(raw=snraw, sn=5, snh='a')
    assert number.raw == snraw
    assert number.code == MtrDex.Salt_128
    assert number.sn == 0
    assert number.snh == '0'
    assert number.qb64 == snqb64
    assert number.qb64b == snqb64b
    assert number.qb2 == snqb2

    number = Seqner(sn=5, snh='a')
    assert number.raw == b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05'
    assert number.code == MtrDex.Salt_128
    assert number.sn == 5
    assert number.snh == '5'
    assert number.qb64 == '0AAAAAAAAAAAAAAAAAAAAAAF'  # '0AAAAAAAAAAAAAAAAAAAAABQ'
    assert number.qb64b == b'0AAAAAAAAAAAAAAAAAAAAAAF'
    assert number.qb2 == b'\xd0\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05'
    # b'\xd0\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00P'

    number = Seqner(snh='a')
    assert number.raw == b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\n'
    assert number.code == MtrDex.Salt_128
    assert number.sn == 10
    assert number.snh == 'a'
    assert number.qb64 == '0AAAAAAAAAAAAAAAAAAAAAAK'  # '0AAAAAAAAAAAAAAAAAAAAACg'
    assert number.qb64b == b'0AAAAAAAAAAAAAAAAAAAAAAK'
    assert number.qb2 == b'\xd0\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\n'
    # b'\xd0\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xa0'

    # More tests
    snraw = b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05'
    snqb64b = b'0AAAAAAAAAAAAAAAAAAAAAAF'  # b'0AAAAAAAAAAAAAAAAAAAAABQ'
    snqb64 = '0AAAAAAAAAAAAAAAAAAAAAAF'  # '0AAAAAAAAAAAAAAAAAAAAABQ'
    snqb2 = b'\xd0\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05'
    #b'\xd0\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00P'

    number = Seqner(qb64b=snqb64b)
    assert number.raw == snraw
    assert number.code == MtrDex.Salt_128
    assert number.sn == 5
    assert number.snh == '5'
    assert number.qb64 == snqb64
    assert number.qb64b == snqb64b
    assert number.qb2 == snqb2

    number = Seqner(qb64=snqb64)
    assert number.raw == snraw
    assert number.code == MtrDex.Salt_128
    assert number.sn == 5
    assert number.snh == '5'
    assert number.qb64 == snqb64
    assert number.qb64b == snqb64b
    assert number.qb2 == snqb2

    number = Seqner(qb2=snqb2, sn=5)
    assert number.raw == snraw
    assert number.code == MtrDex.Salt_128
    assert number.sn == 5
    assert number.snh == '5'
    assert number.qb64 == snqb64
    assert number.qb64b == snqb64b
    assert number.qb2 == snqb2

    number = Seqner(raw=snraw, sn=5)
    assert number.raw == snraw
    assert number.code == MtrDex.Salt_128
    assert number.sn == 5
    assert number.snh == '5'
    assert number.qb64 == snqb64
    assert number.qb64b == snqb64b
    assert number.qb2 == snqb2

    """ Done Test """


def test_number():
    """
    Test Number subclass of Matter
    """

    assert asdict(NumDex) == {
        'Short': 'M',
        'Long': '0H',
        'Tall': 'R',
        'Big': 'N',
        'Large': 'S',
        'Great': 'T',
        'Huge': '0A',
        'Vast': 'U'
    }

    assert Number.Codes == \
    {
        'Short': 'M',
        'Long': '0H',
        'Tall': 'R',
        'Big': 'N',
        'Large': 'S',
        'Great': 'T',
        'Huge': '0A',
        'Vast': 'U'
    }


    assert Number.Names == \
    {
        'M': 'Short',
        '0H': 'Long',
        'R': 'Tall',
        'N': 'Big',
        'S': 'Large',
        'T': 'Great',
        '0A': 'Huge',
        'U': 'Vast'
    }


    with pytest.raises(EmptyMaterialError):
        number = Number(raw=b'')  # missing code

    with pytest.raises(RawMaterialError):
        number = Number(raw=b'', code=MtrDex.Short)  # empty raw

    with pytest.raises(InvalidValueError):
        number = Number(num=-1)  # negative

    # when code provided does not dynamically size code
    with pytest.raises(InvalidValueError):
        number = Number(num=256 ** 2, code=MtrDex.Short)  # wrong code for num


    number = Number()  # test defaults, num is None forces to zero, code dynamic
    assert number.code == NumDex.Short
    assert number.raw == b'\x00\x00'
    assert number.qb64 == 'MAAA'
    assert number.qb64b == b'MAAA'
    assert number.qb2 == b'0\x00\x00'
    assert number.num == 0
    assert number.numh == '0'
    assert number.sn == 0
    assert number.snh == '0'
    assert number.onkey == '00000000000000000000000000000000'
    assert len(number.onkey) == 32
    assert number.huge == '0AAAAAAAAAAAAAAAAAAAAAAA'
    assert len(number.huge) == 24
    assert not number.positive
    assert number.inceptive
    assert hex(int.from_bytes(number.qb2, 'big')) == '0x300000'

    # test num as empty string defaults to 0
    number = Number(num='')
    assert number.num == 0

    # test numh as empty string defaults to 0
    number = Number(numh='')
    assert number.num == 0

    # test negative  error
    with pytest.raises(InvalidValueError):
        number = Number(num=-5)

    # test not integer
    with pytest.raises(InvalidValueError):
        number = Number(num=0.0)

    with pytest.raises(InvalidValueError):
        number = Number(num=1.0)

    with pytest.raises(InvalidValueError):
        number = Number(num=1.5)

    with pytest.raises(InvalidValueError):
        number = Number(num=-2.0)

    with pytest.raises(InvalidValueError):
        number = Number(num=" :")

    # force bigger code for smaller number like for lexicographic namespace
    # which must be fixed length no matter the numeric value such as sequence
    # numbers in namespaces for lmdb
    number = Number(num=1, code=NumDex.Huge)
    assert number.qb64 == '0AAAAAAAAAAAAAAAAAAAAAAB'
    assert len(number.raw) == 16
    assert NumDex.Huge == MtrDex.Salt_128


    num = (256 ** 18 - 1)  # too big to represent
    assert num == 22300745198530623141535718272648361505980415
    numh = f"{num:x}"
    assert numh == 'ffffffffffffffffffffffffffffffffffff'
    assert len(numh) == 18 * 2

    with pytest.raises(InvalidValueError):
        number = Number(num=num)

    with pytest.raises(InvalidValueError):
        number = Number(numh=numh)


    num = (256 ** 2 - 1)
    assert num == 65535
    numh = f"{num:x}"
    assert numh == 'ffff'
    code = NumDex.Short
    raw = b'\xff\xff'
    nqb64 = 'MP__'  # 'M__8'
    nqb2 = b'0\xff\xff'  # b'3\xff\xfc'
    assert hex(int.from_bytes(nqb2, 'big')) == '0x30ffff'

    number = Number(num=num)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num == number.sn
    assert number.numh == numh == number.snh
    assert number.onkey == '0000000000000000000000000000ffff'
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(sn=num)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num == number.sn
    assert number.numh == numh == number.snh
    assert number.onkey == '0000000000000000000000000000ffff'
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(num=num, sn=0)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num == number.sn
    assert number.numh == numh == number.snh
    assert number.onkey == '0000000000000000000000000000ffff'
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(num=numh)  # num can be hext str too
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.onkey == '0000000000000000000000000000ffff'
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(snh=numh)  # num can be hext str too
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num == number.sn
    assert number.numh == numh == number.snh
    assert number.onkey == '0000000000000000000000000000ffff'
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(numh=numh, snh="0")  # num can be hext str too
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num == number.sn
    assert number.numh == numh == number.snh
    assert number.onkey == '0000000000000000000000000000ffff'
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(numh=numh)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.onkey == '0000000000000000000000000000ffff'
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(qb64=nqb64)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.onkey == '0000000000000000000000000000ffff'
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(qb2=nqb2)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.onkey == '0000000000000000000000000000ffff'
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(raw=raw, code=code)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.onkey == '0000000000000000000000000000ffff'
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    num = (256 ** 5 - 1)
    assert num == 1099511627775
    numh = f"{num:x}"
    assert numh == 'ffffffffff'
    raw = b'\xff\xff\xff\xff\xff'
    code = NumDex.Tall
    nqb64 = 'RP______'  # '0HD_____'  # '0H_____w'
    nqb2 = b'D\xff\xff\xff\xff\xff' # b'\xd0p\xff\xff\xff\xff'

    number = Number(num=num)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(numh=numh)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(qb64=nqb64)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(qb2=nqb2)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive

    number = Number(raw=raw, code=code)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    num = (256 ** 8 - 1)
    assert num == 18446744073709551615
    numh = f"{num:x}"
    assert numh == 'ffffffffffffffff'
    raw = b'\xff\xff\xff\xff\xff\xff\xff\xff'
    code = NumDex.Big
    nqb64 = 'NP__________'  # 'N__________8'
    nqb2 = b'4\xff\xff\xff\xff\xff\xff\xff\xff'

    number = Number(num=num)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(numh=numh)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(qb64=nqb64)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(qb2=nqb2)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(raw=raw, code=code)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    num = (256 ** 11 - 1)
    assert num == 309485009821345068724781055
    numh = f"{num:x}"
    assert numh == 'ffffffffffffffffffffff'
    raw = b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff'
    code = NumDex.Large
    nqb64 = 'SP______________' # 'NP__________'  # 'N__________8'
    nqb2 = b'H\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff' # b'4\xff\xff\xff\xff\xff\xff\xff\xff'

    number = Number(num=num)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(numh=numh)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(qb64=nqb64)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(qb2=nqb2)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(raw=raw, code=code)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    num = (256 ** 14 - 1)
    assert num == 5192296858534827628530496329220095
    numh = f"{num:x}"
    assert numh == 'ffffffffffffffffffffffffffff'
    raw = b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff'
    code = NumDex.Great
    nqb64 = 'TP__________________' # '0AD_____________________'
    nqb2 = b'L\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff'
    # b'\xd0\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff'

    number = Number(num=num)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.onkey == '0000ffffffffffffffffffffffffffff'
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(numh=numh)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(qb64=nqb64)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(qb2=nqb2)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    number = Number(raw=raw, code=code)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    num = (256 ** 17 - 1)
    assert num == 87112285931760246646623899502532662132735
    numh = f"{num:x}"
    assert numh == 'ffffffffffffffffffffffffffffffffff'
    raw = b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff'
    code = NumDex.Vast
    nqb64 = 'UP______________________' #'TP__________________'
    nqb2 =  b'P\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff'
    # b'L\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff'

    number = Number(num=num)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw
    with pytest.raises(InvalidValueError):
        number.huge  # too big for huge
    with pytest.raises(InvalidValueError):
        number.onkey  # too big for onkey

    number = Number(numh=numh)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw
    with pytest.raises(InvalidValueError):
        number.huge  # too big for huge

    number = Number(qb64=nqb64)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw
    with pytest.raises(InvalidValueError):
        number.huge  # too big for huge

    number = Number(qb2=nqb2)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw
    with pytest.raises(InvalidValueError):
        number.huge  # too big for huge

    number = Number(raw=raw, code=code)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw
    with pytest.raises(InvalidValueError):
        number.huge  # too big for huge

    # tests with wrong size raw for code short
    num = (256 ** 2 - 1)
    assert num == 65535
    numh = f"{num:x}"
    assert numh == 'ffff'
    raw = b'\xff\xff'
    code = NumDex.Short
    nqb64 = 'MP__'  # 'M__8'
    nqb2 = b'0\xff\xff'  # b'3\xff\xfc'

    # raw to large for code, then truncates
    raw2bad = b'\xff\xff\xff\xff'
    assert raw != raw2bad
    assert len(raw2bad) > len(raw)

    number = Number(raw=raw2bad, code=code)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    # raw to small for code raises error
    raw2bad = b'\xff'
    assert raw != raw2bad
    assert len(raw2bad) < len(raw)

    with pytest.raises(RawMaterialError):
        number = Number(raw=raw2bad, code=code)

    # tests with wrong size raw for code long
    num = (256 ** 4 - 1)
    assert num == 4294967295
    numh = f"{num:x}"
    assert numh == 'ffffffff'
    raw = b'\xff\xff\xff\xff'
    code = NumDex.Long
    nqb64 = '0HD_____'  # '0H_____w'
    nqb2 = b'\xd0p\xff\xff\xff\xff'  # b'\xd0\x7f\xff\xff\xff\xf0'

    # raw to large for code, then truncates
    raw2bad = b'\xff\xff\xff\xff\xff'
    assert raw != raw2bad
    assert len(raw2bad) > len(raw)

    number = Number(raw=raw2bad, code=code)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    # raw too small for code raises error
    raw2bad = b'\xff'
    assert raw != raw2bad
    assert len(raw2bad) < len(raw)

    with pytest.raises(RawMaterialError):
        number = Number(raw=raw2bad, code=code)


    # tests with wrong size raw for code large
    num = (256 ** 5 - 1)
    assert num == 1099511627775
    numh = f"{num:x}"
    assert numh == 'ffffffffff'
    raw = b'\xff\xff\xff\xff\xff'
    code = NumDex.Tall
    nqb64 = 'RP______'  # '0HD_____'  # '0H_____w'
    nqb2 = b'D\xff\xff\xff\xff\xff' # b'\xd0p\xff\xff\xff\xff'


    # raw to large for code, then truncates
    raw2bad = b'\xff\xff\xff\xff\xff\xff'
    assert raw != raw2bad
    assert len(raw2bad) > len(raw)

    number = Number(raw=raw2bad, code=code)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    # raw too small for code raises error
    raw2bad = b'\xff'
    assert raw != raw2bad
    assert len(raw2bad) < len(raw)

    with pytest.raises(RawMaterialError):
        number = Number(raw=raw2bad, code=code)

    # tests with wrong size raw for code big
    num = (256 ** 8 - 1)
    assert num == 18446744073709551615
    numh = f"{num:x}"
    assert numh == 'ffffffffffffffff'
    raw = b'\xff\xff\xff\xff\xff\xff\xff\xff'
    code = NumDex.Big
    nqb64 = 'NP__________'  #'N__________8'
    nqb2 = b'4\xff\xff\xff\xff\xff\xff\xff\xff' # b'7\xff\xff\xff\xff\xff\xff\xff\xfc'


    # raw to large for code, then truncates
    raw2bad = b'\xff\xff\xff\xff\xff\xff\xff\xff\xff'
    assert raw != raw2bad
    assert len(raw2bad) > len(raw)

    number = Number(raw=raw2bad, code=code)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    # raw to small for code raises error
    raw2bad = b'\xff'
    assert raw != raw2bad
    assert len(raw2bad) < len(raw)

    with pytest.raises(RawMaterialError):
        number = Number(raw=raw2bad, code=code)

    # tests with wrong size raw for code huge
    num = (256 ** 16 - 1)
    assert num == 340282366920938463463374607431768211455
    numh = f"{num:x}"
    assert numh == 'ffffffffffffffffffffffffffffffff'
    raw = b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff'
    code = NumDex.Huge
    nqb64 = '0AD_____________________'  # '0A_____________________w'
    nqb2 = b'\xd0\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff'
    #b'\xd0\x0f\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xf0'

    # raw to large for code, then truncates
    raw2bad = b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff'
    assert raw != raw2bad
    assert len(raw2bad) > len(raw)

    number = Number(raw=raw2bad, code=code)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    # raw to small for code raises error
    raw2bad = b'\xff'
    assert raw != raw2bad
    assert len(raw2bad) < len(raw)

    with pytest.raises(RawMaterialError):
        number = Number(raw=raw2bad, code=code)


    # tests with wrong size raw for code Vast
    num = (256 ** 17 - 1)
    assert num == 87112285931760246646623899502532662132735
    numh = f"{num:x}"
    assert numh == 'ffffffffffffffffffffffffffffffffff'
    raw = b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff'
    code = NumDex.Vast
    nqb64 = 'UP______________________' #'TP__________________'
    nqb2 =  b'P\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff'


    # raw to large for code, then truncates
    raw2bad = b'\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xffxff'
    assert raw != raw2bad
    assert len(raw2bad) > len(raw)

    number = Number(raw=raw2bad, code=code)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw

    # raw to small for code raises error
    raw2bad = b'\xff'
    assert raw != raw2bad
    assert len(raw2bad) < len(raw)

    with pytest.raises(RawMaterialError):
        number = Number(raw=raw2bad, code=code)


    # test with negative num
    num = -1
    numh = f"{num:x}"
    assert numh == '-1'
    code = NumDex.Short

    with pytest.raises(InvalidValueError):
        number = Number(num=num)

    with pytest.raises(InvalidValueError):
        number = Number(numh=numh)



    # test using num to initialize Number
    num = 0
    numh = f"{num:x}"
    assert numh == '0'
    code = NumDex.Short
    raw = b'\x00\x00'
    nqb64 = 'MAAA'
    nqb2 = b'0\x00\x00'
    assert hex(int.from_bytes(nqb2, 'big')) == '0x300000'

    number = Number(num=num)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert not number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw
    # test validate()
    assert number.validate() == number  # default inceptive = None
    assert number.validate(inceptive=True) == number  # inceptive = True
    with pytest.raises(ValidationError):
        number.validate(inceptive=False) # inceptive = False

    num = 1
    numh = f"{num:x}"
    assert numh == '1'
    code = NumDex.Short
    raw = b'\x00\x01'
    nqb64 = 'MAAB'  # 'MAAE'
    nqb2 = b'0\x00\x01'  # b'0\x00\x04'
    assert hex(int.from_bytes(nqb2, 'big')) == '0x300001'

    number = Number(num=num)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw
    # test validate
    assert number.validate() == number  # default inceptive = None
    with pytest.raises(ValidationError):
        number.validate(inceptive=True)  # inceptive = True
    assert number.validate(inceptive=False) == number  # inceptive = False


    num = 65536
    numh = f"{num:x}"
    assert numh == '10000'  # hex
    code = NumDex.Tall
    raw = b'\x00\x00\x01\x00\x00'
    nqb64 = 'RAAAAQAA'
    nqb2 = b'D\x00\x00\x01\x00\x00'
    assert hex(int.from_bytes(nqb2, 'big')) == '0x440000010000'

    number = Number(num=num)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw
    # test validate
    assert number.validate() == number  # default inceptive = None
    with pytest.raises(ValidationError):
        number.validate(inceptive=True)  # inceptive = True
    assert number.validate(inceptive=False) == number  # inceptive = False

    # too big for ordinal
    num = num = (256 ** 16)
    numh = f"{num:x}"
    assert numh == '100000000000000000000000000000000'  # hex
    code = NumDex.Vast
    raw =b'\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
    nqb64 = 'UAEAAAAAAAAAAAAAAAAAAAAA'
    nqb2 = b'P\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
    assert hex(int.from_bytes(nqb2, 'big')) == '0x500100000000000000000000000000000000'

    number = Number(num=num)
    assert number.code == code
    assert number.raw == raw
    assert number.qb64 == nqb64
    assert number.qb64b == nqb64.encode("utf-8")
    assert number.qb2 == nqb2
    assert number.num == num
    assert number.numh == numh
    assert number.positive
    bs = ceil((len(number.code) * 3) / 4)
    assert number.qb2[bs:] == number.raw
    # test validate
    with pytest.raises(ValidationError): # too big
        number.validate() # default inceptive = None
    with pytest.raises(ValidationError): # too big
        number.validate(inceptive=True)  # inceptive = True
    with pytest.raises(ValidationError): # too big
        number.validate(inceptive=False)  # inceptive = False

    """ Done Test """


def test_decimer():
    """Test Decimer subclass of Matter"""

    assert asdict(DecDex) == \
    {
        'Decimal_L0': '4H',
        'Decimal_L1': '5H',
        'Decimal_L2': '6H',
        'Decimal_Big_L0': '7AAH',
        'Decimal_Big_L1': '8AAH',
        'Decimal_Big_L2': '9AAH'
    }

    with pytest.raises(EmptyMaterialError):
        decimer = Decimer()  # default raises error

    # test integer
    dns = '0'
    decimal = 0
    qb64 = '6HABAAA0'
    qb64b = b'6HABAAA0'
    qb2 = b'\xe8p\x01\x00\x004'
    raw = b'4'
    code = '6H'

    decimer = Decimer(dns=dns)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(decimal=decimal)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(raw=raw)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(qb64=qb64)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(qb2=qb2)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal


    # test float
    dns = '0.0'
    decimal = 0.0
    qb64 = '4HABA0p0'
    qb64b = b'4HABA0p0'
    qb2 = b'\xe0p\x01\x03Jt'
    raw = b'\x03Jt'
    code = '4H'

    decimer = Decimer(dns=dns)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(decimal=decimal)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(raw=raw)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(qb64=qb64)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(qb2=qb2)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal


    # test integer '-0' case
    dns = '-0'
    decimal = 0
    qb64 = '6HABAAA0'
    qb64b = b'6HABAAA0'
    qb2 = b'\xe8p\x01\x00\x004'
    raw = b'4'
    code = '6H'

    decimer = Decimer(dns=dns)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0' != dns  # no minus zero
    assert decimer.decimal == decimal

    decimer = Decimer(decimal=decimal)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0' != dns  # no minus zero
    assert decimer.decimal == decimal

    decimer = Decimer(decimal=-0)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0' != dns  # no minus zero
    assert decimer.decimal == decimal

    # test integer '+0' case
    dns = '+0'
    decimal = 0
    qb64 = '6HABAAA0'
    qb64b = b'6HABAAA0'
    qb2 = b'\xe8p\x01\x00\x004'
    raw = b'4'
    code = '6H'

    decimer = Decimer(dns=dns)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0' != dns  # no plus zero
    assert decimer.decimal == decimal

    decimer = Decimer(decimal=decimal)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0' != dns  # no plus zero
    assert decimer.decimal == decimal

    decimer = Decimer(decimal=+0)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0' != dns  # no plus zero
    assert decimer.decimal == decimal

    # test integer extra leading '0' case
    dns = '00'
    decimal = 0
    qb64 = '6HABAAA0'
    qb64b = b'6HABAAA0'
    qb2 = b'\xe8p\x01\x00\x004'
    raw = b'4'
    code = '6H'

    decimer = Decimer(dns=dns)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0' != dns  # no plus zero
    assert decimer.decimal == decimal

    decimer = Decimer(decimal=decimal)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0' != dns  # no plus zero
    assert decimer.decimal == decimal

    decimer = Decimer(decimal=+0)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L2
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0' != dns  # no plus zero
    assert decimer.decimal == decimal

    # test float  -0.0 case
    dns = '-0.0'
    decimal = -0.0
    qb64 = '4HAB-0p0'
    qb64b = b'4HAB-0p0'
    qb2 = b'\xe0p\x01\xfbJt'
    raw = b'\xfbJt'
    code = '4H'

    decimer = Decimer(dns=dns)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal  # same -0.0 constant,
    assert decimer.decimal == 0.0  # == equivalent 0.0 constant

    decimer = Decimer(decimal=decimal)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal  # same -0.0 constant,
    assert decimer.decimal == 0.0  # == equivalent 0.0 constant

    # test float  +0.0 case
    dns = '+0.0'
    decimal = 0.0
    qb64 = '4HABA0p0'
    qb64b = b'4HABA0p0'
    qb2 = b'\xe0p\x01\x03Jt'
    raw = b'\x03Jt'
    code = '4H'

    decimer = Decimer(dns=dns)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0.0' != dns
    assert decimer.decimal == decimal  # same 0.0 constant,

    decimer = Decimer(decimal=decimal)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0.0' != dns
    assert decimer.decimal == decimal  # same 0.0 constant,

    decimer = Decimer(decimal=+0.0)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0.0' != dns
    assert decimer.decimal == decimal  # same 0.0 constant,

    # test float  extra leading 0 case
    dns = '00.0'
    decimal = 0.0
    qb64 = '4HABA0p0'
    qb64b = b'4HABA0p0'
    qb2 = b'\xe0p\x01\x03Jt'
    raw = b'\x03Jt'
    code = '4H'

    decimer = Decimer(dns=dns)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0.0' != dns
    assert decimer.decimal == decimal  # same 0.0 constant,

    decimer = Decimer(decimal=decimal)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0.0' != dns
    assert decimer.decimal == decimal  # same 0.0 constant,

    decimer = Decimer(decimal=+0.0)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == '0.0' != dns
    assert decimer.decimal == decimal  # same 0.0 constant,

    # test integer
    dns = '12345678'
    decimal = 12345678
    qb64 = '4HAC12345678'
    qb64b = b'4HAC12345678'
    qb2 =b'\xe0p\x02\xd7m\xf8\xe7\xae\xfc'
    raw = b'\xd7m\xf8\xe7\xae\xfc'
    code = '4H'

    decimer = Decimer(dns=dns)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(decimal=decimal)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(raw=raw)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(qb64=qb64)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(qb2=qb2)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L0
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal


    # test float
    dns = '12.3456789'
    decimal = 12.3456789
    qb64 = '5HADAA12p3456789'
    qb64b = b'5HADAA12p3456789'
    qb2 = b'\xe4p\x03\x00\rv\xa7~9\xeb\xbf='
    raw = b'\rv\xa7~9\xeb\xbf='
    code = '5H'

    decimer = Decimer(dns=dns)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L1
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(decimal=decimal)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L1
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(raw=raw)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L1
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(qb64=qb64)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L1
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    decimer = Decimer(qb2=qb2)
    assert decimer.raw == raw
    assert decimer.code == code == DecDex.Decimal_L1
    assert decimer.qb64 == qb64
    assert decimer.qb64b == qb64b
    assert decimer.qb2 == qb2
    assert decimer.dns == dns
    assert decimer.decimal == decimal

    """Done Test"""


def test_dater():
    """
    Test Dater date time subclass of Matter
    """
    # test datetime stamps
    dater = Dater()  # defaults to now as datetime stampe
    assert dater.code == MtrDex.DateTime
    assert len(dater.raw) == 24
    assert len(dater.qb64) == 36
    assert len(dater.qb2) == 27
    assert len(dater.dts) == 32

    dts1 = '2020-08-22T17:50:09.988921+00:00'
    dts1b = b'2020-08-22T17:50:09.988921+00:00'
    dt1raw = b'\xdbM\xb4\xfbO>\xdbd\xf5\xed\xcetsO]\xf7\xcf=\xdbZt\xd1\xcd4'
    dt1qb64 = '1AAG2020-08-22T17c50c09d988921p00c00'
    dt1qb64b = b'1AAG2020-08-22T17c50c09d988921p00c00'
    dt1qb2 = b'\xd4\x00\x06\xdbM\xb4\xfbO>\xdbd\xf5\xed\xcetsO]\xf7\xcf=\xdbZt\xd1\xcd4'

    dater = Dater(dts=dts1)
    assert dater.raw == b'\xdbM\xb4\xfbO>\xdbd\xf5\xed\xcetsO]\xf7\xcf=\xdbZt\xd1\xcd4'
    assert dater.code == MtrDex.DateTime
    assert dater.dts == dts1
    assert dater.dtsb == dts1b
    assert dater.raw == dt1raw
    assert dater.qb64 == dt1qb64
    assert dater.qb64b == dt1qb64b
    assert dater.qb2 == dt1qb2

    dater = Dater(dts=dts1b)
    assert dater.raw == b'\xdbM\xb4\xfbO>\xdbd\xf5\xed\xcetsO]\xf7\xcf=\xdbZt\xd1\xcd4'
    assert dater.code == MtrDex.DateTime
    assert dater.dts == dts1
    assert dater.dtsb == dts1b
    assert dater.raw == dt1raw
    assert dater.qb64 == dt1qb64
    assert dater.qb64b == dt1qb64b
    assert dater.qb2 == dt1qb2

    dts2 = '2020-08-22T17:50:09.988921-01:00'
    dts2b = b'2020-08-22T17:50:09.988921-01:00'
    dt2raw = b'\xdbM\xb4\xfbO>\xdbd\xf5\xed\xcetsO]\xf7\xcf=\xdb_\xb4\xd5\xcd4'
    dt2qb64 = '1AAG2020-08-22T17c50c09d988921-01c00'
    dt2qb64b = b'1AAG2020-08-22T17c50c09d988921-01c00'
    dt2qb2 = b'\xd4\x00\x06\xdbM\xb4\xfbO>\xdbd\xf5\xed\xcetsO]\xf7\xcf=\xdb_\xb4\xd5\xcd4'

    dater = Dater(dts=dts2)
    assert dater.code == MtrDex.DateTime
    assert dater.dts == dts2
    assert dater.dtsb == dts2b
    assert dater.raw == dt2raw
    assert dater.qb64 == dt2qb64
    assert dater.qb64b == dt2qb64b
    assert dater.qb2 == dt2qb2

    dater = Dater(dts=dts2b)
    assert dater.code == MtrDex.DateTime
    assert dater.dts == dts2
    assert dater.dtsb == dts2b
    assert dater.raw == dt2raw
    assert dater.qb64 == dt2qb64
    assert dater.qb64b == dt2qb64b
    assert dater.qb2 == dt2qb2

    dater = Dater(raw=dt1raw, code=MtrDex.DateTime)
    assert dater.raw == b'\xdbM\xb4\xfbO>\xdbd\xf5\xed\xcetsO]\xf7\xcf=\xdbZt\xd1\xcd4'
    assert dater.code == MtrDex.DateTime
    assert dater.dts == dts1
    assert dater.dtsb == dts1b
    assert dater.raw == dt1raw
    assert dater.qb64 == dt1qb64
    assert dater.qb64b == dt1qb64b
    assert dater.qb2 == dt1qb2

    dater = Dater(qb64=dt1qb64)
    assert dater.raw == b'\xdbM\xb4\xfbO>\xdbd\xf5\xed\xcetsO]\xf7\xcf=\xdbZt\xd1\xcd4'
    assert dater.code == MtrDex.DateTime
    assert dater.dts == dts1
    assert dater.dtsb == dts1b
    assert dater.raw == dt1raw
    assert dater.qb64 == dt1qb64
    assert dater.qb64b == dt1qb64b
    assert dater.qb2 == dt1qb2

    dater = Dater(qb64b=dt1qb64b)
    assert dater.raw == b'\xdbM\xb4\xfbO>\xdbd\xf5\xed\xcetsO]\xf7\xcf=\xdbZt\xd1\xcd4'
    assert dater.code == MtrDex.DateTime
    assert dater.dts == dts1
    assert dater.dtsb == dts1b
    assert dater.raw == dt1raw
    assert dater.qb64 == dt1qb64
    assert dater.qb64b == dt1qb64b
    assert dater.qb2 == dt1qb2

    dater = Dater(qb2=dt1qb2)
    assert dater.raw == b'\xdbM\xb4\xfbO>\xdbd\xf5\xed\xcetsO]\xf7\xcf=\xdbZt\xd1\xcd4'
    assert dater.code == MtrDex.DateTime
    assert dater.dts == dts1
    assert dater.dtsb == dts1b
    assert dater.raw == dt1raw
    assert dater.qb64 == dt1qb64
    assert dater.qb64b == dt1qb64b
    assert dater.qb2 == dt1qb2

    # datetime property and datetime math
    dater1 = Dater(dts=dts1)
    dater2 = Dater(dts=dts2)
    dater3 = Dater(dts=DTS_BASE_0)
    dater4 = Dater(dts=DTS_BASE_1)

    assert dater1.datetime < dater2.datetime
    assert dater4.datetime > dater3.datetime

    # Test Legal "Statutory" dates
    dater = Dater(code=MtrDex.LegalDate)  # default is today
    assert dater.ld == datetime.date.today().isoformat()

    date0 = "2026-12-01"
    dater = Dater(ld=date0)
    assert dater.ld == date0
    assert dater.ldb == date0.encode()
    assert dater.date == datetime.date(2026, 12, 1)
    assert dater.qb64 == '0T2026-12-01'
    assert dater.qb2 == b'\xd1=\xb4\xdb\xaf\xb5\xdb\xed5'
    assert dater.dts == '2026-12-01T00:00:00.000000+00:00'
    assert dater.datetime == datetime.datetime(2026, 12, 1, 0, 0, tzinfo=datetime.timezone.utc)

    date1 = "__20261201"
    dateical1 = "20261201"

    dater = Dater(ld=date1)
    assert dater.ld == dateical1
    assert dater.ldb == dateical1.encode()
    assert dater.date == datetime.date(2026, 12, 1)
    assert dater.qb64 == '0T__20261201'
    assert dater.qb2 == b'\xd1?\xff\xdbM\xba\xd7m5'
    assert dater.dts == '2026-12-01T00:00:00.000000+00:00'
    assert dater.datetime == datetime.datetime(2026, 12, 1, 0, 0, tzinfo=datetime.timezone.utc)

    dater = Dater(ld=dateical1)
    assert dater.ld == dateical1
    assert dater.ldb == dateical1.encode()
    assert dater.date == datetime.date(2026, 12, 1)
    assert dater.qb64 == '0T__20261201'
    assert dater.qb2 == b'\xd1?\xff\xdbM\xba\xd7m5'
    assert dater.dts == '2026-12-01T00:00:00.000000+00:00'
    assert dater.datetime == datetime.datetime(2026, 12, 1, 0, 0, tzinfo=datetime.timezone.utc)

    # Test mixed mode  dts to ld and ld to dts
    dtsld = '2026-12-01T00:00:00.000000+00:00'  # zero time datetime

    dater = Dater(dts=dtsld)
    assert dater.code == MtrDex.DateTime
    assert dater.dts == dtsld
    assert dater.datetime == datetime.datetime(2026, 12, 1, 0, 0, tzinfo=datetime.timezone.utc)
    assert dater.qb64 == '1AAG2026-12-01T00c00c00d000000p00c00'
    assert dater.ld == date0
    assert dater.date == datetime.date(2026, 12, 1)

    dater = Dater(dts=dts1)  # non zero time datetime
    assert dater.dts == dts1
    assert dater.datetime == datetime.datetime(2020, 8, 22, 17, 50, 9, 988921, tzinfo=datetime.timezone.utc)
    assert dater.qb64 == '1AAG2020-08-22T17c50c09d988921p00c00'
    assert dater.ld == '2020-08-22'
    assert dater.date == datetime.date(2020, 8, 22)


    """ Done Test """


def test_tagger():
    """
    Test Tagger version primitive subclass of Matter
    """
    # Test TagCodex PadTagCodex and associated Sizes to be valid specials

    with pytest.raises(EmptyMaterialError):
        tagger = Tagger()  # defaults

    # Tag1
    tag = 'v'
    code = MtrDex.Tag1
    qb64 = '0J_v'
    qb64b = qb64.encode("utf-8")
    qb2 = decodeB64(qb64b)
    raw = b''

    tagger = Tagger(tag=tag)  # defaults
    assert tagger.code == tagger.hard == code
    assert tagger.soft == tag
    assert tagger.raw == raw
    assert tagger.qb64 == qb64
    assert tagger.qb2 == qb2
    assert tagger.special
    assert tagger.composable
    assert tagger.tag == tag

    tagger = Tagger(qb2=qb2)
    assert tagger.code == tagger.hard == code
    assert tagger.soft == tag
    assert tagger.raw == raw
    assert tagger.qb64 == qb64
    assert tagger.qb2 == qb2
    assert tagger.special
    assert tagger.composable
    assert tagger.tag == tag

    tagger = Tagger(qb64=qb64)
    assert tagger.code == tagger.hard == code
    assert tagger.soft == tag
    assert tagger.raw == raw
    assert tagger.qb64 == qb64
    assert tagger.qb2 == qb2
    assert tagger.special
    assert tagger.composable
    assert tagger.tag == tag

    tagger = Tagger(qb64b=qb64b)
    assert tagger.code == tagger.hard == code
    assert tagger.soft == tag
    assert tagger.raw == raw
    assert tagger.qb64 == qb64
    assert tagger.qb2 == qb2
    assert tagger.special
    assert tagger.composable
    assert tagger.tag == tag


    tags = 'abcdefghijk'
    alltags = dict()
    for l in range(1, len(astuple(TagDex)) + 1):
        tag = tags[:l]
        tagger = Tagger(tag=tag)
        assert tagger.tag == tag
        assert len(tagger.tag) == l
        assert tagger.code == astuple(TagDex)[l - 1]
        alltags[l] = (tagger.tag, tagger.code, tagger.qb64)

    assert alltags == \
    {
        1: ('a', '0J', '0J_a'),
        2: ('ab', '0K', '0Kab'),
        3: ('abc', 'X', 'Xabc'),
        4: ('abcd', '1AAF', '1AAFabcd'),
        5: ('abcde', '0L', '0L_abcde'),
        6: ('abcdef', '0M', '0Mabcdef'),
        7: ('abcdefg', 'Y', 'Yabcdefg'),
        8: ('abcdefgh', '1AAN', '1AANabcdefgh'),
        9: ('abcdefghi', '0N', '0N_abcdefghi'),
        10: ('abcdefghij', '0O', '0Oabcdefghij'),
        11: ('abcdefghijk', 'Z', 'Zabcdefghijk')
    }

    """ Done Test """


def test_ilker():
    """
    Test Ilker message type subclass of Tagger
    """
    with pytest.raises(EmptyMaterialError):
        ilker = Ilker()  # defaults

    ilk = Ilks.rot
    tag = ilk
    code = MtrDex.Tag3
    soft = 'rot'
    qb64 = 'Xrot'
    qb64b = qb64.encode("utf-8")
    qb2 = decodeB64(qb64b)
    raw = b''

    ilker = Ilker(ilk=ilk)  # defaults
    assert ilker.code == ilker.hard == code
    assert ilker.soft == soft
    assert ilker.raw == raw
    assert ilker.qb64 == qb64
    assert ilker.qb2 == qb2
    assert ilker.special
    assert ilker.composable
    assert ilker.tag == tag
    assert ilker.ilk == ilk

    ilker = Ilker(qb2=qb2)
    assert ilker.code == ilker.hard == code
    assert ilker.soft == soft
    assert ilker.raw == raw
    assert ilker.qb64 == qb64
    assert ilker.qb2 == qb2
    assert ilker.special
    assert ilker.composable
    assert ilker.tag == tag
    assert ilker.ilk == ilk

    ilker = Ilker(qb64=qb64)
    assert ilker.code == ilker.hard == code
    assert ilker.soft == soft
    assert ilker.raw == raw
    assert ilker.qb64 == qb64
    assert ilker.qb2 == qb2
    assert ilker.special
    assert ilker.composable
    assert ilker.tag == tag
    assert ilker.ilk == ilk

    ilker = Ilker(qb64b=qb64b)
    assert ilker.code == ilker.hard == code
    assert ilker.soft == soft
    assert ilker.raw == raw
    assert ilker.qb64 == qb64
    assert ilker.qb2 == qb2
    assert ilker.special
    assert ilker.composable
    assert ilker.tag == tag
    assert ilker.ilk == ilk

    ilker = Ilker(tag=tag)
    assert ilker.code == ilker.hard == code
    assert ilker.soft == soft
    assert ilker.raw == raw
    assert ilker.qb64 == qb64
    assert ilker.qb2 == qb2
    assert ilker.special
    assert ilker.composable
    assert ilker.tag == tag
    assert ilker.ilk == ilk

    # test error condition
    with pytest.raises(InvalidSoftError):
        ilker = Ilker(ilk='bad')

    # test not strict condition
    ilker = Ilker(ilk='bad', strict=False)
    assert ilker.ilk == 'bad'

    # ignores code
    ilker = Ilker(ilk=ilk, code=MtrDex.Tag4)
    assert ilker.code == ilker.hard == code
    assert ilker.soft == soft
    assert ilker.raw == raw
    assert ilker.qb64 == qb64
    assert ilker.qb2 == qb2
    assert ilker.special
    assert ilker.composable
    assert ilker.tag == tag
    assert ilker.ilk == ilk

    # test error using soft and code
    with pytest.raises(InvalidCodeError):
        ilker = Ilker(soft='bady', code=MtrDex.Tag4)

    """ Done Test"""


def test_traitor():
    """
    Test Traitor configuration trait subclass of Tagger
    """
    with pytest.raises(EmptyMaterialError):
        traitor = Traitor()  # defaults

    trait = TraitDex.EstOnly
    tag = trait
    code = MtrDex.Tag2
    soft = 'EO'
    qb64 = '0KEO'
    qb64b = qb64.encode("utf-8")
    qb2 = decodeB64(qb64b)
    raw = b''

    traitor = Traitor(trait=trait)  # defaults
    assert traitor.code == traitor.hard == code
    assert traitor.soft == soft
    assert traitor.raw == raw
    assert traitor.qb64 == qb64
    assert traitor.qb2 == qb2
    assert traitor.special
    assert traitor.composable
    assert traitor.tag == tag
    assert traitor.trait == trait

    traitor = Traitor(qb2=qb2)
    assert traitor.code == traitor.hard == code
    assert traitor.soft == soft
    assert traitor.raw == raw
    assert traitor.qb64 == qb64
    assert traitor.qb2 == qb2
    assert traitor.special
    assert traitor.composable
    assert traitor.tag == tag
    assert traitor.trait == trait

    traitor = Traitor(qb64=qb64)
    assert traitor.code == traitor.hard == code
    assert traitor.soft == soft
    assert traitor.raw == raw
    assert traitor.qb64 == qb64
    assert traitor.qb2 == qb2
    assert traitor.special
    assert traitor.composable
    assert traitor.tag == tag
    assert traitor.trait == trait

    traitor = Traitor(qb64b=qb64b)
    assert traitor.code == traitor.hard == code
    assert traitor.soft == soft
    assert traitor.raw == raw
    assert traitor.qb64 == qb64
    assert traitor.qb2 == qb2
    assert traitor.special
    assert traitor.composable
    assert traitor.tag == tag
    assert traitor.trait == trait

    traitor = Traitor(tag=tag)
    assert traitor.code == traitor.hard == code
    assert traitor.soft == soft
    assert traitor.raw == raw
    assert traitor.qb64 == qb64
    assert traitor.qb2 == qb2
    assert traitor.special
    assert traitor.composable
    assert traitor.tag == tag
    assert traitor.trait == trait

    # test error condition
    with pytest.raises(InvalidSoftError):
        traitor = Traitor(trait='bad')

    # ignores code
    traitor = Traitor(trait=trait, code=MtrDex.Tag4)
    assert traitor.code == traitor.hard == code
    assert traitor.soft == soft
    assert traitor.raw == raw
    assert traitor.qb64 == qb64
    assert traitor.qb2 == qb2
    assert traitor.special
    assert traitor.composable
    assert traitor.tag == tag
    assert traitor.trait == trait

    # test error using soft and code
    with pytest.raises(InvalidSoftError):
        traitor = Traitor(soft='bady', code=MtrDex.Tag4)

    """ Done Test"""


def test_truther():
    """
    Test Truther boolean primitive subclass of Matter
    """
    # Test TagCodex PadTagCodex and associated Sizes to be valid specials

    with pytest.raises(EmptyMaterialError):
        truther = Truther()  # defaults

    yes = MtrDex.Yes
    no = MtrDex.No
    yesqb2 = b'\xd4\x00\x0c'
    noqb2 = b'\xd4\x00\x0b'
    raw = b""

    truther = Truther(truth=True)  # defaults
    assert truther.code == yes
    assert truther.raw == raw
    assert truther.qb64 == yes
    assert truther.qb2 == yesqb2
    assert truther.truth
    assert truther.yn == 'y'

    truther = Truther(truth=False)  # defaults
    assert truther.code == no
    assert truther.raw == raw
    assert truther.qb64 == no
    assert truther.qb2 == noqb2
    assert not truther.truth
    assert truther.yn == 'n'

    truther = Truther(truth=yes)  # defaults
    assert truther.code == yes
    assert truther.raw == raw
    assert truther.qb64 == yes
    assert truther.qb2 == yesqb2
    assert truther.truth
    assert truther.yn == 'y'

    truther = Truther(truth=no)  # defaults
    assert truther.code == no
    assert truther.raw == raw
    assert truther.qb64 == no
    assert truther.qb2 == noqb2
    assert not truther.truth
    assert truther.yn == 'n'

    truther = Truther(qb64=yes)  # defaults
    assert truther.code == yes
    assert truther.raw == raw
    assert truther.qb64 == yes
    assert truther.qb2 == yesqb2
    assert truther.truth
    assert truther.yn == 'y'

    truther = Truther(qb64=no)  # defaults
    assert truther.code == no
    assert truther.raw == raw
    assert truther.qb64 == no
    assert truther.qb2 == noqb2
    assert not truther.truth
    assert truther.yn == 'n'

    truther = Truther(qb2=yesqb2)  # defaults
    assert truther.code == yes
    assert truther.raw == raw
    assert truther.qb64 == yes
    assert truther.qb2 == yesqb2
    assert truther.truth
    assert truther.yn == 'y'

    truther = Truther(qb2=noqb2)  # defaults
    assert truther.code == no
    assert truther.raw == raw
    assert truther.qb64 == no
    assert truther.qb2 == noqb2
    assert not truther.truth
    assert truther.yn == 'n'

    truther = Truther(raw=raw, code=yes)  # defaults
    assert truther.code == yes
    assert truther.raw == raw
    assert truther.qb64 == yes
    assert truther.qb2 == yesqb2
    assert truther.truth
    assert truther.yn == 'y'

    truther = Truther(raw=raw, code=no)  # defaults
    assert truther.code == no
    assert truther.raw == raw
    assert truther.qb64 == no
    assert truther.qb2 == noqb2
    assert not truther.truth
    assert truther.yn == 'n'

    """ Done Test """


def test_verser():
    """
    Test Verser version primitive subclass of Matter
    """
    # Test defaults
    code = MtrDex.Tag7
    soft = 'KERICAA'
    tag = 'KERICAA'
    qb64 = 'YKERICAA'
    qb64b = qb64.encode()
    qb2 = decodeB64(qb64b)
    raw = b''
    versage = Versage(proto=Protocols.keri, pvrsn=Vrsn_2_0, gvrsn=None)

    verser = Verser()  # defaults
    assert verser.code == verser.hard == code
    assert verser.soft == soft
    assert verser.tag == tag
    assert verser.raw == raw
    assert verser.qb64 == qb64
    assert verser.qb2 == qb2
    assert verser.special
    assert verser.composable
    assert verser.versage == versage

    # test with default equivalent values
    verser = Verser(versage=versage)
    assert verser.code == verser.hard == code
    assert verser.soft == soft
    assert verser.tag == tag
    assert verser.raw == raw
    assert verser.qb64 == qb64
    assert verser.qb2 == qb2
    assert verser.special
    assert verser.composable
    assert verser.versage == versage

    verser = Verser(proto=Protocols.keri, pvrsn=Vrsn_2_0)
    assert verser.code == verser.hard == code
    assert verser.soft == soft
    assert verser.tag == tag
    assert verser.raw == raw
    assert verser.qb64 == qb64
    assert verser.qb2 == qb2
    assert verser.special
    assert verser.versage == versage

    verser = Verser(qb2=qb2)
    assert verser.code == verser.hard == code
    assert verser.soft == soft
    assert verser.tag == tag
    assert verser.raw == raw
    assert verser.qb64 == qb64
    assert verser.qb2 == qb2
    assert verser.special
    assert verser.versage == versage

    verser = Verser(qb64=qb64)
    assert verser.code == verser.hard == code
    assert verser.soft == soft
    assert verser.tag == tag
    assert verser.raw == raw
    assert verser.qb64 == qb64
    assert verser.qb2 == qb2
    assert verser.special
    assert verser.versage == versage

    verser = Verser(qb64b=qb64b)
    assert verser.code == verser.hard == code
    assert verser.soft == soft
    assert verser.tag == tag
    assert verser.raw == raw
    assert verser.qb64 == qb64
    assert verser.qb2 == qb2
    assert verser.special
    assert verser.versage == versage

    # Test with gvrsn
    code = MtrDex.Tag10
    soft = 'ACDCCAACAA'
    tag = 'ACDCCAACAA'
    qb64 = '0OACDCCAACAA'
    qb64b = qb64.encode()
    qb2 = decodeB64(qb64b)
    raw = b''
    versage = Versage(proto=Protocols.acdc, pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0)

    verser = Verser(versage=versage)
    assert verser.code == verser.hard == code
    assert verser.soft == soft
    assert verser.tag == tag
    assert verser.raw == raw
    assert verser.qb64 == qb64
    assert verser.qb2 == qb2
    assert verser.special
    assert verser.composable
    assert verser.versage == versage

    verser = Verser(proto=Protocols.acdc, pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0)
    assert verser.code == verser.hard == code
    assert verser.soft == soft
    assert verser.tag == tag
    assert verser.raw == raw
    assert verser.qb64 == qb64
    assert verser.qb2 == qb2
    assert verser.special
    assert verser.versage == versage

    verser = Verser(qb2=qb2)
    assert verser.code == verser.hard == code
    assert verser.soft == soft
    assert verser.tag == tag
    assert verser.raw == raw
    assert verser.qb64 == qb64
    assert verser.qb2 == qb2
    assert verser.special
    assert verser.versage == versage

    verser = Verser(qb64=qb64)
    assert verser.code == verser.hard == code
    assert verser.soft == soft
    assert verser.tag == tag
    assert verser.raw == raw
    assert verser.qb64 == qb64
    assert verser.qb2 == qb2
    assert verser.special
    assert verser.versage == versage

    verser = Verser(qb64b=qb64b)
    assert verser.code == verser.hard == code
    assert verser.soft == soft
    assert verser.tag == tag
    assert verser.raw == raw
    assert verser.qb64 == qb64
    assert verser.qb2 == qb2
    assert verser.special
    assert verser.versage == versage

    """ Done Test """


def test_texter():
    """
    Test Texter variable sized text (bytes) subclass of Matter
    """
    with pytest.raises(EmptyMaterialError):
        texter = Texter()

    with pytest.raises(ValidationError):
        texter = Texter(raw=b'Wrong code for Texter', code=MtrDex.StrB64_L0)


    text = ""
    textb = b""

    texter = Texter(text=text)
    assert texter.code == MtrDex.Bytes_L0
    assert texter.both == '4BAA'
    assert texter.raw == textb
    assert texter.qb64 == '4BAA'
    assert texter.text == text

    texter = Texter(text=textb)
    assert texter.both == '4BAA'
    assert texter.raw == b'' == textb

    texter = Texter(raw=textb)
    assert texter.both == '4BAA'
    assert texter.raw == textb

    texter = Texter(qb64=texter.qb64)
    assert texter.both == '4BAA'
    assert texter.raw == textb

    texter = Texter(qb2=texter.qb2)
    assert texter.both == '4BAA'
    assert texter.raw == textb


    text = "$"
    textb = b"$"

    texter = Texter(text=text)
    assert texter.code == MtrDex.Bytes_L2
    assert texter.both == '6BAB'
    assert texter.raw == textb
    assert texter.qb64 == '6BABAAAk'
    assert texter.qb2 ==b'\xe8\x10\x01\x00\x00$'
    assert texter.text == text

    texter = Texter(text=textb)
    assert texter.both == '6BAB'
    assert texter.raw == textb

    texter = Texter(raw=textb)
    assert texter.both == '6BAB'
    assert texter.raw == textb

    texter = Texter(qb64=texter.qb64)
    assert texter.both == '6BAB'
    assert texter.raw == textb

    texter = Texter(qb2=texter.qb2)
    assert texter.both == '6BAB'
    assert texter.raw == textb



    text = "@!"
    textb = b"@!"

    texter = Texter(text=text)
    assert texter.code == MtrDex.Bytes_L1
    assert texter.both == '5BAB'
    assert texter.raw == textb
    assert texter.qb64 == '5BABAEAh'
    assert texter.qb2 ==b'\xe4\x10\x01\x00@!'
    assert texter.text == text

    texter = Texter(text=textb)
    assert texter.both == '5BAB'
    assert texter.raw == textb

    texter = Texter(raw=textb)
    assert texter.both == '5BAB'
    assert texter.raw == textb

    texter = Texter(qb64=texter.qb64)
    assert texter.both == '5BAB'
    assert texter.raw == textb

    texter = Texter(qb2=texter.qb2)
    assert texter.both == '5BAB'
    assert texter.raw == textb

    text = "^*#"
    textb = b"^*#"

    texter = Texter(text=text)
    assert texter.code == MtrDex.Bytes_L0
    assert texter.both == '4BAB'
    assert texter.raw == textb
    assert texter.qb64 == '4BABXioj'
    assert texter.qb2 == b'\xe0\x10\x01^*#'
    assert texter.text == text

    texter = Texter(text=textb)
    assert texter.both == '4BAB'
    assert texter.raw == textb

    texter = Texter(raw=textb)
    assert texter.both == '4BAB'
    assert texter.raw == textb

    texter = Texter(qb64=texter.qb64)
    assert texter.both == '4BAB'
    assert texter.raw == textb

    texter = Texter(qb2=texter.qb2)
    assert texter.both == '4BAB'
    assert texter.raw == textb

    text = "&~?%"
    textb = b"&~?%"

    texter = Texter(text=text)
    assert texter.code == MtrDex.Bytes_L2
    assert texter.both == '6BAC'
    assert texter.raw == textb
    assert texter.qb64 == '6BACAAAmfj8l'
    assert texter.qb2 == b'\xe8\x10\x02\x00\x00&~?%'
    assert texter.text == text

    texter = Texter(text=textb)
    assert texter.both == '6BAC'
    assert texter.raw == textb

    texter = Texter(raw=textb)
    assert texter.both == '6BAC'
    assert texter.raw == textb

    texter = Texter(qb64=texter.qb64)
    assert texter.both == '6BAC'
    assert texter.raw == textb

    texter = Texter(qb2=texter.qb2)
    assert texter.both == '6BAC'
    assert texter.raw == textb


    text = "\n"  # control character
    textb = b"\n"

    assert len(text) == len(textb) == 1

    texter = Texter(text=text)
    assert texter.code == MtrDex.Bytes_L2
    assert texter.both == '6BAB'
    assert texter.raw == textb
    assert texter.qb64 == '6BABAAAK'
    assert texter.qb2 ==b'\xe8\x10\x01\x00\x00\n'
    assert texter.text == text

    texter = Texter(text=textb)
    assert texter.both == '6BAB'
    assert texter.raw == textb

    texter = Texter(raw=textb)
    assert texter.both == '6BAB'
    assert texter.raw == textb

    texter = Texter(qb64=texter.qb64)
    assert texter.both == '6BAB'
    assert texter.raw == textb

    texter = Texter(qb2=texter.qb2)
    assert texter.both == '6BAB'
    assert texter.raw == textb


    text = "Did the lazy fox jumped over the big dog? But it's not its dog!\n"
    textb = b"Did the lazy fox jumped over the big dog? But it's not its dog!\n"

    texter = Texter(text=text)
    assert texter.code == MtrDex.Bytes_L2
    assert texter.both == '6BAW'
    assert texter.raw == textb
    assert texter.qb64 == '6BAWAABEaWQgdGhlIGxhenkgZm94IGp1bXBlZCBvdmVyIHRoZSBiaWcgZG9nPyBCdXQgaXQncyBub3QgaXRzIGRvZyEK'
    assert texter.qb2 ==(b"\xe8\x10\x16\x00\x00Did the lazy fox jumped over the big dog? But it's not "
                         b'its dog!\n')
    assert texter.text == text

    assert len(texter.qb64) * 3 / 4 == len(texter.qb2)

    texter = Texter(text=textb)
    assert texter.both == '6BAW'
    assert texter.raw == textb

    texter = Texter(raw=textb)
    assert texter.both == '6BAW'
    assert texter.raw == textb

    texter = Texter(qb64=texter.qb64)
    assert texter.both == '6BAW'
    assert texter.raw == textb

    texter = Texter(qb2=texter.qb2)
    assert texter.both == '6BAW'
    assert texter.raw == textb



    text =  "a" * ((64 ** 2) * 3)  # big variable size
    textb = text.encode("utf-8")

    assert len(text) // 3 > (64 ** 2 - 1)

    texter = Texter(text=text)
    assert texter.code == MtrDex.Bytes_Big_L0
    assert texter.both == '7AABABAA'
    assert texter.raw == textb
    assert len(texter.qb64) == 16392
    assert len(texter.qb2) == 12294
    assert len(texter.qb64) * 3 / 4 == len(texter.qb2)
    assert texter.text == text

    text =  "b" * ((64 ** 2 ) * 3 + 1)  # big variable size
    textb = text.encode("utf-8")

    assert len(text) // 3 > (64 ** 2 - 1)

    texter = Texter(text=text)
    assert texter.code == MtrDex.Bytes_Big_L2
    assert texter.both == '9AABABAB'
    assert texter.raw == textb
    assert len(texter.qb64) == 16396
    assert len(texter.qb2) == 12297
    assert len(texter.qb64) * 3 / 4 == len(texter.qb2)
    assert texter.text == text

    text =  "c" * ((64 ** 2 ) * 3 + 2)  # big variable size
    textb = text.encode("utf-8")

    assert len(text) // 3 > (64 ** 2 - 1)

    texter = Texter(text=text)
    assert texter.code == MtrDex.Bytes_Big_L1
    assert texter.both == '8AABABAB'
    assert texter.raw == textb
    assert len(texter.qb64) == 16396
    assert len(texter.qb2) == 12297
    assert len(texter.qb64) * 3 / 4 == len(texter.qb2)
    assert texter.text == text

    text =  "c" * ((64 ** 4) * 3)  # excessive variable size
    with pytest.raises(InvalidVarRawSizeError):
        texter = Texter(text=text)

    # TSP VID Open Mode did:webs
    text = "did:webs:example.com:EAco5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M"
    textb = text.encode()

    texter = Texter(text=text)
    assert texter.code == MtrDex.Bytes_L1
    assert texter.both == '5BAW'
    assert texter.raw == textb
    rs = len(texter.raw)
    assert  rs == 65
    ps = (3 - (rs % 3)) % 3
    assert ps == 1
    assert texter.qb64 == '5BAWAGRpZDp3ZWJzOmV4YW1wbGUuY29tOkVBY281ZFU1V2pEcnhEQks0YjRIckY4Ml9yWWI2TVg2eHNlZ2pxNG4wWTdN'
    assert texter.qb64b == b'5BAWAGRpZDp3ZWJzOmV4YW1wbGUuY29tOkVBY281ZFU1V2pEcnhEQks0YjRIckY4Ml9yWWI2TVg2eHNlZ2pxNG4wWTdN'
    assert texter.qb2 == b'\xe4\x10\x16\x00did:webs:example.com:EAco5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M'
    assert texter.text == text

    """ Done Test """


def test_bexter():
    """
    Test Bexter variable sized Base64 text subclass of Matter
    """
    with pytest.raises(EmptyMaterialError):
        bexter = Bexter()

    with pytest.raises(ValidationError):
        bexter = Bexter(raw=b'Wrong_code_for_Bexter', code=MtrDex.Bytes_L0)

    bext = "@!"
    with pytest.raises(ValueError):
        bexter = Bexter(bext=bext)

    bext = ""
    bexter = Bexter(bext=bext)
    assert bexter.code == MtrDex.StrB64_L0
    assert bexter.both == '4AAA'
    assert bexter.raw == b''
    assert bexter.qb64 == '4AAA'
    assert bexter.qb2 == b'\xe0\x00\x00'
    assert bexter.bext == bext

    # Escapive default
    bext = "-"
    bexter = Bexter(bext=bext)
    assert bexter.code == MtrDex.StrB64_L1
    assert bexter.both == '5AAB'
    assert bexter.raw == b'\x0f\xbe'
    assert bexter.qb64 == '5AABAA--'
    assert bexter.qb2 == b'\xe4\x00\x01\x00\x0f\xbe'
    assert bexter.bext == bext

    bext = "-A"
    bexter = Bexter(bext=bext)
    assert bexter.code == MtrDex.StrB64_L0
    assert bexter.both == '4AAB'
    assert bexter.raw == b'\x03\xef\x80'
    assert bexter.qb64 == '4AABA--A'
    assert bexter.qb2 == b'\xe0\x00\x01\x03\xef\x80'
    assert bexter.bext == bext

    bext = "-A-"
    bexter = Bexter(bext=bext)
    assert bexter.code == MtrDex.StrB64_L0
    assert bexter.both == '4AAB'
    assert bexter.raw == b'\xfb\xe0>'
    assert bexter.qb64 == '4AAB--A-'
    assert bexter.qb2 == b'\xe0\x00\x01\xfb\xe0>'
    assert bexter.bext == bext

    bext = "-A-B"
    bexter = Bexter(bext=bext)
    assert bexter.code == MtrDex.StrB64_L2
    assert bexter.both == '6AAC'
    assert bexter.raw == b'>\xf8\x0f\x81'
    assert bexter.qb64 == '6AACAAA--A-B'
    assert bexter.qb2 == b'\xe8\x00\x02\x00\x00>\xf8\x0f\x81'
    assert bexter.bext == bext

    bext = "-A-BC"
    bexter = Bexter(bext=bext)
    assert bexter.code == MtrDex.StrB64_L1
    assert bexter.both == '5AAC'
    assert bexter.raw == b'\x0f\xbe\x03\xe0B'
    assert bexter.qb64 == '5AACAA--A-BC'
    assert bexter.qb2 == b'\xe4\x00\x02\x00\x0f\xbe\x03\xe0B'
    assert bexter.bext == bext

    # not escapive
    bext = "-"
    bexter = Bexter(bext=bext, escapive=False)
    assert bexter.code == MtrDex.StrB64_L2
    assert bexter.both == '6AAB'
    assert bexter.raw == b'>'
    assert bexter.qb64 == '6AABAAA-'
    assert bexter.qb2 == b'\xe8\x00\x01\x00\x00>'
    assert bexter.bext == bext

    bext = "-A"
    bexter = Bexter(bext=bext, escapive=False)
    assert bexter.code == MtrDex.StrB64_L1
    assert bexter.both == '5AAB'
    assert bexter.raw == b'\x0f\x80'
    assert bexter.qb64 == '5AABAA-A'
    assert bexter.qb2 == b'\xe4\x00\x01\x00\x0f\x80'
    assert bexter.bext == bext

    bext = "-A-"
    bexter = Bexter(bext=bext, escapive=False)
    assert bexter.code == MtrDex.StrB64_L0
    assert bexter.both == '4AAB'
    assert bexter.raw == b'\x03\xe0>'
    assert bexter.qb64 == '4AABA-A-'
    assert bexter.qb2 == b'\xe0\x00\x01\x03\xe0>'
    assert bexter.bext == bext

    bext = "-A-B"
    bexter = Bexter(bext=bext, escapive=False)
    assert bexter.code == MtrDex.StrB64_L0
    assert bexter.both == '4AAB'
    assert bexter.raw == b'\xf8\x0f\x81'
    assert bexter.qb64 == '4AAB-A-B'
    assert bexter.qb2 == b'\xe0\x00\x01\xf8\x0f\x81'
    assert bexter.bext == bext

    bext = "-A-BC"
    bexter = Bexter(bext=bext, escapive=False)
    assert bexter.code == MtrDex.StrB64_L2
    assert bexter.both == '6AAC'
    assert bexter.raw == b'>\x03\xe0B'
    assert bexter.qb64 == '6AACAAA-A-BC'
    assert bexter.qb2 == b'\xe8\x00\x02\x00\x00>\x03\xe0B'
    assert bexter.bext == bext

    # Escapive
    bext = "A"
    bexter = Bexter(bext=bext)
    assert bexter.code == MtrDex.StrB64_L2
    assert bexter.both == '6AAB'
    assert bexter.raw == b'\x00'
    assert bexter.qb64 == '6AABAAAA'
    assert bexter.qb2 == b'\xe8\x00\x01\x00\x00\x00'
    assert bexter.bext == bext

    bext = "AA"
    bexter = Bexter(bext=bext)
    assert bexter.code == MtrDex.StrB64_L1
    assert bexter.both == '5AAB'
    assert bexter.raw == b'\x00\x00'
    assert bexter.qb64 == '5AABAAAA'
    assert bexter.qb2 ==b'\xe4\x00\x01\x00\x00\x00'
    assert bexter.bext == bext

    # test of ambiguity with bext that starts with "A" and is multiple of 3 or 4
    bext = "AAA"  # multiple of three so will be escaped
    bexter = Bexter(bext=bext)
    assert bexter.code == MtrDex.StrB64_L0
    assert bexter.both == '4AAB'
    assert bexter.raw == b'\xf8\x00\x00'
    assert bexter.qb64 == '4AAB-AAA'
    assert bexter.qb2 == b'\xe0\x00\x01\xf8\x00\x00'
    assert bexter.bext == bext

    bext = "AAAA"  # multiple of four so will be escaped
    bexter = Bexter(bext=bext)
    assert bexter.code == MtrDex.StrB64_L2
    assert bexter.both == '6AAC'
    assert bexter.raw == b'>\x00\x00\x00'
    assert bexter.qb64 == '6AACAAA-AAAA'
    assert bexter.qb2 == b'\xe8\x00\x02\x00\x00>\x00\x00\x00'
    assert bexter.bext == bext

    bext = "ABB"  # multiple of three so will be escaped
    bexter = Bexter(bext=bext)
    assert bexter.code == MtrDex.StrB64_L0
    assert bexter.both == '4AAB'
    assert bexter.raw == b'\xf8\x00A'
    assert bexter.qb64 == '4AAB-ABB'
    assert bexter.qb2 == b'\xe0\x00\x01\xf8\x00A'
    assert bexter.bext == bext

    bext = "ABBB"  # multiple of four so will be escaped
    bexter = Bexter(bext=bext)
    assert bexter.code == MtrDex.StrB64_L2
    assert bexter.both == '6AAC'
    assert bexter.raw == b'>\x00\x10A'
    assert bexter.qb64 == '6AACAAA-ABBB'
    assert bexter.qb2 == b'\xe8\x00\x02\x00\x00>\x00\x10A'
    assert bexter.bext == bext


    # Not Escapive
    bext = "A"
    bexter = Bexter(bext=bext, escapive=False)
    assert bexter.code == MtrDex.StrB64_L2
    assert bexter.both == '6AAB'
    assert bexter.raw == b'\x00'
    assert bexter.qb64 == '6AABAAAA'
    assert bexter.qb2 == b'\xe8\x00\x01\x00\x00\x00'
    assert bexter.bext == bext

    bext = "AA"
    bexter = Bexter(bext=bext, escapive=False)
    assert bexter.code == MtrDex.StrB64_L1
    assert bexter.both == '5AAB'
    assert bexter.raw == b'\x00\x00'
    assert bexter.qb64 == '5AABAAAA'
    assert bexter.qb2 ==b'\xe4\x00\x01\x00\x00\x00'
    assert bexter.bext == bext

    # test of ambiguity with bext that starts with "A" and is multiple of 3 or 4
    bext = "AAA"  # multiple of three
    bexter = Bexter(bext=bext, escapive=False)
    assert bexter.code == MtrDex.StrB64_L0
    assert bexter.both == '4AAB'
    assert bexter.raw == b'\x00\x00\x00'
    assert bexter.qb64 == '4AABAAAA'
    assert bexter.qb2 == b'\xe0\x00\x01\x00\x00\x00'
    assert bexter.bext == bext

    bext = "AAAA"  # multiple of four loses leading 'A' for round trip of bext
    bexter = Bexter(bext=bext, escapive=False)
    assert bexter.code == MtrDex.StrB64_L0
    assert bexter.both == '4AAB'
    assert bexter.raw == b'\x00\x00\x00'
    assert bexter.qb64 == '4AABAAAA'
    assert bexter.qb2 == b'\xe0\x00\x01\x00\x00\x00'
    assert bexter.bext == 'AAA' != bext

    bext = "ABB"  # multiple of three
    bexter = Bexter(bext=bext, escapive=False)
    assert bexter.code == MtrDex.StrB64_L0
    assert bexter.both == '4AAB'
    assert bexter.raw == b'\x00\x00A'
    assert bexter.qb64 == '4AABAABB'
    assert bexter.qb2 == b'\xe0\x00\x01\x00\x00A'
    assert bexter.bext == bext

    bext = "ABBB"  # multiple of four loses leading 'A' for round trip of bext
    bexter = Bexter(bext=bext, escapive=False)
    assert bexter.code == MtrDex.StrB64_L0
    assert bexter.both == '4AAB'
    assert bexter.raw == b'\x00\x10A'
    assert bexter.qb64 == '4AABABBB'
    assert bexter.qb2 == b'\xe0\x00\x01\x00\x10A'
    assert bexter.bext == 'BBB' != bext


    # doesn't matter if Escapive
    bext = "BBB"  # multiple of three
    bexter = Bexter(bext=bext)
    assert bexter.code == MtrDex.StrB64_L0
    assert bexter.both == '4AAB'
    assert bexter.raw == b'\x00\x10A'
    assert bexter.qb64 == '4AABABBB'
    assert bexter.qb2 == b'\xe0\x00\x01\x00\x10A'
    assert bexter.bext == bext



    x = b'\x00\x00\x40'
    y = encodeB64(x)
    assert y == b'AABA'
    z = decodeB64(y)
    assert z == b'\x00\x00@' == b'\x00\x00\x40'

    """ Done Test """


def test_pather():
    """Test Pather class"""

    sad = dict(a=dict(z="value", b=dict(x=1, y=2, c="test")))

    rparts = []  # relative parts
    aparts = ['', '']  # absolute parts
    pather = Pather(parts=rparts)
    assert pather.path == '/'
    assert pather.qb64 == "6AABAAA-"
    assert pather.raw == b'>'
    assert pather.resolve(sad) == sad
    assert pather.parts == aparts
    assert pather.rparts == rparts

    rparts = [""]  # relative parts empty string
    aparts = ['']  # absolute parts
    pather = Pather(parts=rparts)
    assert pather.path == ''
    assert pather.qb64 == '4AAA'
    assert pather.raw == b''
    assert pather.resolve(sad) == sad
    assert pather.parts == aparts
    assert pather.rparts == []

    # test with empty part of rparts
    rparts = ["", "a", "b"]
    aparts = ["", "a", "b"]
    pather = Pather(parts=rparts)
    assert pather.path == "/a/b"
    assert pather.qb64 == '4AAB-a-b'
    assert pather.raw == b'\xf9\xaf\x9b'
    assert pather.resolve(sad) == {'x': 1, 'y': 2, 'c': 'test'}
    assert pather.parts == aparts
    assert pather.rparts == ["a", "b"]

    # test with trailing empty rparts
    rparts = ["a", "b", ""]
    aparts = ["", "a", "b", ""]
    pather = Pather(parts=rparts)
    assert pather.path == "/a/b/"
    assert pather.qb64 == '6AACAAA-a-b-'
    assert pather.raw == b'>k\xe6\xfe'
    assert pather.resolve(sad) == {'x': 1, 'y': 2, 'c': 'test'}
    assert pather.parts == aparts
    assert pather.rparts == rparts

    # test with empty internal rparts
    rparts = ["a", "", "b"]
    with pytest.raises(InvalidValueError):
        pather = Pather(parts=rparts)

    rparts = ["a", "b", "c"]
    aparts = ["", "a", "b", "c"]
    pather = Pather(parts=rparts)
    assert pather.path == "/a/b/c"
    assert pather.qb64 == "5AACAA-a-b-c"
    assert pather.raw == b'\x0f\x9a\xf9\xbf\x9c'
    assert pather.resolve(sad) == "test"
    assert pather.parts == aparts
    assert pather.rparts == rparts

    rparts = ["0", "1", "2"]
    aparts = ["", "0", "1", "2"]
    pather = Pather(parts=rparts)
    assert pather.path == "/0/1/2"
    assert pather.qb64 == "5AACAA-0-1-2"
    assert pather.raw == b'\x0f\xb4\xfb_\xb6'
    assert pather.resolve(sad) == "test"
    assert pather.parts == aparts
    assert pather.rparts == rparts

    sad = dict(field0=dict(z="value", field1=dict(field2=1, field3=2, c="test")))
    rparts = ["field0"]
    aparts = ["", "field0"]
    pather = Pather(parts=rparts)
    assert pather.path == "/field0"
    assert pather.qb64 == "4AACA-field0"
    assert pather.raw == b'\x03\xe7\xe2zWt'
    assert pather.resolve(sad) == {'z': 'value', 'field1': {'field2': 1, 'field3': 2, 'c': 'test'}}
    assert pather.parts == aparts
    assert pather.rparts == rparts

    rparts = ["field0", "field1", "field3"]
    aparts = ["", "field0", "field1", "field3"]
    pather = Pather(parts=rparts)
    assert pather.path == "/field0/field1/field3"
    assert pather.qb64 == "6AAGAAA-field0-field1-field3"
    assert pather.raw == b">~'\xa5wO\x9f\x89\xe9]\xd7\xe7\xe2zWw"
    assert pather.resolve(sad) == 2
    assert pather.parts == aparts
    assert pather.rparts == rparts

    rparts = ["field0", "1", "0"]
    aparts = ["", "field0", "1", "0"]
    pather = Pather(parts=rparts)
    assert pather.path == "/field0/1/0"
    assert pather.qb64 == "4AADA-field0-1-0"
    assert pather.raw == b'\x03\xe7\xe2zWt\xfb_\xb4'
    assert pather.resolve(sad) == 1
    assert pather.parts == aparts
    assert pather.rparts == rparts

    sad = dict(field0=dict(z=dict(field2=1, field3=2, c="test"), field1="value"))
    path = "/0/z/2"
    pather = Pather(path=path)
    assert pather.path == path
    assert pather.qb64 == "5AACAA-0-z-2"
    assert pather.raw == b'\x0f\xb4\xfb?\xb6'
    assert pather.resolve(sad) == "test"
    assert pather.parts == ["", "0", "z", "2"]
    assert pather.rparts == ["0", "z", "2"]

    path ="/0/a"
    pather = Pather(path=path)
    assert pather.path == path
    assert pather.qb64 == "4AAB-0-a"
    assert pather.raw == b'\xfbO\x9a'
    with pytest.raises(InvalidValueError):  # was raw KeyError (A-17), now narrowed
        pather.resolve(sad)
    assert pather.parts == ["","0", "a"]
    assert pather.rparts == ["0", "a"]

    path = "/0/field1/0"
    pather = Pather(path=path)
    assert pather.path == path
    assert pather.qb64 == "4AADA-0-field1-0"
    assert pather.raw == b"\x03\xed>~'\xa5w_\xb4"
    with pytest.raises(InvalidValueError):  # was raw KeyError (A-17), now narrowed
        pather.resolve(sad)
    assert pather.parts == ["","0", "field1", "0"]
    assert pather.rparts == ["0", "field1", "0"]

    rparts = ["Not$Base64", "@moreso", "*again"]
    with pytest.raises(InvalidValueError):
        pather = Pather(parts=rparts)

    path = "/a"
    a = Pather(path=path)
    b = Pather(path="/a/b")

    pather = Pather(path=path)
    assert pather.startswith(a)
    assert not pather.startswith(b)

    pnew = pather.strip(a)
    assert pnew.parts == ["", ""]
    assert pnew.rparts == []
    assert pnew.path == "/"

    pnew = pather.strip(b)  # no change since b not prefix to a
    assert pnew.parts == pather.parts
    assert pnew.path == pather.path
    assert pnew.path == '/a'
    assert pnew.parts == ["", "a"]
    assert pnew.rparts == ["a"]

    pather = Pather(path="/a/b/c/d/e/f")
    assert pather.startswith(a)
    assert pather.startswith(b)

    pnew = pather.strip(a)
    assert pnew.parts == ["", "b", "c", "d", "e", "f"]
    assert pnew.rparts == ["b", "c", "d", "e", "f"]

    pnew = pather.strip(b)
    assert pnew.parts == ["", "c", "d", "e", "f"]
    assert pnew.rparts == ["c", "d", "e", "f"]


    # Test Relative paths
    path = "a"
    parts = ['a']
    qb64 = '6AABAAAa'
    qb2 = b'\xe8\x00\x01\x00\x00\x1a'
    code = '6A'
    raw = b'\x1a'
    pather = Pather(path=path, relative=True)  # allow relative
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == pather.rparts == ['a']

    pather = Pather(parts=parts, relative=True)  # allow relative
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == pather.rparts == ['a']

    pather = Pather(qb64=qb64)
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == pather.rparts == ['a']

    pather = Pather(qb2=qb2)
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == pather.rparts == ['a']

    pather = Pather(raw=raw, code=code)
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == pather.rparts == ['a']

    path = "A"
    pather = Pather(path=path, relative=True)  # allow relative
    assert pather.path == path
    assert pather.qb64 == '6AABAAAA'
    assert pather.raw == b'\x00'
    assert pather.parts == pather.rparts == ['A']

    path = "AA"
    pather = Pather(path=path, relative=True)  # allow relative
    assert pather.path == path
    assert pather.qb64 == '5AABAAAA'
    assert pather.raw == b'\x00\x00'
    assert pather.parts == pather.rparts == ['AA']

    # test with escape sequence
    path = "AAA"
    parts = ['AAA']
    qb64 = '6AACAAA--AAA'
    qb2 = b'\xe8\x00\x02\x00\x00>\xf8\x00\x00'
    code = '6A'
    raw = b'>\xf8\x00\x00'

    pather = Pather(path=path, relative=True)  # allow relative
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.raw == raw
    assert pather.parts == pather.rparts == parts

    pather = Pather(parts=parts, relative=True)  # allow relative
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == pather.rparts == parts

    pather = Pather(qb64=qb64)
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == pather.rparts == parts

    pather = Pather(qb2=qb2)
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == pather.rparts  == parts

    pather = Pather(raw=raw, code=code)
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == pather.rparts == parts

    # test with escape sequence
    path = "AAAA"
    pather = Pather(path=path, relative=True)  # allow relative
    assert pather.path == path
    assert pather.qb64 == '5AACAA--AAAA'
    assert pather.raw == b'\x0f\xbe\x00\x00\x00'
    assert pather.parts == pather.rparts == ['AAAA']

    # test with escape sequence
    path = "AAA/BBB"
    pather = Pather(path=path, relative=True)  # allow relative
    assert pather.path == path
    assert pather.qb64 == '6AADAAA--AAA-BBB'
    assert pather.raw == b'>\xf8\x00\x00\xf8\x10A'
    assert pather.parts == pather.rparts == ['AAA', 'BBB']

    # test with relative allowed but absolute anyway
    path = "/AAA/BBB"
    parts = ['', 'AAA', 'BBB']
    rparts = ['AAA', 'BBB']
    qb64 = '4AAC-AAA-BBB'
    qb2 = b'\xe0\x00\x02\xf8\x00\x00\xf8\x10A'
    code = MtrDex.StrB64_L0
    raw = b'\xf8\x00\x00\xf8\x10A'

    pather = Pather(path=path, relative=True)  # allow relative
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == parts
    assert pather.rparts == rparts

    pather = Pather(parts=parts, relative=True)  # allow relative
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == parts
    assert pather.rparts == rparts

    pather = Pather(qb64=qb64)
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == parts
    assert pather.rparts == rparts

    pather = Pather(qb2=qb2)
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == parts
    assert pather.rparts == rparts

    pather = Pather(raw=raw, code=code)
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == parts
    assert pather.rparts == rparts

    # test trailing /
    path = "/a/b/c/"
    parts = ['', 'a', 'b', 'c', '']
    rparts = ['a', 'b', 'c', '']
    qb64 = '4AACA-a-b-c-'
    qb2 = b'\xe0\x00\x02\x03\xe6\xbeo\xe7>'
    code = MtrDex.StrB64_L0
    raw = b'\x03\xe6\xbeo\xe7>'

    pather = Pather(path=path, relative=True)  # allow relative
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == parts
    assert pather.rparts == rparts


    # test rooting with trailing / and leading /
    root = Pather(path='/a/b/c/')
    assert root.path == '/a/b/c/'
    base = Pather(path='/d/e/f/')
    assert base.path == '/d/e/f/'
    reroot = base.root(root)
    assert reroot.path == '/a/b/c/d/e/f/'

    # test rooting with absolute empty root
    root = Pather(path='/', relative=True)
    assert root.path == '/'
    base = Pather(path='d/e/f/', relative=True)
    assert base.path == 'd/e/f/'
    reroot = base.root(root)
    assert reroot.path == '/d/e/f/'

    # test rooting with absolute empty root and absolute base
    root = Pather(path='/', relative=True)
    assert root.path == '/'
    base = Pather(path='/d/e/f/', relative=True)
    assert base.path == '/d/e/f/'
    reroot = base.root(root)
    assert reroot.path == '/d/e/f/'


    # test with bad path parts
    path = "/AA@/BBB"

    with pytest.raises(InvalidValueError):
        pather = Pather(path=path, relative=True)  # allow relative


    # test with bad path parts
    path = "@AA/BBB"

    with pytest.raises(InvalidValueError):
        pather = Pather(path=path, relative=True)  # allow relative


    # test with bad path parts
    path = "//a/b"

    with pytest.raises(InvalidValueError):
        pather = Pather(path=path)


    # test with bad path parts
    path = "/a//b"

    with pytest.raises(InvalidValueError):
        pather = Pather(path=path)

    # test with bad path parts
    parts = ['', '', 'a', 'b']

    with pytest.raises(InvalidValueError):
        pather = Pather(parts=parts)

    # test with bad path parts
    parts = ['', 'a', '', 'b']

    with pytest.raises(InvalidValueError):
        pather = Pather(parts=parts)

    # test with bad path parts
    parts = ['', '', 'a', 'b']

    with pytest.raises(InvalidValueError):
        pather = Pather(parts=parts)

    # test with bad path parts
    path = "//"

    with pytest.raises(InvalidValueError):
        pather = Pather(path=path)

    # test with bad path parts
    ['', '', '']

    with pytest.raises(InvalidValueError):
        pather = Pather(parts=parts)


    # test with non pathive so non B64 parts allowed
    path = "/@AA/BBB"
    parts = ['', '@AA', 'BBB']
    rparts = ['@AA', 'BBB']
    qb64 = '5BADAC9AQUEvQkJC'
    qb2 = b'\xe4\x10\x03\x00/@AA/BBB'
    code = MtrDex.Bytes_L1
    raw = b'/@AA/BBB'

    pather = Pather(path=path, relative=True, pathive=False)  # allow non-B64
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == parts
    assert pather.rparts == rparts

    pather = Pather(parts=parts, relative=True, pathive=False)  # allow non-B64
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == parts
    assert pather.rparts == rparts

    pather = Pather(qb64=qb64)
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == parts
    assert pather.rparts == rparts

    pather = Pather(qb2=qb2)
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == parts
    assert pather.rparts == rparts

    pather = Pather(raw=raw, code=code)
    assert pather.path == path
    assert pather.qb64 == qb64
    assert pather.qb2 == qb2
    assert pather.code == code
    assert pather.raw == raw
    assert pather.parts == parts
    assert pather.rparts == rparts


    """ Done Test """


def test_labeler():
    """
    Test Labeler subclass of Matter
    """
    with pytest.raises(EmptyMaterialError):
        labeler = Labeler()  # defaults

    # test taggable label
    label = 'z'
    raw = b''
    code = LabelDex.Tag1
    qb64 = '0J_z'
    qb2 = decodeB64(qb64)

    labeler = Labeler(label=label)
    assert labeler.label == label
    assert labeler.text == label
    assert labeler.code == code
    assert labeler.soft == label
    assert labeler.raw == raw
    assert labeler.qb64 == qb64
    assert labeler.qb2 == qb2

    labeler = Labeler(text=label)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(raw=raw, code=code, soft=label)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb64=qb64)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb2=qb2)
    assert labeler.label == label
    assert labeler.text == label


    # Test all sizes taggable labels
    labels = ('A', 'AB', 'ABC', 'ABCD', 'ABCDE', 'ABCDEF', 'ABCDEFG', 'ABCDEFGH',
              'ABCDEFGHI', 'ABCDEFGHIJ', 'ABCDEFGHIJK')

    raw = b''
    for i, label in enumerate(labels):
        code = astuple(TagDex)[i]
        xs = Matter._xtraSize(code)
        qb64 = code + ('_' * xs) + label
        qb2 = decodeB64(qb64)

        labeler = Labeler(label=label)
        assert labeler.label == label
        assert labeler.text == label
        assert labeler.code == code
        assert labeler.soft == label
        assert labeler.raw == raw
        assert labeler.qb64 == qb64
        assert labeler.qb2 == qb2

        labeler = Labeler(text=label)
        assert labeler.label == label
        assert labeler.text == label

        labeler = Labeler(raw=raw, code=code, soft=label)
        assert labeler.label == label
        assert labeler.text == label

        labeler = Labeler(qb64=qb64)
        assert labeler.label == label
        assert labeler.text == label

        labeler = Labeler(qb2=qb2)
        assert labeler.label == label
        assert labeler.text == label

    # test bextable labels no need to escape
    label = 'zyxwvutsrqponm'
    code = LabelDex.StrB64_L1
    qb64 = '5AAEAAzyxwvutsrqponm'
    qb2 = decodeB64(qb64)
    raw = qb2[4:]  # skip 3 for code and 1 for lead pad

    labeler = Labeler(label=label)
    assert labeler.label == label
    assert labeler.text == label
    assert labeler.code == code
    rs = (len(label) + len(label) % 4) // 4
    assert labeler.soft == intToB64(rs, 2) == 'AE'
    assert labeler.raw == raw
    assert labeler.qb64 == qb64
    assert labeler.qb2 == qb2

    labeler = Labeler(text=label)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(raw=raw, code=code, soft=label)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb64=qb64)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb2=qb2)
    assert labeler.label == label
    assert labeler.text == label

    # test textable labels
    # fixed size short
    label = '@'
    code = LabelDex.Label1
    raw = label.encode()
    qb64 = 'VABA'
    qb2 = decodeB64(qb64) # b'T\x00@'

    with pytest.raises(InvalidValueError):
        labeler = Labeler(label=label)

    labeler = Labeler(text=label)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label
    assert labeler.code == code
    assert labeler.soft == ''
    assert labeler.raw == raw
    assert labeler.qb64 == qb64
    assert labeler.qb2 == qb2

    labeler = Labeler(raw=raw, code=code)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb64=qb64)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb2=qb2)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label

    label = '!$'
    code = LabelDex.Label2
    raw = label.encode()
    qb64 = 'WCEk'
    qb2 = decodeB64(qb64) # b'X!$'

    with pytest.raises(InvalidValueError):
        labeler = Labeler(label=label)

    labeler = Labeler(text=label)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label
    assert labeler.code == code
    assert labeler.soft == ''
    assert labeler.raw == raw
    assert labeler.qb64 == qb64
    assert labeler.qb2 == qb2

    labeler = Labeler(raw=raw, code=code)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb64=qb64)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb2=qb2)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label

    # variable sized
    label = '#yxwvutsrqponm'
    code = LabelDex.Bytes_L1
    raw = label.encode()
    qb64 = '5BAFACN5eHd2dXRzcnFwb25t'
    qb2 = decodeB64(qb64)

    with pytest.raises(InvalidValueError):
        labeler = Labeler(label=label)

    labeler = Labeler(text=label)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label
    assert labeler.code == code
    assert labeler.soft == 'AF'
    assert labeler.raw == raw
    assert labeler.qb64 == qb64
    assert labeler.qb2 == qb2

    labeler = Labeler(raw=raw, code=code)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb64=qb64)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb2=qb2)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label

    # Escaped labels start with `A` and length ws in (0,1) so ambiguity
    # test base64 that starts with 'A' and ws in (0,1) get encoded with escape
    # ws == 1 but changes to 0 because of escape
    label = 'Ayxwvutsrqponmp'
    ws = (4 - (len(label) % 4)) % 4  # pre conv wad size in chars
    assert ws in (0, 1)
    assert ws == 1
    code = LabelDex.StrB64_L0
    raw = b'\xf8\x0c\xb1\xc2\xfb\xad\xb2\xba\xa9\xa2y\xa9'
    qb64 = '4AAE-Ayxwvutsrqponmp'
    qb2 = decodeB64(qb64)

    labeler = Labeler(label=label)
    assert labeler.label == label
    assert labeler.text == label
    assert labeler.code == code
    assert len(label) == 15
    assert labeler.soft == 'AE'  # 4 quadlets = 16 = 15 +1 for escape '-'
    assert labeler.raw == raw
    assert labeler.qb64 == qb64
    assert labeler.qb2 == qb2

    labeler = Labeler(raw=raw, code=code)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb64=qb64)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb2=qb2)
    assert labeler.label == label
    assert labeler.text == label

    # ws == 0 but changes to 3 because of escape
    label = 'Ayxwvutsrqponmpq'
    ws = (4 - (len(label) % 4)) % 4  # pre conv wad size in chars
    assert ws in (0, 1)
    assert ws == 0
    code = LabelDex.StrB64_L2
    raw = b'>\x03,p\xbe\xebl\xae\xaah\x9ejj'
    qb64 = '6AAFAAA-Ayxwvutsrqponmpq'
    qb2 = decodeB64(qb64)

    labeler = Labeler(label=label)
    assert labeler.label == label
    assert labeler.text == label
    assert labeler.code == code
    assert len(label) == 16
    assert labeler.soft == 'AF'  # 5 quadlets = 20 = 16 + 1 for escape + 3 wad
    assert labeler.raw == raw
    assert labeler.qb64 == qb64
    assert labeler.qb2 == qb2

    labeler = Labeler(raw=raw, code=code)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb64=qb64)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb2=qb2)
    assert labeler.label == label
    assert labeler.text == label

    # Non escaped Labels start with `A` and length ws not in (0,1) so no ambiguity
    # ws == 3
    label = 'Ayxwvutsrqponmpqr'
    ws = (4 - (len(label) % 4)) % 4  # pre conv wad size in chars
    assert ws not in (0, 1)
    assert ws == 3
    code = LabelDex.StrB64_L2
    raw = b"\x00\xcb\x1c/\xba\xdb+\xaa\x9a'\x9a\x9a\xab"
    qb64 = '6AAFAAAAyxwvutsrqponmpqr'
    qb2 = decodeB64(qb64)

    labeler = Labeler(label=label)
    assert labeler.label == label
    assert labeler.text == label
    assert labeler.code == code
    assert len(label) == 17
    assert labeler.soft == 'AF'  # 5 quadlets = 20 = 17 + 3 wad
    assert labeler.raw == raw
    assert labeler.qb64 == qb64
    assert labeler.qb2 == qb2

    labeler = Labeler(raw=raw, code=code)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb64=qb64)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb2=qb2)
    assert labeler.label == label
    assert labeler.text == label

    # ws == 2
    label = 'Ayxwvutsrqponmpqrs'
    ws = (4 - (len(label) % 4)) % 4  # pre conv wad size in chars
    assert ws not in (0, 1)
    assert ws == 2
    code = LabelDex.StrB64_L1
    raw = b'\x002\xc7\x0b\xee\xb6\xca\xea\xa6\x89\xe6\xa6\xaa\xec'
    qb64 = '5AAFAAAyxwvutsrqponmpqrs'
    qb2 = decodeB64(qb64)

    labeler = Labeler(label=label)
    assert labeler.label == label
    assert labeler.text == label
    assert labeler.code == code
    assert len(label) == 18
    assert labeler.soft == 'AF'  # 5 quadlets = 20 = 18 + 2 wad
    assert labeler.raw == raw
    assert labeler.qb64 == qb64
    assert labeler.qb2 == qb2

    labeler = Labeler(raw=raw, code=code)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb64=qb64)
    assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb2=qb2)
    assert labeler.label == label
    assert labeler.text == label


    # empty
    label = ''
    code = LabelDex.Empty
    raw = label.encode()
    qb64 = '1AAP'
    qb2 = decodeB64(qb64)

    with pytest.raises(EmptyMaterialError):
        labeler = Labeler(label=label)

    labeler = Labeler(text=label)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label
    assert labeler.code == code
    assert labeler.soft == ''
    assert labeler.raw == raw
    assert labeler.qb64 == qb64
    assert labeler.qb2 == qb2

    labeler = Labeler(raw=raw, code=code)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb64=qb64)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label

    labeler = Labeler(qb2=qb2)
    with pytest.raises(InvalidValueError):
        assert labeler.label == label
    assert labeler.text == label

    """ Done Test """


def test_verfer():
    """
    Test the support functionality for verifier subclass of crymat
    """
    seed = pysodium.randombytes(pysodium.crypto_sign_SEEDBYTES)
    verkey, sigkey = pysodium.crypto_sign_seed_keypair(seed)

    with pytest.raises(EmptyMaterialError):
        verfer = Verfer()

    verfer = Verfer(raw=verkey, code=MtrDex.Ed25519N)
    assert verfer.raw == verkey
    assert verfer.code == MtrDex.Ed25519N

    # create something to sign and verify
    ser = b'abcdefghijklmnopqrstuvwxyz0123456789'

    sig = pysodium.crypto_sign_detached(ser, seed + verkey)  # sigkey = seed + verkey

    result = verfer.verify(sig, ser)
    assert result == True

    verfer = Verfer(raw=verkey, code=MtrDex.Ed25519)
    assert verfer.raw == verkey
    assert verfer.code == MtrDex.Ed25519

    # create something to sign and verify
    ser = b'abcdefghijklmnopqrstuvwxyz0123456789'

    sig = pysodium.crypto_sign_detached(ser, seed + verkey)  # sigkey = seed + verkey

    result = verfer.verify(sig, ser)
    assert result == True

    with pytest.raises(ValueError):
        verfer = Verfer(raw=verkey, code=MtrDex.Blake3_256)

    # secp256r1
    seed = pysodium.randombytes(pysodium.crypto_sign_SEEDBYTES)
    d = int.from_bytes(seed, byteorder="big")
    sigkey = ec.derive_private_key(d, ec.SECP256R1())
    verkey = sigkey.public_key().public_bytes(encoding=Encoding.X962, format=PublicFormat.CompressedPoint)

    verfer = Verfer(raw=verkey, code=MtrDex.ECDSA_256r1)
    assert verfer.raw == verkey
    assert verfer.code == MtrDex.ECDSA_256r1

    ser = b'abcdefghijklmnopqrstuvwxyz0123456789'

    der = sigkey.sign(ser, ec.ECDSA(hashes.SHA256()))
    (r, s) = utils.decode_dss_signature(der)
    sig = bytearray(r.to_bytes(32, "big"))
    sig.extend(s.to_bytes(32, "big"))

    result = verfer.verify(sig, ser)
    assert result == True

    result = verfer.verify(der, b'ABC')
    assert result == False

    # secp256r1N
    seed = pysodium.randombytes(pysodium.crypto_sign_SEEDBYTES)
    d = int.from_bytes(seed, byteorder="big")
    sigkey = ec.derive_private_key(d, ec.SECP256R1())
    verkey = sigkey.public_key().public_bytes(encoding=Encoding.X962, format=PublicFormat.CompressedPoint)

    verferN = Verfer(raw=verkey, code=MtrDex.ECDSA_256r1N)
    assert verferN.raw == verkey
    assert verferN.code == MtrDex.ECDSA_256r1N

    ser = b'abcdefghijklmnopqrstuvwxyz0123456789'

    der = sigkey.sign(ser, ec.ECDSA(hashes.SHA256()))
    (r, s) = utils.decode_dss_signature(der)
    sig = bytearray(r.to_bytes(32, "big"))
    sig.extend(s.to_bytes(32, "big"))

    result = verferN.verify(sig, ser)
    assert result == True

    result = verferN.verify(der, b'ABC')
    assert result == False

    # secp256k1
    seed = pysodium.randombytes(pysodium.crypto_sign_SEEDBYTES)
    d = int.from_bytes(seed, byteorder="big")
    sigkey = ec.derive_private_key(d, ec.SECP256K1())
    verkey = sigkey.public_key().public_bytes(encoding=Encoding.X962, format=PublicFormat.CompressedPoint)

    verfer = Verfer(raw=verkey, code=MtrDex.ECDSA_256k1)
    assert verfer.raw == verkey
    assert verfer.code == MtrDex.ECDSA_256k1

    ser = b'abcdefghijklmnopqrstuvwxyz0123456789'

    der = sigkey.sign(ser, ec.ECDSA(hashes.SHA256()))
    (r, s) = utils.decode_dss_signature(der)
    sig = bytearray(r.to_bytes(32, "big"))
    sig.extend(s.to_bytes(32, "big"))

    result = verfer.verify(sig, ser)
    assert result == True

    result = verfer.verify(der, b'ABC')
    assert result == False

    # secp256k1N
    seed = pysodium.randombytes(pysodium.crypto_sign_SEEDBYTES)
    d = int.from_bytes(seed, byteorder="big")
    sigkey = ec.derive_private_key(d, ec.SECP256K1())
    verkey = sigkey.public_key().public_bytes(encoding=Encoding.X962, format=PublicFormat.CompressedPoint)

    verfer = Verfer(raw=verkey, code=MtrDex.ECDSA_256k1N)
    assert verfer.raw == verkey
    assert verfer.code == MtrDex.ECDSA_256k1N

    ser = b'abcdefghijklmnopqrstuvwxyz0123456789'

    der = sigkey.sign(ser, ec.ECDSA(hashes.SHA256()))
    (r, s) = utils.decode_dss_signature(der)
    sig = bytearray(r.to_bytes(32, "big"))
    sig.extend(s.to_bytes(32, "big"))

    result = verfer.verify(sig, ser)
    assert result == True

    result = verfer.verify(der, b'ABC')
    assert result == False

    """ Done Test """


def test_cigar():
    """
    Test Cigar subclass of Matter
    """
    with pytest.raises(EmptyMaterialError):
        cigar = Cigar()

    qsig64 = '0BCdI8OSQkMJ9r-xigjEByEjIua7LHH3AOJ22PQKqljMhuhcgh9nGRcKnsz5KvKd7K_H9-1298F4Id1DxvIoEmCQ'

    cigar = Cigar(qb64=qsig64)
    assert cigar.code == MtrDex.Ed25519_Sig
    assert cigar.qb64 == qsig64
    assert cigar.verfer == None

    verkey, sigkey = pysodium.crypto_sign_keypair()
    verfer = Verfer(raw=verkey)

    cigar.verfer = verfer
    assert cigar.verfer == verfer

    cigar = Cigar(qb64=qsig64, verfer=verfer)
    assert cigar.verfer == verfer
    """ Done Test """


def test_diger():
    """
    Test the support functionality for Diger subclass of CryMat
    """
    # Ensure keyspace of Diger.Digests is same as codes in DigDex
    assert set(DigDex) == set(Diger.Digests.keys())


    with pytest.raises(EmptyMaterialError):
        diger = Diger()

    # create something to digest and verify
    ser = b'abcdefghijklmnopqrstuvwxyz0123456789'

    dig = blake3.blake3(ser).digest()
    with pytest.raises(InvalidCodeError):
        diger = Diger(raw=dig, code=MtrDex.Ed25519)


    diger = Diger(raw=dig)  # defaults provide Blake3_256 digester
    assert diger.code == MtrDex.Blake3_256
    assert len(diger.raw) == Matter._rawSize(diger.code)
    assert diger.verify(ser=ser)
    assert not diger.verify(ser=ser + b'ABCDEF')

    assert diger.num == 79934255688530727098852804500393089505535828727415781789409630334812377050033
    assert diger.numh == 'b0b92f7881543efb77f3186d8186094420a90063bb5a38c7551dfb3dac2febb1'

    num = 2 ** 255
    assert num.to_bytes(length=32) == (b'\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
                                      b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00')
    assert f"{num:0256b}"[:8] == '10000000'
    assert Diger._rawSize(code=DigDex.Blake3_256) == 32
    diger = Diger(num=num)  # create digest directly as num converted to bytes
    assert diger.num == num
    assert diger.numh == '8000000000000000000000000000000000000000000000000000000000000000'

    num = 0
    assert num.to_bytes(length=32) == (b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
                                      b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00')
    assert f"{num:0256b}"[:8] == '00000000'
    assert Diger._rawSize(code=DigDex.Blake3_256) == 32
    diger = Diger(num=num)  # create digest directly as num converted to bytes
    assert diger.num == num
    assert diger.numh == '0'

    num = 1
    assert num.to_bytes(length=32) == (b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
                                      b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01')
    assert f"{num:0256b}"[-8:] == '00000001'
    assert Diger._rawSize(code=DigDex.Blake3_256) == 32
    diger = Diger(num=num)  # create digest directly as num converted to bytes
    assert diger.num == num
    assert diger.numh == '1'

    diger = Diger(raw=dig, code=MtrDex.Blake3_256)
    assert diger.code == MtrDex.Blake3_256
    assert len(diger.raw) == Matter._rawSize(diger.code)
    assert diger.verify(ser=ser)

    diger = Diger(ser=ser)  # default code is  Blake3_256
    assert diger.code == MtrDex.Blake3_256
    assert len(diger.raw) == Matter._rawSize(diger.code)
    assert diger.verify(ser=ser)
    assert diger.qb64b == b'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'

    digb = b'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'
    dig = 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'
    diger = Diger(qb64b=digb)
    assert diger.qb64b == digb
    assert diger.qb64 == dig
    assert diger.code == MtrDex.Blake3_256

    diger = Diger(qb64=dig)
    assert diger.qb64 == dig
    assert diger.qb64b == digb
    assert diger.code == MtrDex.Blake3_256

    pig = b'sLkveIFUPvt38xhtgYYJRCCpAGO7WjjHVR37Pawv67E='
    raw = decodeB64(pig)
    assert pig == encodeB64(raw)

    dig = hashlib.blake2b(ser, digest_size=32).digest()
    diger = Diger(raw=dig, code=MtrDex.Blake2b_256)
    assert diger.code == MtrDex.Blake2b_256
    assert len(diger.raw) == Matter._rawSize(diger.code)
    assert diger.verify(ser=ser)

    diger = Diger(ser=ser, code=MtrDex.Blake2b_256)
    assert diger.code == MtrDex.Blake2b_256
    assert len(diger.raw) == Matter._rawSize(diger.code)
    assert diger.verify(ser=ser)

    dig = hashlib.blake2s(ser, digest_size=32).digest()
    diger = Diger(raw=dig, code=MtrDex.Blake2s_256)
    assert diger.code == MtrDex.Blake2s_256
    assert len(diger.raw) == Matter._rawSize(diger.code)
    assert diger.verify(ser=ser)

    diger = Diger(ser=ser, code=MtrDex.Blake2s_256)
    assert diger.code == MtrDex.Blake2s_256
    assert len(diger.raw) == Matter._rawSize(diger.code)
    assert diger.verify(ser=ser)

    dig = hashlib.sha3_256(ser).digest()
    diger = Diger(raw=dig, code=MtrDex.SHA3_256)
    assert diger.code == MtrDex.SHA3_256
    assert len(diger.raw) == Matter._rawSize(diger.code)
    assert diger.verify(ser=ser)

    diger = Diger(ser=ser, code=MtrDex.SHA3_256)
    assert diger.code == MtrDex.SHA3_256
    assert len(diger.raw) == Matter._rawSize(diger.code)
    assert diger.verify(ser=ser)

    dig = hashlib.sha256(ser).digest()
    diger = Diger(raw=dig, code=MtrDex.SHA2_256)
    assert diger.code == MtrDex.SHA2_256
    assert len(diger.raw) == Matter._rawSize(diger.code)
    assert diger.verify(ser=ser)

    diger = Diger(ser=ser, code=MtrDex.SHA2_256)
    assert diger.code == MtrDex.SHA2_256
    assert len(diger.raw) == Matter._rawSize(diger.code)
    assert diger.verify(ser=ser)

    ser = b'abcdefghijklmnopqrstuvwxyz0123456789'

    diger0 = Diger(ser=ser)  # default code
    diger1 = Diger(ser=ser, code=MtrDex.SHA3_256)
    diger2 = Diger(ser=ser, code=MtrDex.Blake2b_256)

    assert diger0.compare(ser=ser, diger=diger1)
    assert diger0.compare(ser=ser, diger=diger2)
    assert diger1.compare(ser=ser, diger=diger2)

    assert diger0.compare(ser=ser, dig=diger1.qb64)
    assert diger0.compare(ser=ser, dig=diger2.qb64b)
    assert diger1.compare(ser=ser, dig=diger2.qb64)

    ser1 = b'ABCDEFGHIJKLMNOPQSTUVWXYXZabcdefghijklmnopqrstuvwxyz0123456789'

    assert not diger0.compare(ser=ser, diger=Diger(ser=ser1))  # codes match
    assert not diger0.compare(ser=ser, dig=Diger(ser=ser1).qb64)  # codes match
    assert not diger0.compare(ser=ser,  # codes not match
                              diger=Diger(ser=ser1, code=MtrDex.SHA3_256))
    assert not diger0.compare(ser=ser,  # codes not match
                              dig=Diger(ser=ser1, code=MtrDex.SHA3_256).qb64b)

    """ Done Test """


def test_noncer():
    """Test the support functionality for noncer subclass of Matter"""

    assert asdict(NonceDex) == \
    {
        'Empty': '1AAP',
        'Salt_128': '0A',
        'Salt_256': 'a',
        'Blake3_256': 'E',
        'Blake2b_256': 'F',
        'Blake2s_256': 'G',
        'SHA3_256': 'H',
        'SHA2_256': 'I',
        'Blake3_512': '0D',
        'Blake2b_512': '0E',
        'SHA3_512': '0F',
        'SHA2_512': '0G'
    }

    assert 16 == pysodium.crypto_pwhash_SALTBYTES
    salt = pysodium.randombytes(pysodium.crypto_pwhash_SALTBYTES)
    assert len(salt) == 16

    noncer = Noncer()  # default raw random code Salt_128
    assert noncer.code == NonceDex.Salt_128
    assert noncer.fullSize == 24
    assert not noncer.special

    noncer = Noncer(code=NonceDex.Salt_256)  # default raw random
    assert noncer.code == NonceDex.Salt_256
    assert noncer.fullSize == 44
    assert not noncer.special

    raw = b'1\xc8|\x16\xea\x1bNg\xfa\xc04\xe6\x99ocv'
    code = NonceDex.Salt_128
    qb64 = '0AAxyHwW6htOZ_rANOaZb2N2'
    qb64b = b'0AAxyHwW6htOZ_rANOaZb2N2'
    qb2 = b'\xd0\x001\xc8|\x16\xea\x1bNg\xfa\xc04\xe6\x99ocv'

    noncer = Noncer(raw=raw)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 24
    assert not noncer.special
    assert noncer.nonce == qb64
    assert noncer.nonceb == qb64b

    noncer = Noncer(qb64=qb64)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 24
    assert not noncer.special
    assert noncer.nonce == qb64
    assert noncer.nonceb == qb64b

    noncer = Noncer(qb64b=qb64b)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 24
    assert not noncer.special
    assert noncer.nonce == qb64
    assert noncer.nonceb == qb64b

    noncer = Noncer(qb2=qb2)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 24
    assert not noncer.special
    assert noncer.nonce == qb64
    assert noncer.nonceb == qb64b

    noncer = Noncer(nonce=qb64)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 24
    assert not noncer.special
    assert noncer.nonce == qb64
    assert noncer.nonceb == qb64b

    noncer = Noncer(nonce=qb64b)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 24
    assert not noncer.special
    assert noncer.nonce == qb64
    assert noncer.nonceb == qb64b


    # create something to digest and verify
    ser = b'ABCDEFGHIJKLMNopqrstuvwxyz0123456789'
    raw = blake3.blake3(ser).digest()
    assert raw == b'\x9b&\xbfxS\x1f?\x92nC7)\xb2\xca{3\x81z\xfb\x8f<\xdc]@\xb5]\xca\xb9\xe8^:\xd0'
    code = NonceDex.Blake3_256
    qb64 = 'EJsmv3hTHz-SbkM3KbLKezOBevuPPNxdQLVdyrnoXjrQ'
    qb64b = b'EJsmv3hTHz-SbkM3KbLKezOBevuPPNxdQLVdyrnoXjrQ'
    qb2 = (b'\x10\x9b&\xbfxS\x1f?\x92nC7)\xb2\xca{3\x81z\xfb\x8f<\xdc]@\xb5]\xca\xb9\xe8^:\xd0')

    noncer = Noncer(raw=raw, code=code)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 44
    assert not noncer.special
    assert noncer.nonce == qb64
    assert noncer.nonceb == qb64b

    noncer = Noncer(qb64=qb64)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 44
    assert not noncer.special
    assert noncer.nonce == qb64
    assert noncer.nonceb == qb64b

    noncer = Noncer(qb64b=qb64b)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 44
    assert not noncer.special
    assert noncer.nonce == qb64
    assert noncer.nonceb == qb64b

    noncer = Noncer(qb2=qb2)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 44
    assert not noncer.special
    assert noncer.nonce == qb64
    assert noncer.nonceb == qb64b

    noncer = Noncer(nonce=qb64)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 44
    assert not noncer.special
    assert noncer.nonce == qb64
    assert noncer.nonceb == qb64b

    noncer = Noncer(nonce=qb64b)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 44
    assert not noncer.special
    assert noncer.nonce == qb64
    assert noncer.nonceb == qb64b


    # Test Empty
    ser = b'ABCDEFGHIJKLMNopqrstuvwxyz0123456789'
    raw = b""
    empty = ""
    code = NonceDex.Empty
    assert code == '1AAP'
    qb64 = '1AAP'
    qb64b = b'1AAP'
    qb2 = b'\xd4\x00\x0f'

    noncer = Noncer(raw=raw, code=code)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 4
    assert not noncer.special
    assert noncer.nonce == empty
    assert noncer.nonceb == empty.encode()

    noncer = Noncer(qb64=qb64)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 4
    assert not noncer.special
    assert noncer.nonce == empty
    assert noncer.nonceb == empty.encode()

    noncer = Noncer(qb64b=qb64b)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 4
    assert not noncer.special
    assert noncer.nonce == empty
    assert noncer.nonceb == empty.encode()

    noncer = Noncer(qb2=qb2)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 4
    assert not noncer.special
    assert noncer.nonce == empty
    assert noncer.nonceb == empty.encode()

    noncer = Noncer(nonce=empty)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 4
    assert not noncer.special
    assert noncer.nonce == empty
    assert noncer.nonceb == empty.encode()

    noncer = Noncer(nonce=empty.encode())
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 4
    assert not noncer.special
    assert noncer.nonce == empty
    assert noncer.nonceb == empty.encode()


    # Test Diger superclass stuff
    code = NonceDex.Blake3_256
    ser = b'ABCDEFGHIJKLMNopqrstuvwxyz0123456789'
    raw = blake3.blake3(ser).digest()
    assert raw == b'\x9b&\xbfxS\x1f?\x92nC7)\xb2\xca{3\x81z\xfb\x8f<\xdc]@\xb5]\xca\xb9\xe8^:\xd0'
    qb64 = 'EJsmv3hTHz-SbkM3KbLKezOBevuPPNxdQLVdyrnoXjrQ'
    qb64b = b'EJsmv3hTHz-SbkM3KbLKezOBevuPPNxdQLVdyrnoXjrQ'
    qb2 = (b'\x10\x9b&\xbfxS\x1f?\x92nC7)\xb2\xca{3\x81z\xfb\x8f<\xdc]@\xb5]\xca\xb9\xe8^:\xd0')

    noncer = Noncer(ser=ser, code=code)
    assert noncer.code == code
    assert noncer.raw == raw
    assert noncer.qb64 == qb64
    assert noncer.qb64b == qb64b
    assert noncer.qb2 == qb2
    assert noncer.fullSize == 44
    assert not noncer.special
    assert noncer.nonce == qb64
    assert noncer.nonceb == qb64b


    """ Done Test """


def test_prefixer():
    """Test the support functionality for prefixer subclass of Matter"""

    assert asdict(PreDex) == \
    {
        'Ed25519N': 'B',
        'Ed25519': 'D',
        'Blake3_256': 'E',
        'Blake2b_256': 'F',
        'Blake2s_256': 'G',
        'SHA3_256': 'H',
        'SHA2_256': 'I',
        'Blake3_512': '0D',
        'Blake2b_512': '0E',
        'SHA3_512': '0F',
        'SHA2_512': '0G',
        'ECDSA_384r1N': '0P',
        'ECDSA_384r1': '0Q',
        'ECDSA_521r1N': '0R',
        'ECDSA_521r1': '0S',
        'ECDSA_256k1N': '1AAA',
        'ECDSA_256k1': '1AAB',
        'Ed448N': '1AAC',
        'Ed448': '1AAD',
        'ECDSA_256r1N': '1AAI',
        'ECDSA_256r1': '1AAJ',
        'MLDSA_87N': '1AAW',
        'MLDSA_87': '1AAX',
        'MLDSA_65N': '2AAD',
        'MLDSA_65': '2AAE',
        'MLDSA_44N': '3AAA',
        'MLDSA_44': '3AAB'
    }


    preN = 'BKxy2sgzfplyr-tgwIxS19f2OchFHtLwPWD3v4oYimBx'
    # 'BrHLayDN-mXKv62DAjFLX1_Y5yEUe0vA9YPe_ihiKYHE'
    pre = 'DKxy2sgzfplyr-tgwIxS19f2OchFHtLwPWD3v4oYimBx'
    #'DrHLayDN-mXKv62DAjFLX1_Y5yEUe0vA9YPe_ihiKYHE'

    # verkey,  sigkey = pysodium.crypto_sign_keypair()
    verkey = (b'\xacr\xda\xc83~\x99r\xaf\xeb`\xc0\x8cR\xd7\xd7\xf69\xc8E\x1e\xd2\xf0='
              b'`\xf7\xbf\x8a\x18\x8a`q')
    verfer = Verfer(raw=verkey)
    assert verfer.qb64 == 'BKxy2sgzfplyr-tgwIxS19f2OchFHtLwPWD3v4oYimBx'
    #'BrHLayDN-mXKv62DAjFLX1_Y5yEUe0vA9YPe_ihiKYHE'

    nxtkey = (b"\xa6_\x894J\xf25T\xc1\x83#\x06\x98L\xa6\xef\x1a\xb3h\xeaA:x'\xda\x04\x88\xb2"
              b'\xc4_\xf6\x00')
    nxtfer = Verfer(raw=nxtkey, code=MtrDex.Ed25519)
    assert nxtfer.qb64 == 'DKZfiTRK8jVUwYMjBphMpu8as2jqQTp4J9oEiLLEX_YA'
    #'Dpl-JNEryNVTBgyMGmEym7xqzaOpBOngn2gSIssRf9gA'

    with pytest.raises(EmptyMaterialError):
        prefixer = Prefixer()

    with pytest.raises(EmptyMaterialError):
        prefixer = Prefixer(raw=verkey, code=None)

    with pytest.raises(EmptyMaterialError):
        prefixer = Prefixer(raw=verkey, code='')

    #with pytest.raises(InvalidCodeError):
        #prefixer = Prefixer(raw=verkey, code=MtrDex.SHA2_256)

    # test creation given raw and code no derivation
    prefixer = Prefixer(raw=verkey, code=MtrDex.Ed25519N)  # default code is None
    assert prefixer.code == MtrDex.Ed25519N
    assert len(prefixer.raw) == Matter._rawSize(prefixer.code)
    assert len(prefixer.qb64) == Matter.Sizes[prefixer.code].fs


    prefixer = Prefixer(raw=verkey, code=MtrDex.Ed25519)  # defaults provide Ed25519N prefixer
    assert prefixer.code == MtrDex.Ed25519
    assert len(prefixer.raw) == Matter._rawSize(prefixer.code)
    assert len(prefixer.qb64) == Matter.Sizes[prefixer.code].fs



    verfer = Verfer(raw=verkey, code=MtrDex.Ed25519)
    prefixer = Prefixer(raw=verfer.raw, code=MtrDex.Ed25519N)
    assert prefixer.code == MtrDex.Ed25519N




    """ Done Test """


def test_saider():
    """
    Test Saider object
    """

    code = MtrDex.Blake3_256
    kind = Kinds.json
    label = Saids.dollar

    # Test with valid said qb64
    said0 = 'EBG9LuUbFzV4OV5cGS9IeQWzy9SuyVFyVrpRc4l1xzPA'
    saider = Saider(qb64=said0)  # raw and code from qb64
    assert saider.code == code == MtrDex.Blake3_256  # code from said
    assert saider.qb64 == said0

    ser0 = (b'{"$id": "", "$schema": '
            b'"http://json-schema.org/draft-07/schema#", "type": "object", "properties": {"a": {"type": "string"}, '
            b'"b": {"type": "number"}, "c": {"type": "string", "format": "date-time"}}}')

    sad0 = json.loads(ser0)

    saider, sad = Saider.saidify(sad=sad0, label=label)
    assert saider.qb64 == 'EMRvS7lGxc1eDleXBkvSHkFs8vUrslRcla6UXOJdcczw'
    said0 = 'EMRvS7lGxc1eDleXBkvSHkFs8vUrslRcla6UXOJdcczw'

    # Test with JSON Schema for SAD
    # serialized with valid said in $id field as JSON Schema
    ser0 = (b'{"$id": "EMRvS7lGxc1eDleXBkvSHkFs8vUrslRcla6UXOJdcczw", "$schema": '
            b'"http://json-schema.org/draft-07/schema#", "type": "object", "properties": {"a": {"type": "string"}, '
            b'"b": {"type": "number"}, "c": {"type": "string", "format": "date-time"}}}')

    sad0 = json.loads(ser0)
    assert saider.verify(sad0, prefixed=True, label=label)  # kind default

    # dict with empty said in $id field
    sad1 = {
        "$id": "",
        "$schema": "http://json-schema.org/draft-07/schema#",
    }
    sad1.update(dict(
        type="object",
        properties=dict(
            a=dict(type="string"),
            b=dict(type="number"),
            c=dict(
                type="string",
                format="date-time"
            )
        )
    )
    )
    assert saider.verify(sad1, prefixed=False, label=label)  # kind default
    assert not saider.verify(sad1, prefixed=True, label=label)  # kind default

    # Initialize from dict needs code
    saider = Saider(sad=sad1, code=code, label=label)  # kind default
    assert saider.code == code == MtrDex.Blake3_256
    assert saider.qb64 == said0
    assert saider.verify(sad1, prefixed=False, label=label)  # kind default
    assert not saider.verify(sad1, prefixed=True, label=label)  # kind default
    assert saider.verify(sad0, prefixed=True, label=label)  # kind default

    # make copy of sad1 and saidify the copy
    saider, sad = Saider.saidify(sad=dict(sad1), label=label)  # default code
    assert saider.code == code == MtrDex.Blake3_256
    assert saider.qb64 == said0
    assert sad != sad1
    assert not sad1[label]
    assert sad[label] == said0
    assert saider.verify(sad, prefixed=True, label=label)

    # Use different code not the default
    code = MtrDex.Blake2b_256

    said2 = 'FG1_1lgNJ69QPnJK-pD5s8cinFFYhnGN8nuyz8Mdrezg'
    saider = Saider(qb64=said2, label=label)
    assert saider.code == code == MtrDex.Blake2b_256
    assert saider.qb64 == said2

    ser2 = (b'{"$id":"FW1_1lgNJ69QPnJK-pD5s8cinFFYhnGN8nuyz8Mdrezg","$schema":"http://json'
            b'-schema.org/draft-07/schema#","type":"object","properties":{"a":{"type":"str'
            b'ing"},"b":{"type":"number"},"c":{"type":"string","format":"date-time"}}}')
    sad2 = json.loads(ser2)
    saider, sad = Saider.saidify(sad=sad2, code = MtrDex.Blake2b_256, label='$id')
    assert saider.qb64 == 'FFtf9ZYDSevUD5ySvqQ-bPHIpxRWIZxjfJ7ss_DHa3s4'
    said2 = 'FFtf9ZYDSevUD5ySvqQ-bPHIpxRWIZxjfJ7ss_DHa3s4'

    ser2 = (b'{"$id":"FFtf9ZYDSevUD5ySvqQ-bPHIpxRWIZxjfJ7ss_DHa3s4","$schema":"http://json'
            b'-schema.org/draft-07/schema#","type":"object","properties":{"a":{"type":"str'
            b'ing"},"b":{"type":"number"},"c":{"type":"string","format":"date-time"}}}')
    sad2 = json.loads(ser2)

    assert saider.verify(sad2, prefixed=True, label=label)  # kind default

    # Initialize from dict needs code
    saider = Saider(sad=sad1, code=code, label=label)
    assert saider.code == code == MtrDex.Blake2b_256
    assert saider.qb64 == said2
    assert saider.verify(sad1, prefixed=False, label=label)  # kind default
    assert not saider.verify(sad1, prefixed=True, label=label)  # kind default
    assert saider.verify(sad2, prefixed=True, label=label)  # kind default

    # Initialize from dict get code from label
    saider = Saider(sad=sad2, label=label)  # no code and label code not default
    assert saider.code == code == MtrDex.Blake2b_256  # not default
    assert saider.qb64 == said2
    assert saider.verify(sad1, prefixed=False, label=label)  # kind default
    assert not saider.verify(sad1, prefixed=True, label=label)  # kind default
    assert saider.verify(sad2, prefixed=True, label=label)  # kind default

    # saidify copy of sad1
    saider, sad = Saider.saidify(sad=dict(sad1), code=code, label=label)
    assert saider.code == code == MtrDex.Blake2b_256
    assert saider.qb64 == said2
    assert sad != sad1
    assert not sad1[label]
    assert sad[label] == said2
    assert saider.verify(sad, prefixed=True, label=label)
    assert saider.verify(sad1, prefixed=False, label=label)  # kind default
    assert not saider.verify(sad1, prefixed=True, label=label)  # kind default
    assert saider.verify(sad2, prefixed=True, label=label)  # kind default

    # test with default id field label Ids.d == 'd' and contains 'v' field
    label = Saids.d
    code = MtrDex.Blake3_256  # back to default code

    # Load from vaccuous dict
    label = Saids.d
    vs = versify(pvrsn=Vrsn_1_0, kind=kind, size=0)  # vaccuous size == 0
    assert vs == 'KERI10JSON000000_'
    sad4 = dict(
        v=vs,
        t="rep",
        d="",  # vacuous said
        dt="2020-08-22T17:50:12.988921+00:00",
        r="logs/processor",
        a=dict(
            d="EBabiu_JCkE0GbiglDXNB5C4NQq-hiGgxhHKXBxkiojg",
            i="EB0_D51cTh_q6uOQ-byFiv5oNXZ-cxdqCqBAa4JmBLtb",
            name="John Jones",
            role="Founder",
        ),
    )
    saider = Saider(sad=sad4)  # default version string code, kind, and label
    assert saider.code == code == MtrDex.Blake3_256
    assert saider.qb64 == 'ELzewBpZHSENRP-sL_G_2Ji4YDdNkns9AzFzufleJqdw'
    assert saider.verify(sad4, prefixed=False, versioned=False)  # kind and label default
    assert not saider.verify(sad4, prefixed=False)  # kind and label default
    assert not saider.verify(sad4, prefixed=True, versioned=False)  # kind and label default

    sad5 = dict(sad4)
    sad5[label] = saider.qb64  # assign said to label field
    assert saider.verify(sad5, prefixed=True, versioned=False)  # default kind label

    sad6 = dict(sad5)
    _, dsad = saider.derive(sad=sad4)
    sad6['v'] = dsad['v']
    assert saider.verify(sad6, prefixed=True)

    said3 = saider.qb64
    saider = Saider(qb64=said3)
    assert saider.code == code == MtrDex.Blake3_256
    assert saider.qb64 == said3

    ser5 = dumps(ked=sad5, kind=kind)

    assert ser5 == (b'{"v":"KERI10JSON000000_","t":"rep","d":"ELzewBpZHSENRP-sL_G_2Ji4YDdNkns9AzFz'
                    b'ufleJqdw","dt":"2020-08-22T17:50:12.988921+00:00","r":"logs/processor","a":{'
                    b'"d":"EBabiu_JCkE0GbiglDXNB5C4NQq-hiGgxhHKXBxkiojg","i":"EB0_D51cTh_q6uOQ-byF'
                    b'iv5oNXZ-cxdqCqBAa4JmBLtb","name":"John Jones","role":"Founder"}}')

    sad3 = loads(ser5)
    assert not saider.verify(sad3, prefixed=True)
    assert saider.verify(sad3, prefixed=True, versioned=False)  # default kind label

    # saidify copy of sad4
    assert not sad4[label]
    assert sad4['v'] == 'KERI10JSON000000_'
    saider, sad = Saider.saidify(sad=sad4)  # vaccuous size default code kind label
    assert saider.code == code == MtrDex.Blake3_256
    assert saider.qb64 == said3
    assert sad != sad4
    assert not sad4[label]
    assert sad[label] == said3

    assert saider.verify(sad, prefixed=True)  # default kind label
    assert not saider.verify(sad4, prefixed=True)  # kind and label default
    assert not saider.verify(sad4, prefixed=False)  # kind and label default
    assert saider.verify(sad4, prefixed=False, versioned=False)  # kind and label default
    assert saider.verify(sad3, prefixed=True, versioned=False)  # default kind label

    # verify code  not default
    saider = Saider(sad=sad3, code=MtrDex.Blake2b_256)  # default label
    assert saider.code == MtrDex.Blake2b_256 != code
    assert saider.qb64 != said3
    assert saider.verify(sad3, prefixed=False, versioned=False)
    assert not saider.verify(sad3, prefixed=True)
    saider, sad7 = Saider.saidify(sad=sad3, code=MtrDex.Blake2b_256)
    assert saider.qb64 != said3
    assert saider.verify(sad7, prefixed=True)

    assert saider.verify(sad4, prefixed=False, versioned=False)  # kind and label default
    assert not saider.verify(sad4, prefixed=True)  # kind and label default
    saider, sad8 = Saider.saidify(sad=sad4, code=MtrDex.Blake2b_256)
    assert saider.qb64 != said3
    assert saider.verify(sad8, prefixed=True)

    # verify gets kind from version string if provided when loading from dict
    vs = versify(pvrsn=Vrsn_1_0, kind=Kinds.mgpk, size=0)  # vaccuous size == 0
    assert vs == 'KERI10MGPK000000_'
    sad9 = dict(sad4)
    sad9['v'] = vs
    saider = Saider(sad=sad9)  # default code and label not default kind
    assert saider.code == code == MtrDex.Blake3_256
    said9 = saider.qb64
    assert said9 == 'EJyT3AEkPq3clvvZ2IZN_cU0kcbcDiAnNRULl_tTWzJo' != said3
    assert saider.verify(sad9, prefixed=False, versioned=False)
    assert not saider.verify(sad9, prefixed=True)
    assert not saider.verify(sad3, prefixed=False)
    assert not saider.verify(sad3, prefixed=True)
    saider, sad10 = Saider.saidify(sad=sad9)
    assert saider.qb64 == said9
    assert saider.verify(sad10, prefixed=True)

    # ignore some fields from SAID calculation
    sad = dict(
        d="",
        first="John",
        last="Doe",
        read=False
    )

    saider1 = Saider(sad=sad, ignore=["read"])
    assert saider1.qb64 == 'EBam6rzvfq0yF6eI7Czrg3dUVhqg2cwNkSoJvyHWPj3p'

    saider2, sad2 = Saider.saidify(sad=sad, ignore=["read"])
    assert saider2.qb64 == saider1.qb64
    assert sad2["d"] == saider2.qb64 == saider1.qb64
    assert sad2["read"] is False

    assert saider1.verify(sad=sad2, prefixed=True, ignore=["read"]) is True

    # Change the 'read' field that is ignored and make sure it still verifies
    sad2["read"] = True
    assert saider1.verify(sad=sad2, prefixed=True, ignore=["read"]) is True

    saider3 = Saider(sad=sad2, ignore=["read"])
    assert saider3.qb64 == saider2.qb64
    assert sad2["read"] is True

    """Done Test"""


def test_tholder():
    """
    Test Tholder signing threshold satisfier class
    """

    with pytest.raises(EmptyMaterialError):
        tholder = Tholder()

    limen = b'MAAL'

    tholder = Tholder(sith="b")
    assert not tholder.weighted
    assert tholder.size == tholder.thold
    assert tholder.thold == 11
    assert tholder.limen == limen
    assert tholder.sith == "b"
    assert tholder.json == '"b"'
    assert tholder.num == 11
    assert not tholder.satisfy(indices=[0, 1, 2])
    assert tholder.satisfy(indices=list(range(tholder.thold)))

    tholder = Tholder(sith=11)
    assert not tholder.weighted
    assert tholder.size == tholder.thold
    assert tholder.thold == 11
    assert tholder.limen == limen
    assert tholder.sith == "b"
    assert tholder.json == '"b"'
    assert tholder.num == 11
    assert not tholder.satisfy(indices=[0, 1, 2])
    assert tholder.satisfy(indices=list(range(tholder.thold)))

    tholder = Tholder(limen=limen)
    assert not tholder.weighted
    assert tholder.size == tholder.thold
    assert tholder.thold == 11
    assert tholder.limen == limen
    assert tholder.sith == "b"
    assert tholder.json == '"b"'
    assert tholder.num == 11
    assert not tholder.satisfy(indices=[0, 1, 2])
    assert tholder.satisfy(indices=list(range(tholder.thold)))

    tholder = Tholder(thold=11)
    assert not tholder.weighted
    assert tholder.size == tholder.thold
    assert tholder.thold == 11
    assert tholder.limen == limen
    assert tholder.sith == "b"
    assert tholder.json == '"b"'
    assert tholder.num == 11
    assert not tholder.satisfy(indices=[0, 1, 2])
    assert tholder.satisfy(indices=list(range(tholder.thold)))

    tholder = Tholder(sith=f'{15:x}')
    assert not tholder.weighted
    assert tholder.size == tholder.thold
    assert tholder.thold == 15
    assert tholder.limen == b'MAAP'
    assert tholder.sith == "f"
    assert tholder.json == '"f"'
    assert tholder.num == 15
    assert not tholder.satisfy(indices=[0, 1, 2])
    assert tholder.satisfy(indices=list(range(tholder.thold)))

    tholder = Tholder(sith=2)
    assert not tholder.weighted
    assert tholder.size == tholder.thold
    assert tholder.thold == 2
    assert tholder.limen == b'MAAC'  # b'MAAI'
    assert tholder.sith == "2"
    assert tholder.json == '"2"'
    assert tholder.num == 2
    assert tholder.satisfy(indices=[0, 1, 2])
    assert tholder.satisfy(indices=list(range(tholder.thold)))


    tholder = Tholder(sith=1)
    assert not tholder.weighted
    assert tholder.size == tholder.thold
    assert tholder.thold == 1
    assert tholder.limen == b'MAAB'  # b'MAAE'
    assert tholder.sith == "1"
    assert tholder.json == '"1"'
    assert tholder.num == 1
    assert tholder.satisfy(indices=[0])
    assert tholder.satisfy(indices=list(range(tholder.thold)))


    with pytest.raises(ValidationError):  # not 0 <= w <= 1
        tholder = Tholder(sith=-1)

    tholder = Tholder(sith=2)  # single weight not weighted
    assert not tholder.weighted
    assert  tholder.thold == 2

    with pytest.raises(ValidationError):  # json with int not str for given weight
        tholder = Tholder(sith='[1]')

    with pytest.raises(ValidationError):  # json with int not str for given weight
        tholder = Tholder(sith='[2]')

    with pytest.raises(ValidationError):  # json but not 0 <= w <= 1 for a given weight
        tholder = Tholder(sith='["2"]')

    with pytest.raises(ValidationError):  # json but given weight evals to float
        tholder = Tholder(sith='["0.5", "0.5"]')

    with pytest.raises(ValidationError):  # non int for unweighted
        tholder = Tholder(sith="1.0")

    with pytest.raises(ValidationError):  # non int for unweighted
        tholder = Tholder(sith="0.5")

    with pytest.raises(ValidationError):  # ratio of floats
        tholder = Tholder(sith="1.0/2.0")

    with pytest.raises(ValidationError):
        tholder = Tholder(sith=[])

    with pytest.raises(ValidationError):
        tholder = Tholder(sith=["1/3", "1/2", []])

    with pytest.raises(ValidationError):
        tholder = Tholder(sith=["1/3", "1/2"])

    with pytest.raises(ValidationError):
        tholder = Tholder(sith=[[], []])

    with pytest.raises(ValidationError):
        tholder = Tholder(sith=[["1/3", "1/2"], ["1"]])

    with pytest.raises(ValidationError):
        tholder = Tholder(sith=[["1/3", "1/2"], []])

    with pytest.raises(ValidationError) as ex:
        tholder = Tholder(sith=[["1/2", "1/2"], [[], "1"]])

    with pytest.raises(ValidationError) as ex:
        tholder = Tholder(sith=[["1/2", "1/2", "3/2"]])

    with pytest.raises(ValidationError) as ex:
        tholder = Tholder(sith=["1/2", "1/2", "3/2"])

    with pytest.raises(ValidationError) as ex:
        tholder = Tholder(sith=[["1/2", "1/2", "2/1"]])

    with pytest.raises(ValidationError) as ex:
        tholder = Tholder(sith=["1/2", "1/2", "2/1"])

    with pytest.raises(ValidationError) as ex:
        tholder = Tholder(sith=["1/2", "1/2", "2"])

    with pytest.raises(ValidationError) as ex:
        tholder = Tholder(sith=[["1/2", "1/2", "2"]])

    with pytest.raises(ValidationError) as ex:
        tholder = Tholder(sith=[["1/2", "1/2"], "1"])

    with pytest.raises(ValidationError) as ex:
        tholder = Tholder(sith=[["1/2", "1/2"], 1])

    with pytest.raises(ValidationError) as ex:
        tholder = Tholder(sith=[["1/2", "1/2"], "1.0"])

    with pytest.raises(ValidationError) as ex:
        tholder = Tholder(sith=["1/2", "1/2", []])

    with pytest.raises(ValidationError) as ex:
        tholder = Tholder(sith=["1/2", 0.5])

    tholder = Tholder(sith=["1/2", "1/2", "1/4", "1/4", "1/4"])
    assert tholder.weighted
    assert tholder.size == 5
    assert tholder.thold == [[Fraction(1, 2),
                              Fraction(1, 2),
                              Fraction(1, 4),
                              Fraction(1, 4),
                              Fraction(1, 4)]]
    assert tholder.limen == b'4AAFA1s2c1s2c1s4c1s4c1s4'
    assert tholder.sith == ["1/2", "1/2", "1/4", "1/4", "1/4"]
    assert tholder.json == '["1/2", "1/2", "1/4", "1/4", "1/4"]'
    assert tholder.num == None
    assert tholder.satisfy(indices=[0, 2, 4])
    assert tholder.satisfy(indices=[0, 1])
    assert tholder.satisfy(indices=[1, 3, 4])
    assert tholder.satisfy(indices=[0, 1, 2, 3, 4])
    assert tholder.satisfy(indices=[3, 2, 0])
    assert tholder.satisfy(indices=[0, 0, 1, 2, 1])
    assert not tholder.satisfy(indices=[0, 2])
    assert not tholder.satisfy(indices=[2, 3, 4])

    tholder = Tholder(sith=["1/2", "1/2", "1/4", "1/4", "1/4", "0"])
    assert tholder.weighted
    assert tholder.size == 6
    assert tholder.thold == [[Fraction(1, 2),
                              Fraction(1, 2),
                              Fraction(1, 4),
                              Fraction(1, 4),
                              Fraction(1, 4),
                              Fraction(0, 1)]]
    assert tholder.limen == b'6AAGAAA1s2c1s2c1s4c1s4c1s4c0'
    assert tholder.sith == ["1/2", "1/2", "1/4", "1/4", "1/4", "0"]
    assert tholder.json == '["1/2", "1/2", "1/4", "1/4", "1/4", "0"]'
    assert tholder.num == None
    assert tholder.satisfy(indices=[0, 2, 4])
    assert tholder.satisfy(indices=[0, 1])
    assert tholder.satisfy(indices=[1, 3, 4])
    assert tholder.satisfy(indices=[0, 1, 2, 3, 4])
    assert tholder.satisfy(indices=[3, 2, 0])
    assert tholder.satisfy(indices=[0, 0, 1, 2, 1])
    assert not tholder.satisfy(indices=[0, 2, 5])
    assert not tholder.satisfy(indices=[2, 3, 4, 5])

    tholder = Tholder(sith=[["1/2", "1/2", "1/4", "1/4", "1/4"]])
    assert tholder.weighted
    assert tholder.size == 5
    assert tholder.thold == [[Fraction(1, 2),
                              Fraction(1, 2),
                              Fraction(1, 4),
                              Fraction(1, 4),
                              Fraction(1, 4)]]
    assert tholder.limen == b'4AAFA1s2c1s2c1s4c1s4c1s4'
    assert tholder.sith == ["1/2", "1/2", "1/4", "1/4", "1/4"]
    assert tholder.json == '["1/2", "1/2", "1/4", "1/4", "1/4"]'
    assert tholder.num == None
    assert tholder.satisfy(indices=[1, 2, 3])
    assert tholder.satisfy(indices=[0, 1, 2])
    assert tholder.satisfy(indices=[1, 3, 4])
    assert tholder.satisfy(indices=[0, 1, 2, 3, 4])
    assert tholder.satisfy(indices=[3, 2, 0])
    assert tholder.satisfy(indices=[0, 0, 1, 2, 1, 4, 4])
    assert not tholder.satisfy(indices=[0, 2])
    assert not tholder.satisfy(indices=[2, 3, 4])

    tholder = Tholder(sith=[["1/2", "1/2", "1/4", "1/4", "1/4"], ["1/1", "1"]])
    assert tholder.weighted
    assert tholder.size == 7
    assert tholder.thold == [[Fraction(1, 2),
                              Fraction(1, 2),
                              Fraction(1, 4),
                              Fraction(1, 4),
                              Fraction(1, 4)],
                             [Fraction(1, 1), Fraction(1, 1)]]
    assert tholder.limen == b'4AAGA1s2c1s2c1s4c1s4c1s4a1c1'
    assert tholder.sith == [["1/2", "1/2", "1/4", "1/4", "1/4"], ["1", "1"]]
    assert tholder.json == '[["1/2", "1/2", "1/4", "1/4", "1/4"], ["1", "1"]]'
    assert tholder.num == None
    assert tholder.satisfy(indices=[1, 2, 3, 5])
    assert tholder.satisfy(indices=[0, 1, 6])
    assert not tholder.satisfy(indices=[0, 1])
    assert not tholder.satisfy(indices=[5, 6])
    assert not tholder.satisfy(indices=[2, 3, 4])
    assert not tholder.satisfy(indices=[])

    # test json sith is string json expression
    tholder = Tholder(sith='[["1/2", "1/2", "1/4", "1/4", "1/4"], ["1/1", "1"]]')
    assert tholder.weighted
    assert tholder.size == 7
    assert tholder.thold == [[Fraction(1, 2),
                              Fraction(1, 2),
                              Fraction(1, 4),
                              Fraction(1, 4),
                              Fraction(1, 4)],
                             [Fraction(1, 1), Fraction(1, 1)]]
    assert tholder.limen == b'4AAGA1s2c1s2c1s4c1s4c1s4a1c1'
    assert tholder.sith == [["1/2", "1/2", "1/4", "1/4", "1/4"], ["1", "1"]]
    assert tholder.json == '[["1/2", "1/2", "1/4", "1/4", "1/4"], ["1", "1"]]'
    assert tholder.num == None
    assert tholder.satisfy(indices=[1, 2, 3, 5])
    assert tholder.satisfy(indices=[0, 1, 6])
    assert not tholder.satisfy(indices=[0, 1])
    assert not tholder.satisfy(indices=[5, 6])
    assert not tholder.satisfy(indices=[2, 3, 4])
    assert not tholder.satisfy(indices=[])

    # test json sith is string json expression
    tholder = Tholder(sith='[["1/2", "1/2", "1/4", "1/4", "1/4"]]')
    assert tholder.weighted
    assert tholder.size == 5
    assert tholder.thold == [[Fraction(1, 2),
                              Fraction(1, 2),
                              Fraction(1, 4),
                              Fraction(1, 4),
                              Fraction(1, 4)]]
    assert tholder.limen == b'4AAFA1s2c1s2c1s4c1s4c1s4'
    assert tholder.sith == ["1/2", "1/2", "1/4", "1/4", "1/4"]
    assert tholder.json == '["1/2", "1/2", "1/4", "1/4", "1/4"]'
    assert tholder.num == None
    assert tholder.satisfy(indices=[1, 2, 3])
    assert tholder.satisfy(indices=[0, 1, 2])
    assert tholder.satisfy(indices=[1, 3, 4])
    assert tholder.satisfy(indices=[0, 1, 2, 3, 4])
    assert tholder.satisfy(indices=[3, 2, 0])
    assert tholder.satisfy(indices=[0, 0, 1, 2, 1, 4, 4])
    assert not tholder.satisfy(indices=[0, 2])
    assert not tholder.satisfy(indices=[2, 3, 4])

    # test json sith is string json expression
    tholder = Tholder(sith='["1/2", "1/2", "1/4", "1/4", "1/4", "0"]')
    assert tholder.weighted
    assert tholder.size == 6
    assert tholder.thold == [[Fraction(1, 2),
                              Fraction(1, 2),
                              Fraction(1, 4),
                              Fraction(1, 4),
                              Fraction(1, 4),
                              Fraction(0, 1)]]
    assert tholder.limen == b'6AAGAAA1s2c1s2c1s4c1s4c1s4c0'
    assert tholder.sith == ["1/2", "1/2", "1/4", "1/4", "1/4", "0"]
    assert tholder.json == '["1/2", "1/2", "1/4", "1/4", "1/4", "0"]'
    assert tholder.num == None
    assert tholder.satisfy(indices=[0, 2, 4])
    assert tholder.satisfy(indices=[0, 1])
    assert tholder.satisfy(indices=[1, 3, 4])
    assert tholder.satisfy(indices=[0, 1, 2, 3, 4])
    assert tholder.satisfy(indices=[3, 2, 0])
    assert tholder.satisfy(indices=[0, 0, 1, 2, 1])
    assert not tholder.satisfy(indices=[0, 2, 5])
    assert not tholder.satisfy(indices=[2, 3, 4, 5])

    # bexter
    tholder = Tholder(limen=b'4AAGA1s2c1s2c1s4c1s4c1s4a1c1')
    assert tholder.weighted
    assert tholder.size == 7
    assert tholder.thold == [[Fraction(1, 2),
                              Fraction(1, 2),
                              Fraction(1, 4),
                              Fraction(1, 4),
                              Fraction(1, 4)],
                             [Fraction(1, 1), Fraction(1, 1)]]
    assert tholder.limen == b'4AAGA1s2c1s2c1s4c1s4c1s4a1c1'
    assert tholder.sith == [["1/2", "1/2", "1/4", "1/4", "1/4"], ["1", "1"]]
    assert tholder.json == '[["1/2", "1/2", "1/4", "1/4", "1/4"], ["1", "1"]]'
    assert tholder.num == None
    assert tholder.satisfy(indices=[1, 2, 3, 5])
    assert tholder.satisfy(indices=[0, 1, 6])
    assert not tholder.satisfy(indices=[0, 1])
    assert not tholder.satisfy(indices=[5, 6])
    assert not tholder.satisfy(indices=[2, 3, 4])
    assert not tholder.satisfy(indices=[])

    tholder = Tholder(thold=[[Fraction(1, 2),
                              Fraction(1, 2),
                              Fraction(1, 4),
                              Fraction(1, 4),
                              Fraction(1, 4)],
                             [Fraction(1, 1), Fraction(1, 1)]])
    assert tholder.weighted
    assert tholder.size == 7
    assert tholder.thold == [[Fraction(1, 2),
                              Fraction(1, 2),
                              Fraction(1, 4),
                              Fraction(1, 4),
                              Fraction(1, 4)],
                             [Fraction(1, 1), Fraction(1, 1)]]
    assert tholder.limen == b'4AAGA1s2c1s2c1s4c1s4c1s4a1c1'
    assert tholder.sith == [["1/2", "1/2", "1/4", "1/4", "1/4"], ["1", "1"]]
    assert tholder.json == '[["1/2", "1/2", "1/4", "1/4", "1/4"], ["1", "1"]]'
    assert tholder.num == None
    assert tholder.satisfy(indices=[1, 2, 3, 5])
    assert tholder.satisfy(indices=[0, 1, 6])
    assert not tholder.satisfy(indices=[0, 1])
    assert not tholder.satisfy(indices=[5, 6])
    assert not tholder.satisfy(indices=[2, 3, 4])
    assert not tholder.satisfy(indices=[])

    # test new nested weighted with Mapping dict with one clause
    # 1s3k1s2v1s2v1s2c1s3c1s2c1s2k1v1
    tholder = Tholder(sith='[{"1/3":["1/2", "1/2", "1/2"]}, "1/3", "1/2", {"1/2": ["1", "1"]}]')
    assert tholder.weighted
    assert tholder.size == 7
    assert tholder.thold == [[(Fraction(1, 3),
                                  [Fraction(1, 2),
                                   Fraction(1, 2),
                                   Fraction(1, 2)]),
                              Fraction(1, 3),
                              Fraction(1, 2),
                              (Fraction(1, 2),
                                   [1, 1])]]
    assert tholder.limen ==b'4AAIA1s3k1s2v1s2v1s2c1s3c1s2c1s2k1v1'
    assert tholder.sith ==[{'1/3': ['1/2', '1/2', '1/2']}, '1/3', '1/2', {'1/2': ['1', '1']}]
    assert tholder.json == '[{"1/3": ["1/2", "1/2", "1/2"]}, "1/3", "1/2", {"1/2": ["1", "1"]}]'
    assert tholder.num == None
    assert tholder.satisfy(indices=[0, 2, 3, 6])
    assert tholder.satisfy(indices=[3, 4, 5])
    assert tholder.satisfy(indices=[1, 2, 3, 4])
    assert tholder.satisfy(indices=[4, 6])
    assert tholder.satisfy(indices=[4, 2, 0, 3])
    assert tholder.satisfy(indices=[0, 0, 1, 2, 1, 5, 6, 3])
    assert not tholder.satisfy(indices=[0, 2, 5])
    assert not tholder.satisfy(indices=[2, 3, 4])

    tholder = Tholder(limen=b'4AAIA1s3k1s2v1s2v1s2c1s3c1s2c1s2k1v1')
    assert tholder.weighted
    assert tholder.size == 7
    assert tholder.thold == [[(Fraction(1, 3),
                                  [Fraction(1, 2),
                                   Fraction(1, 2),
                                   Fraction(1, 2)]),
                              Fraction(1, 3),
                              Fraction(1, 2),
                              (Fraction(1, 2),
                                   [1, 1])]]
    assert tholder.limen ==b'4AAIA1s3k1s2v1s2v1s2c1s3c1s2c1s2k1v1'
    assert tholder.sith ==[{'1/3': ['1/2', '1/2', '1/2']}, '1/3', '1/2', {'1/2': ['1', '1']}]
    assert tholder.json == '[{"1/3": ["1/2", "1/2", "1/2"]}, "1/3", "1/2", {"1/2": ["1", "1"]}]'
    assert tholder.num == None

    tholder = Tholder(thold=[[(Fraction(1, 3),
                                  [Fraction(1, 2),
                                   Fraction(1, 2),
                                   Fraction(1, 2)]),
                              Fraction(1, 3),
                              Fraction(1, 2),
                              (Fraction(1, 2),
                                   [1, 1])]])
    assert tholder.weighted
    assert tholder.size == 7
    assert tholder.thold == [[(Fraction(1, 3),
                                  [Fraction(1, 2),
                                   Fraction(1, 2),
                                   Fraction(1, 2)]),
                              Fraction(1, 3),
                              Fraction(1, 2),
                              (Fraction(1, 2),
                                   [1, 1])]]
    assert tholder.limen ==b'4AAIA1s3k1s2v1s2v1s2c1s3c1s2c1s2k1v1'
    assert tholder.sith ==[{'1/3': ['1/2', '1/2', '1/2']}, '1/3', '1/2', {'1/2': ['1', '1']}]
    assert tholder.json == '[{"1/3": ["1/2", "1/2", "1/2"]}, "1/3", "1/2", {"1/2": ["1", "1"]}]'
    assert tholder.num == None

    with pytest.raises(ValidationError):
        tholder = Tholder(sith=[{"1/3":["1/3", "1/3", "1/4"]}, "1/3", "1/2", {"1/2": ["1", "1"]}])

    with pytest.raises(ValidationError):
        tholder = Tholder(sith=[{"1/3":["1/2", "1/2", "1/2"]}, "1/3", "1/2", {"1/2": ["2/3", "1/4"]}])

    with pytest.raises(ValidationError):
        tholder = Tholder(sith=[{"1/5":["1/2", "1/2", "1/2"]}, "1/4", "1/5", {"1/5": ["1", "1"]}])

    # test new nested weighted with Mapping dict with two clauses

    tholder = Tholder(sith='[[{"1/3":["1/2", "1/2", "1/2"]}, "1/2", {"1/2": ["1", "1"]}], ["1/2", {"1/2": ["1", "1"]}]]')
    assert tholder.weighted
    assert tholder.size == 9
    assert tholder.thold == [[(Fraction(1, 3),
                               [Fraction(1, 2), Fraction(1, 2), Fraction(1, 2)]),
                              Fraction(1, 2),
                              (Fraction(1, 2), [1, 1])],
                             [Fraction(1, 2), (Fraction(1, 2), [1, 1])]]
    assert tholder.limen == b'4AAKA1s3k1s2v1s2v1s2c1s2c1s2k1v1a1s2c1s2k1v1'
    assert tholder.sith == [[{'1/3': ['1/2', '1/2', '1/2']}, '1/2', {'1/2': ['1', '1']}],
                            ['1/2', {'1/2': ['1', '1']}]]

    assert tholder.json == ('[[{"1/3": ["1/2", "1/2", "1/2"]}, "1/2", {"1/2": ["1", "1"]}], '
                            '["1/2", ''{"1/2": ["1", "1"]}]]')
    assert tholder.num == None
    assert tholder.satisfy(indices=[0, 2, 3, 5, 6, 7])
    assert tholder.satisfy(indices=[3, 4, 5, 6, 8])
    assert tholder.satisfy(indices=[1, 2, 3, 4, 6, 7])
    assert tholder.satisfy(indices=[4, 2, 0, 3, 8, 6])
    assert tholder.satisfy(indices=[0, 0, 1, 2, 1, 8, 3, 5, 6, 3])
    assert not tholder.satisfy(indices=[0, 2, 5])
    assert not tholder.satisfy(indices=[6, 7, 8])

    tholder = Tholder(limen=b'4AAKA1s3k1s2v1s2v1s2c1s2c1s2k1v1a1s2c1s2k1v1')
    assert tholder.weighted
    assert tholder.size == 9
    assert tholder.thold == [[(Fraction(1, 3),
                               [Fraction(1, 2), Fraction(1, 2), Fraction(1, 2)]),
                              Fraction(1, 2),
                              (Fraction(1, 2), [1, 1])],
                             [Fraction(1, 2), (Fraction(1, 2), [1, 1])]]
    assert tholder.limen == b'4AAKA1s3k1s2v1s2v1s2c1s2c1s2k1v1a1s2c1s2k1v1'
    assert tholder.sith == [[{'1/3': ['1/2', '1/2', '1/2']}, '1/2', {'1/2': ['1', '1']}],
                            ['1/2', {'1/2': ['1', '1']}]]

    assert tholder.json == ('[[{"1/3": ["1/2", "1/2", "1/2"]}, "1/2", {"1/2": ["1", "1"]}], '
                            '["1/2", ''{"1/2": ["1", "1"]}]]')
    assert tholder.num == None

    tholder = Tholder(thold=[[(Fraction(1, 3),
                               [Fraction(1, 2), Fraction(1, 2), Fraction(1, 2)]),
                              Fraction(1, 2),
                              (Fraction(1, 2), [1, 1])],
                             [Fraction(1, 2), (Fraction(1, 2), [1, 1])]])
    assert tholder.weighted
    assert tholder.size == 9
    assert tholder.thold == [[(Fraction(1, 3),
                               [Fraction(1, 2), Fraction(1, 2), Fraction(1, 2)]),
                              Fraction(1, 2),
                              (Fraction(1, 2), [1, 1])],
                             [Fraction(1, 2), (Fraction(1, 2), [1, 1])]]
    assert tholder.limen == b'4AAKA1s3k1s2v1s2v1s2c1s2c1s2k1v1a1s2c1s2k1v1'
    assert tholder.sith == [[{'1/3': ['1/2', '1/2', '1/2']}, '1/2', {'1/2': ['1', '1']}],
                            ['1/2', {'1/2': ['1', '1']}]]

    assert tholder.json == ('[[{"1/3": ["1/2", "1/2", "1/2"]}, "1/2", {"1/2": ["1", "1"]}], '
                            '["1/2", ''{"1/2": ["1", "1"]}]]')
    assert tholder.num == None

    with pytest.raises(ValidationError):
        tholder = Tholder(sith=[[{"1/3":["1/2", "1/2", "1/2"]}, "1/2", {"1/2": ["1", "1"]}], ["1/2", {"1/3": ["1", "1"]}]])

    with pytest.raises(ValidationError):
        tholder = Tholder(sith=[[{"1/3":["1/3", "1/4", "1/3"]}, "1/2", {"1/2": ["1", "1"]}], ["1/2", {"1/2": ["1/2", "1/2"]}]])


    """ Done Test """


def test_dicter():
    """Test Dicter base class"""
    from keri.core import Dicter

    # Test raises on empty init
    with pytest.raises(ValueError):
        d = Dicter()

    # Test init from pad dict with label present
    pad = {"i": "test_rid", "name": "Alice"}
    d = Dicter(pad=pad)
    assert d.pad == pad
    assert d.rid == "test_rid"
    assert d.raw == json.dumps(pad).encode("utf-8")

    # Test init from pad dict without label — auto-generates rid
    pad_no_id = {"name": "Bob"}
    d2 = Dicter(pad=pad_no_id)
    assert "i" in d2.pad
    assert d2.rid != "" and d2.rid is not None
    assert isinstance(d2.rid, str)
    assert d2.raw == json.dumps(d2.pad).encode("utf-8")

    # Test init from pad dict with empty label — auto-generates rid
    pad_empty_id = {"i": "", "name": "Carol"}
    d3 = Dicter(pad=pad_empty_id)
    assert d3.rid != ""
    assert d3.pad["i"] == d3.rid

    # Test init from raw bytes
    raw = json.dumps({"i": "raw_rid", "value": 42}).encode("utf-8")
    d4 = Dicter(raw=raw)
    assert d4.raw == raw
    assert d4.rid == "raw_rid"
    assert d4.pad == {"i": "raw_rid", "value": 42}

    # Test init from raw bytes without label — auto-generates rid
    raw_no_id = json.dumps({"value": 99}).encode("utf-8")
    d5 = Dicter(raw=raw_no_id)
    assert "i" in d5.pad
    assert d5.rid != ""
    assert d5.raw == raw_no_id  # raw setter stores original raw directly
    # Note: rid is injected into pad but raw is NOT re-serialized — verify pad reflects it
    assert d5.pad["i"] == d5.rid

    # Test init from raw bytes with empty label — auto-generates rid
    raw_empty_id = json.dumps({"i": "", "value": 7}).encode("utf-8")
    d6 = Dicter(raw=raw_empty_id)
    assert d6.rid != ""
    assert d6.pad["i"] == d6.rid

    # Test init from dicter (clone)
    d7 = Dicter(dicter=d4)
    assert d7.raw == d4.raw
    assert d7.pad == d4.pad
    assert d7.rid == d4.rid

    # Test raw setter round-trip
    new_raw = json.dumps({"i": "new_rid", "foo": "bar"}).encode("utf-8")
    d4.raw = new_raw
    assert d4.rid == "new_rid"
    assert d4.pad["foo"] == "bar"

    # Test pad setter round-trip
    new_pad = {"i": "another_rid", "baz": True}
    d4.pad = new_pad
    assert d4.rid == "another_rid"
    assert d4.raw == json.dumps(new_pad).encode("utf-8")

    # Test pretty output is valid JSON substring
    d8 = Dicter(pad={"i": "pretty_rid", "x": 1})
    pretty = d8.pretty()
    assert isinstance(pretty, str)
    parsed = json.loads(pretty)
    assert parsed["i"] == "pretty_rid"

    # Test pretty size truncation
    d9 = Dicter(pad={"i": "rid", "data": "a" * 2000})
    truncated = d9.pretty(size=50)
    assert len(truncated) <= 50

    # Test pretty size=None returns full output
    full = d9.pretty(size=None)
    assert len(full) > 50

    # Test custom label
    pad_custom = {"id": "custom_rid", "val": "x"}
    d10 = Dicter(pad=pad_custom, label="id")
    assert d10.rid == "custom_rid"
    assert d10.pad["id"] == "custom_rid"

    # Test custom label auto-generates when missing
    pad_custom_missing = {"val": "x"}
    d11 = Dicter(pad=pad_custom_missing, label="id")
    assert "id" in d11.pad
    assert d11.rid == d11.pad["id"]

    # Test rid is immutable via property (no setter)
    with pytest.raises(AttributeError):
        d10.rid = "tampered"

    """ Done Test """


if __name__ == "__main__":
    test_icemapdom()
    test_mapcodex()
    test_matter_class()
    test_matter()
    test_matter_special()
    test_tagger()
    test_ilker()
    test_traitor()
    test_truther()
    test_verser()
    test_diger()
    test_noncer()
    test_prefixer()
    test_texter()
    test_bexter()
    test_pather()
    test_labeler()
    test_seqner()
    test_number()
    test_decimer()
    test_dater()
    test_tholder()
    test_dicter()
