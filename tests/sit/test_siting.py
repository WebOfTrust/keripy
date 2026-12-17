# -*- encoding: utf-8 -*-
"""
tests.sit.test_siting module

"""
import os
import random
import math
from collections import deque

import pytest
from keri import Versionage
from keri.core import (Number, DigDex, Diger, NonceDex, Noncer, Tagger, Structor,
                       Truther, Tabage, Tabs, Nodage,  Leafage, HierLeafage,
                       Proofage, Treeage, FullNode, FullLeaf, HierFullLeaf,
                       PartNode, PartLeaf, HierPartLeaf, Infoage)
from keri.sit import (Version, MaxSpan, MaxSpanBytes, Partage, Siter, Store)


from keri.db import (StructSuber, TabStructSuber, openLMDB, LMDBer)

Emptier = Noncer(nonce="")  # empty string


def test_siting_siter_class():
    """Test of siting module and siter class methods"""

    assert Version == Versionage(0, 0)
    assert MaxSpan == 256
    assert MaxSpanBytes == 32
    assert MaxSpan == 2 ** 3 * MaxSpanBytes

    assert isinstance(Tabs, Tabage)

    assert Siter.Code == DigDex.Blake3_256
    assert Siter.Dummy == '#'
    assert Diger._rawSize(Siter.Code) == MaxSpanBytes


    # test saidify
    # tree wide
    # noncer = Noncer(nonce=None)  # creates random 16 bytes for nonce
    tuid = '0AAKbe-QRrZVxTMgs7gVAfp1'
    tuider = Noncer(nonce=tuid)
    assert tuider.nonce == tuid

    # test node saidify
    # node type specific
    nither = Tagger(tag=Tabs.node, strict=False)
    assert nither.tag == Tabs.node
    assert nither.qb64 == 'Xnod'

    # per node
    nepther = Number(num=0)  # root
    assert nepther.qb64 == 'MAAA'
    nimber = Diger(num=0, code=Siter.Code)
    assert nimber.qb64 == 'EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'

    # create FullNode and saidify with matter primitive instances
    saidage = FullNode(tab=nither,
                          tuid=tuider,
                          said=Emptier, # placeholder
                          span=nepther,
                          limb=nimber,
                          left=Emptier,
                          right=Emptier)

    assert saidage._asdict() == \
    {
        'tab': nither,
        'tuid': tuider,
        'said': Emptier,
        'span': nepther,
        'limb': nimber,
        'left': Emptier,
        'right': Emptier,
     }

    # replace saidage with SAIDed copy
    saidage = Siter.saidify(full=saidage)
    assert saidage.said.qb64 == 'EEg3acFSwntGOgT81WZPlcqup7ix1w9GTqDnVsXK3Mgr'
    dqb64 = {l: v.qb64 for l, v in saidage._asdict().items()}
    assert dqb64 == \
    {
        'tab': 'Xnod',
        'tuid': '0AAKbe-QRrZVxTMgs7gVAfp1',
        'said': 'EEg3acFSwntGOgT81WZPlcqup7ix1w9GTqDnVsXK3Mgr',
        'span': 'MAAA',
        'limb': 'EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'left': '1AAP',
        'right': '1AAP'
    }

    # create nodage with qb2 values
    nodage = Nodage(span=saidage.span.qb2,
                    limb=saidage.limb.qb2,
                    left=saidage.left.qb2,
                    right=saidage.right.qb2)


    assert nodage._asdict() == \
    {
        'span': b'0\x00\x00',
        'limb': b'\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
                b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
                b'\x00',
         'left': b'\xd4\x00\x0f',
         'right': b'\xd4\x00\x0f'
    }

    # create node Partage of nodage with qb2 values
    part = Partage(said=saidage.said.qb2, part=nodage)
    assert part._asdict() == \
    {
        'said': b'\x10H7i\xc1R\xc2{F:\x04\xfc\xd5fO\x95\xca\xae\xa7\xb8\xb1\xd7\x0fF'
                b'N\xa0\xe7V\xc5\xca\xdc\xc8+',
        'part': Nodage(span=b'0\x00\x00',
                       limb=b'\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00',
                       left=b'\xd4\x00\x0f',
                       right=b'\xd4\x00\x0f')
    }

    # test leaf saidify
    # leaf specific
    # leaf type specific
    lither = Tagger(tag=Tabs.leaf, strict=False)
    assert lither.tag == Tabs.leaf
    assert lither.qb64 == 'Xlea'

    # per leaf
    lepther = Number(num=256)  # leaf
    assert lepther.qb64 == 'MAEA'
    infoer = Diger(ser=b"Leaf Info Here", code=DigDex.Blake2b_256) # not default SIT code
    assert infoer.qb64 == 'FAZi0qhemPCKISh8cvUK5z3iDHlcPsPz18SJCRHS0qnH'
    limber = Diger(ser=infoer.qb64b, code=Siter.Code)
    assert limber.qb64 == 'EKE_SPb9j35_FOnE649CPQfWNRYAq4JaklV-08uPpGP5'

    # create FullLeaf and saidify with matter primitive instances
    saidage = FullLeaf(tab=lither,
                          tuid=tuider,
                          said=Emptier, # placeholder
                          span=lepther,
                          limb=limber)

    assert saidage._asdict() == \
    {
        'tab': lither,
        'tuid': tuider,
        'said': Emptier,
        'span': lepther,
        'limb': limber
     }

    # replace saidage with SAIDed copy
    saidage = Siter.saidify(full=saidage)
    assert saidage.said.qb64 == 'EKKDHvefxLQO_OGhjDAxf22fJVDsvTOYZqzo5mBhskbR'
    dqb64 = {l: v.qb64 for l, v in saidage._asdict().items()}
    assert dqb64 == \
    {
        'tab': 'Xlea',
        'tuid': '0AAKbe-QRrZVxTMgs7gVAfp1',
        'said': 'EKKDHvefxLQO_OGhjDAxf22fJVDsvTOYZqzo5mBhskbR',
        'span': 'MAEA',
        'limb': 'EKE_SPb9j35_FOnE649CPQfWNRYAq4JaklV-08uPpGP5'
    }


    # create leafage with qb2 values
    leafage = Leafage(span=saidage.span.qb2,
                      limb=saidage.limb.qb2)

    assert leafage._asdict() == \
    {
        'span': b'0\x01\x00',
        'limb': b'\x10\xa1?H\xf6\xfd\x8f~\x7f\x14\xe9\xc4\xeb\x8fB=\x07\xd65\x16'
                b'\x00\xab\x82Z\x92U~\xd3\xcb\x8f\xa4c\xf9',
    }

    # create leaf Partage of leafage with qb2 values
    part = Partage(said=saidage.said.qb2, part=leafage)
    assert part._asdict() == \
    {
        'said': b'\x10\xa2\x83\x1e\xf7\x9f\xc4\xb4\x0e\xfc\xe1\xa1\x8c01\x7fm\x9f%P'
                b'\xec\xbd3\x98f\xac\xe8\xe6`a\xb2F\xd1',
         'part': Leafage(span=b'0\x01\x00',
                         limb=b'\x10\xa1?H\xf6\xfd\x8f~\x7f\x14\xe9\xc4\xeb\x8fB=\x07\xd65\x16\x00\xab\x82Z\x92U~\xd3\xcb\x8f\xa4c\xf9')
    }


    # test staticmethods
    # .rightAtSpan() and .rightAtSpanInt()
    limber = Diger(num=0, code=Siter.Code)  # use default code
    spanner = Number(num=0)
    with pytest.raises(ValueError):
        Siter.rightAtSpan(limber, spanner)  # span of zero

    limb = limber.num  # get int
    span = spanner.num
    assert limb == 0
    span = 0
    with pytest.raises(ValueError):
        Siter.rightAtSpanInt(limb, span)  # span of zero

    limb = 0
    assert f"{limb:0256b}"[:8] == '00000000'
    span = 1
    assert not Siter.rightAtSpanInt(limb, span)  # left at span=1

    limb = 4 << 252
    assert f"{limb:0256b}"[:8] == '01000000'
    span = 2
    assert Siter.rightAtSpanInt(limb, span)  # right at span=2

    limb = 6 << 252
    assert f"{limb:0256b}"[:8] == '01100000'
    span = 3
    assert Siter.rightAtSpanInt(limb, span)  # right at span=3

    limber = Diger(qb64=nimber.qb64)
    assert limber.qb64 == 'EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
    spanner = Number(num=1)
    assert spanner.qb64 == 'MAAB'
    assert not Siter.rightAtSpan(limber, spanner)  # left at span=1
    limb = int.from_bytes(limber.raw)
    assert f"{limb:0256b}"[:8] == '00000000'
    assert spanner.num == 1
    assert not Siter.rightAtSpanInt(limb, spanner.num)  # left at span=1

    limber = Diger(qb64='EEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')
    spanner = Number(qb64='MAAC')
    assert Siter.rightAtSpan(limber, spanner)  # right at span=2
    limb = int.from_bytes(limber.raw)
    assert f"{limb:0256b}"[:8] == '01000000'
    assert spanner.num == 2
    assert Siter.rightAtSpanInt(limb, spanner.num)  # right at span=2

    limber = Diger(qb64='EGAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')
    spanner = Number(qb64='MAAD')
    assert Siter.rightAtSpan(limber, spanner)  # right at span=2
    limb = int.from_bytes(limber.raw)
    assert f"{limb:0256b}"[:8] == '01100000'
    assert spanner.num == 3
    assert Siter.rightAtSpanInt(limb, spanner.num)  # right at span=2


    # Test twigAtSpan staticmethods
    limber = Diger(num=(1 << 255))
    assert limber.numh == '8000000000000000000000000000000000000000000000000000000000000000'
    assert len(limber.numh) == 64
    limb=limber.num
    spanner = Number(num=1)
    span=spanner.num
    assert span == 1

    twig = Siter.twigAtSpanInt(limb, span)
    assert twig == 1

    twigger = Siter.twigAtSpan(limber, spanner)
    assert twigger.num == twig

    limber = Diger(num=(1 << 254))
    assert limber.numh == '4000000000000000000000000000000000000000000000000000000000000000'
    assert len(limber.numh) == 64
    limb=limber.num

    twig = Siter.twigAtSpanInt(limb, span)
    assert twig == 0

    twigger = Siter.twigAtSpan(limber, spanner)
    assert twigger.num == twig

    spanner = Number(num=2)
    span=spanner.num
    assert span == 2

    twig = Siter.twigAtSpanInt(limb, span)
    assert twig == 1

    twigger = Siter.twigAtSpan(limber, spanner)
    assert twigger.num == twig

    spanner = Number(num=3)
    span=spanner.num
    assert span == 3

    twig = Siter.twigAtSpanInt(limb, span)
    assert twig == 2

    twigger = Siter.twigAtSpan(limber, spanner)
    assert twigger.num == twig

    limber = Diger(num=( 10 << 252))
    assert limber.numh == 'a000000000000000000000000000000000000000000000000000000000000000'
    assert len(limber.numh) == 64
    limb=limber.num

    spanner = Number(num=4)
    span=spanner.num
    assert span == 4

    twig = Siter.twigAtSpanInt(limb, span)
    assert twig == 10

    twigger = Siter.twigAtSpan(limber, spanner)
    assert twigger.num == twig

    # test fitLeafNode(leaf, node, span)
    leafer = Diger(num=(11 << 252))
    assert leafer.numh == 'b000000000000000000000000000000000000000000000000000000000000000'

    noder = Diger(num=(10 << 252))
    assert noder.numh == 'a000000000000000000000000000000000000000000000000000000000000000'

    span = 1
    spanner = Number(num=span)
    assert Siter.fitLeafNodeInt(leafer.num, noder.num, spanner.num)
    assert Siter.fitLeafNode(leafer, noder, spanner)

    span += 1
    spanner = Number(num=span)
    assert Siter.fitLeafNodeInt(leafer.num, noder.num, spanner.num)
    assert Siter.fitLeafNode(leafer, noder, spanner)

    span += 1
    spanner = Number(num=span)
    assert Siter.fitLeafNodeInt(leafer.num, noder.num, spanner.num)
    assert Siter.fitLeafNode(leafer, noder, spanner)

    span += 1
    spanner = Number(num=span)
    assert not Siter.fitLeafNodeInt(leafer.num, noder.num, spanner.num)
    assert not Siter.fitLeafNode(leafer, noder, spanner)

    # test forkSpanSwapInt(left, right)
    lefter = Diger(num = (11 << 252))
    assert lefter.numh == 'b000000000000000000000000000000000000000000000000000000000000000'
    righter = Diger(num = (10 << 252))
    assert righter.numh == 'a000000000000000000000000000000000000000000000000000000000000000'

    span, swap = Siter.forkSpanSwapInt(lefter.num, righter.num)
    assert span == 4
    assert swap

    spanner, swap = Siter.forkSpanSwap(lefter, righter)
    assert spanner.num == 4
    assert swap

    lefter = Diger(num = (10 << 252))
    assert lefter.numh == 'a000000000000000000000000000000000000000000000000000000000000000'
    righter = Diger(num = (11 << 252))
    assert righter.numh == 'b000000000000000000000000000000000000000000000000000000000000000'

    span, swap = Siter.forkSpanSwapInt(lefter.num, righter.num)
    assert span == 4
    assert not swap

    spanner, swap = Siter.forkSpanSwap(lefter, righter)
    assert spanner.num == 4
    assert not swap

    with pytest.raises(ValueError):
        span, swap = Siter.forkSpanSwapInt(lefter.num, lefter.num)

    with pytest.raises(ValueError):
        span, swap = Siter.forkSpanSwap(lefter, lefter)

    """Done Test"""


def test_siter_basic():
    """Test basic siter instance creation and methods"""
    with pytest.raises(ValueError):
        siter = Siter(code=NonceDex.Empty)

    siter = Siter()  # default Siter
    assert len(siter.tuider.qb64) == 24  # random tuid
    assert siter.code == DigDex.Blake3_256
    assert siter.root
    assert siter.cntNode() == 1
    assert siter.cntLeaf() == 0

    tuid = '0ACiicCYoKAqao8qDdnlFVrY'
    siter = Siter(tuid=tuid)  # Siter with known tuid
    assert siter.tuider.qb64 == tuid
    assert siter.tuid == tuid
    assert siter.code == DigDex.Blake3_256
    assert siter.root
    rqb64 = Partage(said=siter.root.said.qb64,
                    part=Nodage(span=siter.root.part.span.qb64,
                                limb=siter.root.part.limb.qb64,
                                  left=siter.root.part.left.qb64,
                                  right=siter.root.part.right.qb64))
    assert rqb64._asdict() == \
    {
        'said': 'ENtWb6xykmkwzn3hiDmfCOS_crgAI6oQ6jLmHR_HlrF0',
        'part': Nodage(span='MAAA',
                       limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                       left='1AAP',
                       right='1AAP')
    }
    assert siter.cntNode() == 1
    nodage = siter.getNode(siter.root.said)
    nqb64 = Nodage(span=nodage.span.qb64,
                   limb=nodage.limb.qb64,
                   left=nodage.left.qb64,
                   right=nodage.right.qb64)
    assert nqb64 == rqb64.part  # round trips

    assert siter.cntLeaf() == 0

    # test .sayNode(self, nodage)   (compute said)
    spanner = Number(num=1)
    limb = 2 ** 254
    limber = Diger(num=limb, code=Siter.Code)  # limb all 0s
    assert limber.qb64 == 'EEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
    nodage = Nodage(span=spanner,
                    limb=limber,
                    left=Noncer(nonce=""),
                    right=Noncer(nonce=""))
    saider = siter.sayNode(nodage)
    assert saider.qb64 == 'ECD_U3STi9BvTJc5RSsBJubJtAFD-UTtS10biijM1hLE'

    # test node storage functions
    assert not siter.getNode(saider)
    assert siter.putNode(saider, nodage)  # put node
    assert siter.getNode(saider)
    assert siter.isNode(saider)
    result = siter.getNode(saider)  # round trip
    assert isinstance(result, Nodage)
    assert result.span.qb64 == nodage.span.qb64
    assert result.limb.qb64 == nodage.limb.qb64
    assert result.left.qb64 == nodage.left.qb64
    assert result.right.qb64 == nodage.right.qb64
    assert not siter.putNode(saider, nodage)  # idempotent so second try fails
    siter.pinNode(saider, nodage)

    nodes = [nodage for (saider, nodage) in siter.getNodeItemIter()]  # just values
    assert len(nodes) == 2 == siter.cntNode()
    assert nodes[1].limb.qb64 == nodage.limb.qb64

    # getNode fails is not in db
    badsaider = Diger(ser=b"Bad one", code=siter.code)
    assert not siter.getNode(badsaider)

    # remNode
    assert siter.remNode(saider)
    assert not siter.getNode(saider)
    assert not siter.isNode(saider)

    # pin node round trip
    spanner = Number(num=2)
    nodage = Nodage(span=spanner,
                    limb=limber,
                    left=Noncer(nonce=""),
                    right=Noncer(nonce=""))
    saider = siter.sayNode(nodage)
    assert saider.qb64 == 'ELljrgeKAYxXg0YW3jR3lGRZ7sBSZU6JCq6VgvBO4rmF'

    assert not siter.getNode(saider)
    siter.pinNode(saider, nodage)
    assert siter.getNode(saider)
    assert siter.isNode(saider)
    result = siter.getNode(saider)
    assert isinstance(result, Nodage)
    assert result.span.qb64 == nodage.span.qb64
    assert result.limb.qb64 == nodage.limb.qb64
    assert result.left.qb64 == nodage.left.qb64
    assert result.right.qb64 == nodage.right.qb64


    # test .sayLeaf(self, leafage)
    spanner = Number(num=256)  # leaf
    infoer = Diger(ser=b"Leaf Info get it?", code=DigDex.Blake2b_256) # not default SIT code
    limber = Diger(ser=infoer.qb64b, code=Siter.Code)
    assert limber.qb64 == 'ECxPASxNTXD8J_qHJGxwvLqzjCNto7bJtIBivJNCJLS2'
    leafage = Leafage(span=spanner, limb=limber)
    saider = siter.sayLeaf(leafage)
    assert saider.qb64 == 'EMOv2iXtQ43LBLXVs6xXrlH5ldjGCAHF-tMc0UqWA4sB'

    # test leaf storage functions
    assert not siter.getLeaf(saider)
    assert siter.putLeaf(saider, leafage)  # put leaf
    assert siter.getLeaf(saider)
    assert siter.isLeaf(saider)
    result = siter.getLeaf(saider)  # round trip
    assert isinstance(result, Leafage)
    assert result.span.qb64 == leafage.span.qb64
    assert result.limb.qb64 == leafage.limb.qb64
    assert not siter.putLeaf(saider, leafage)  # idempotent so second try fails
    siter.pinLeaf(saider, leafage)

    leafs = [leafage for (saider, leafage) in siter.getLeafItemIter()]  # just values
    assert len(leafs) == 1 == siter.cntLeaf()
    assert leafs[0].limb.qb64 == leafage.limb.qb64

    # getLeaf fails is not in db
    badsaider = Diger(ser=b"Bad one", code=siter.code)
    assert not siter.getLeaf(badsaider)

    # remLeaf
    assert siter.remLeaf(saider)
    assert not siter.getLeaf(saider)
    assert not siter.isLeaf(saider)

    # pin leaf round trip
    infoer = Diger(ser=b"Leaf Info got it", code=DigDex.Blake2b_256) # not default SIT code
    limber = Diger(ser=infoer.qb64b, code=Siter.Code)
    assert limber.qb64 == 'ECtlvjd2t7cqCsuJa8mmU8osQ6CkbuhRX-vcCPPvjN8y'
    leafage = Leafage(span=spanner, limb=limber)
    saider = siter.sayLeaf(leafage)
    assert saider.qb64 == 'ECHQjWDNTZw2V4pwnEOzNP_kxVW6LY2jr6t8huDu-mCY'

    assert not siter.getLeaf(saider)
    siter.pinLeaf(saider, leafage)
    assert siter.getLeaf(saider)
    assert siter.isLeaf(saider)
    result = siter.getLeaf(saider)
    assert isinstance(result, Leafage)
    assert result.span.qb64 == leafage.span.qb64
    assert result.limb.qb64 == leafage.limb.qb64

    # test .say(sayage) where sayage is either Nodage or Leafage
    # test with nodage
    spanner = Number(num=1)
    limb = 2 ** 254
    limber = Diger(num=limb, code=Siter.Code)  # limb all 0s
    assert limber.qb64 == 'EEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
    nodage = Nodage(span=spanner,
                    limb=limber,
                    left=Noncer(nonce=""),
                    right=Noncer(nonce=""))
    saider = siter.sayNode(nodage)
    assert saider.qb64 == 'ECD_U3STi9BvTJc5RSsBJubJtAFD-UTtS10biijM1hLE'
    sayage = nodage
    assert siter.say(sayage).qb64 == saider.qb64
    node = Partage(said=saider, part=nodage)

    # test with leafage
    spanner = Number(num=256)  # leaf
    infoer = Diger(ser=b"Leaf Info get it?", code=DigDex.Blake2b_256) # not default SIT code
    limber = Diger(ser=infoer.qb64b, code=Siter.Code)
    assert limber.qb64 == 'ECxPASxNTXD8J_qHJGxwvLqzjCNto7bJtIBivJNCJLS2'
    leafage = Leafage(span=spanner, limb=limber)
    saider = siter.sayLeaf(leafage)
    assert saider.qb64 == 'EMOv2iXtQ43LBLXVs6xXrlH5ldjGCAHF-tMc0UqWA4sB'
    sayage = leafage
    assert siter.say(sayage).qb64 == saider.qb64
    leaf = Partage(said=saider, part=leafage)

    # Test .saidagize
    saidnode = node.said.qb64 # save to compare later
    saidage = siter.fullify(node)
    assert isinstance(saidage, FullNode)
    assert saidage.said.qb64 == saidnode

    saidleaf = leaf.said.qb64  # save to compare later
    saidage = siter.fullify(leaf)
    assert isinstance(saidage, FullLeaf)
    assert saidage.said.qb64 == saidleaf

    # test sayit parameter
    node = node._replace(said=Noncer(nonce=""))  # empty said so can verify it recomputes
    saidage = siter.fullify(node, sayit=True)
    assert isinstance(saidage, FullNode)
    assert saidage.said.qb64 == saidnode

    leaf = leaf._replace(said=Noncer(nonce=""))  # remove said so can verify it recomputes
    saidage = siter.fullify(leaf, sayit=True)
    assert isinstance(saidage, FullLeaf)
    assert saidage.said.qb64 == saidleaf
    """Done Test"""


def setup_leafer_vectors(code=DigDex.Blake3_256):
    """Creates a dict of leafers (leaf limbers) used to test ._insert logic
    """
    leafers = {}

    limb = 0  # all 0s
    leafer = Noncer(num=limb, code=code)
    key = f"{(limb >> 248):08b}"  # 8 MSbs
    leafers[key] = leafer

    for i in range(1, 16): # MSByte is 1 .. 15
        limb = i << 252
        leafer = Noncer(num=limb, code=code)
        key = f"{(limb >> 248):08b}"  # 8 MSbs
        leafers[key] = leafer

    limb = 1 << 251  # 00001000
    leafer = Noncer(num=limb, code=code)
    key = f"{(limb >> 248):08b}"
    assert key == '00001000'  # 8 MSbs
    leafers[key] = leafer

    limb = 2 ** 256 - 1  # all 1s
    leafer = Noncer(num=limb, code=code)
    key = f"{(limb >> 248):08b}"
    assert key == '11111111'  # 8 MSbs
    leafers[key] = leafer

    return leafers


def test_setup_leafer_vectors():
    code = DigDex.Blake3_256
    leafers = setup_leafer_vectors(code=code)

    show = [{key: val.numh} for key, val in leafers.items()]
    assert show == \
    [
        {'00000000': '0'},
        {'00010000': '1000000000000000000000000000000000000000000000000000000000000000'},
        {'00100000': '2000000000000000000000000000000000000000000000000000000000000000'},
        {'00110000': '3000000000000000000000000000000000000000000000000000000000000000'},
        {'01000000': '4000000000000000000000000000000000000000000000000000000000000000'},
        {'01010000': '5000000000000000000000000000000000000000000000000000000000000000'},
        {'01100000': '6000000000000000000000000000000000000000000000000000000000000000'},
        {'01110000': '7000000000000000000000000000000000000000000000000000000000000000'},
        {'10000000': '8000000000000000000000000000000000000000000000000000000000000000'},
        {'10010000': '9000000000000000000000000000000000000000000000000000000000000000'},
        {'10100000': 'a000000000000000000000000000000000000000000000000000000000000000'},
        {'10110000': 'b000000000000000000000000000000000000000000000000000000000000000'},
        {'11000000': 'c000000000000000000000000000000000000000000000000000000000000000'},
        {'11010000': 'd000000000000000000000000000000000000000000000000000000000000000'},
        {'11100000': 'e000000000000000000000000000000000000000000000000000000000000000'},
        {'11110000': 'f000000000000000000000000000000000000000000000000000000000000000'},
        {'00001000': '800000000000000000000000000000000000000000000000000000000000000'},
        {'11111111': 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'}
    ]

    #limb = 1 << 252 # 1 followed by all zeros
    #leafer = Diger(num=limb, code=code)
    #assert leafer.num == limb
    #assert leafer.numh == '1000000000000000000000000000000000000000000000000000000000000000'
    #key = f"{(limb >> 248):08b}"
    #assert key == '00010000'  # 8 MSbs
    #limbers[key] = leafer


def test_insert_logic():
    """Test insert logic"""
    # create made up leaf limbs for testing
    code = DigDex.Blake3_256

    leafers = setup_leafer_vectors(code=code)

    # Basic Tests
    tuid = '0ACiicCYoKAqao8qDdnlFVrY'
    siter = Siter(tuid=tuid)  # create Siter with known tuid
    assert siter.tuider.qb64 == tuid
    assert siter.code == code == DigDex.Blake3_256
    assert siter.root
    nqb64 = Partage(said=siter.root.said.qb64,
                    part=Nodage(span=siter.root.part.span.qb64,
                                limb=siter.root.part.limb.qb64,
                                  left=siter.root.part.left.qb64,
                                  right=siter.root.part.right.qb64))
    assert nqb64._asdict() == \
    {
        'said': 'ENtWb6xykmkwzn3hiDmfCOS_crgAI6oQ6jLmHR_HlrF0',
        'part': Nodage(span='MAAA',
                       limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                       left='1AAP',
                       right='1AAP')
    }
    assert siter.cntNode() == 1

    trace, metrics = siter.trace()
    assert trace == \
    [
        'left#1=empty@root',
        'rght#1=empty@root'
    ]
    assert metrics == \
    {
        'depthmax': 0,
        'depthmin': 0,
        'depthsum': 0,
        'depthave': 0.0,
        'leafcount': 0
    }

    # test ._siter
    # test insert leaves on empty node children


    # test left child
    # manually create leaf using  leafer '01000000'
    leafage = Leafage(span=Number(num=256),
                            limb=leafers['01000000'])
    saider = siter.sayLeaf(leafage)  # compute leaf said
    assert saider.qb64 == 'EJznHYoQUmXOV9q1BhUc7TzgsiAlxX-8Kow3_I_8PCC-'
    leaf = Partage(said=saider, part=leafage)  # matter primitives
    leaf0 = leaf  # save for latrer

    root = siter._insert(leaf, siter.root)
    siter.pinLeaf(leaf.said, leaf.part)
    assert root.said.qb64 != siter.root.said.qb64  # changed value
    assert siter.cntNode() == 1  # no new nodes just filled in leaf
    assert not siter.getNode(siter.root.said)  # old root node was removed
    assert siter.getNode(root.said)  # new root node was inserted
    assert root.part.left.qb64 == saider.qb64  # leaf said at left child

    siter.root = root # update root with new root
    nqb64 = Partage(said=siter.root.said.qb64,
                    part=Nodage(span=siter.root.part.span.qb64,
                                limb=siter.root.part.limb.qb64,
                                  left=siter.root.part.left.qb64,
                                  right=siter.root.part.right.qb64))
    assert nqb64._asdict() == \
    {
        'said': 'EJWd2kyB2GwB7o0YYt6S_hYlzE6G_ju20ats0h3ho8xQ',
        'part': Nodage(span='MAAA',
                       limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                       left='EJznHYoQUmXOV9q1BhUc7TzgsiAlxX-8Kow3_I_8PCC-',
                       right='1AAP')
    }
    trace, metrics = siter.trace()
    assert trace == ['left#1=01000000@root', 'rght#1=empty@root']
    metrics == {'depthmax': 1, 'depthmin': 1, 'depthsum': 1}

    # test right child
    # manually create leaf using  leafer '10000000'
    leafage = Leafage(span=Number(num=256),
                            limb=leafers['10000000'])
    saider = siter.sayLeaf(leafage)  # compute leaf said
    assert saider.qb64 == 'EDLbCF6fGry4Bsi8bIX8ZsQ0UNTPP4zQxmQciUfEjROE'
    leaf = Partage(said=saider, part=leafage)  # matter primitives

    root = siter._insert(leaf, siter.root)
    siter.pinLeaf(leaf.said, leaf.part)
    assert root.said.qb64 != siter.root.said.qb64  # changed value
    assert siter.cntNode() == 1 # no new nodes just filled in leaf
    assert not siter.getNode(siter.root.said)  # old root node was removed
    assert siter.getNode(root.said)  # new root node was inserted
    assert root.part.right.qb64 == saider.qb64  # leaf said at right child

    siter.root = root # update root with new root
    nqb64 = Partage(said=siter.root.said.qb64,
                    part=Nodage(span=siter.root.part.span.qb64,
                                limb=siter.root.part.limb.qb64,
                                  left=siter.root.part.left.qb64,
                                  right=siter.root.part.right.qb64))
    assert nqb64._asdict() == \
    {
        'said': 'EBxJZyJZiHIEdh_LYAGXsiI4211HjgGtn5ktEafekbft',
        'part': Nodage(span='MAAA',
                       limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                       left='EJznHYoQUmXOV9q1BhUc7TzgsiAlxX-8Kow3_I_8PCC-',
                       right='EDLbCF6fGry4Bsi8bIX8ZsQ0UNTPP4zQxmQciUfEjROE')
    }
    trace, metrics = siter.trace()
    assert trace == \
    [
        'left#1=01000000@root',
        'rght#1=10000000@root'
    ]
    metrics['depthave'] = metrics['depthsum'] / metrics['leafcount']
    assert metrics == \
    {
        'depthmax': 1,
        'depthmin': 1,
        'depthsum': 2,
        'depthave': 1.0,
        'leafcount': 2
    }


    # test fork left child  where MSb of leaf is 0
    # manually create leaf using  leafer '01010000'
    leafage = Leafage(span=Number(num=256),
                            limb=leafers['01010000'])
    saider = siter.sayLeaf(leafage)  # compute leaf said
    assert saider.qb64 == 'EKzxoQ2y54I_iwOJOlavCEnq52673S9oSKoBOkUAeWyD'
    leaf = Partage(said=saider, part=leafage)  # matter primitives

    root = siter._insert(leaf, siter.root)
    siter.pinLeaf(leaf.said, leaf.part)
    assert root.said.qb64 != siter.root.said.qb64  # changed value
    assert siter.cntNode() == 2  # new forking node
    assert not siter.getNode(siter.root.said)  # old root node was removed
    assert siter.getNode(root.said)  # new root node was inserted
    assert root.part.left.qb64 != saider.qb64  # leaf said not at left child

    siter.root = root # update root with new root
    nqb64 = Partage(said=siter.root.said.qb64,
                    part=Nodage(span=siter.root.part.span.qb64,
                                limb=siter.root.part.limb.qb64,
                                  left=siter.root.part.left.qb64,
                                  right=siter.root.part.right.qb64))
    assert nqb64._asdict() == \
    {
        'said': 'EN24QEyfLygm18upXb5y4yDX6FfRRjbCN1GwvfMCkEKe',
        'part': Nodage(span='MAAA',
                       limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                       left='EArbnstk0UD1VExNPdcgyNMXI9OGKb340wUhqilbcfP6',
                       right='EDLbCF6fGry4Bsi8bIX8ZsQ0UNTPP4zQxmQciUfEjROE')
    }
    trace, metrics = siter.trace()
    assert trace == \
    [
        'left#2=01000000@010@root',
        'rght#2=01010000@010@root',
        'rght#1=10000000@root'
    ]
    metrics['depthave'] = metrics['depthsum'] / metrics['leafcount']
    assert metrics == \
    {
        'depthmax': 2,
        'depthmin': 1,
        'depthsum': 5,
        'depthave': 1.6666666666666667,
        'leafcount': 3
    }
    assert math.log2(metrics["leafcount"]) == 1.584962500721156

    # walk down
    assert siter.isNode(siter.root.part.left)
    nodage = siter.getNode(siter.root.part.left)
    assert siter.isLeaf(nodage.left)
    assert siter.isLeaf(nodage.right)

    # test fork right child  where MSb of leaf is 1
    # manually create leaf using  leafer '10100000'
    leafage = Leafage(span=Number(num=256),
                            limb=leafers['10100000'])
    saider = siter.sayLeaf(leafage)  # compute leaf said
    assert saider.qb64 == 'EKJiinLOmPefFZf41HHgHRBR7qaX5gzdyq6MKuFIbC3O'
    leaf = Partage(said=saider, part=leafage)  # matter primitives

    root = siter._insert(leaf, siter.root)
    siter.pinLeaf(leaf.said, leaf.part)
    assert root.said.qb64 != siter.root.said.qb64  # changed value
    assert siter.cntNode() == 3  # new forking node
    assert not siter.getNode(siter.root.said)  # old root node was removed
    assert siter.getNode(root.said)  # new root node was inserted
    assert root.part.right.qb64 != saider.qb64  # leaf said not at right child

    siter.root = root # update root with new root
    nqb64 = Partage(said=siter.root.said.qb64,
                    part=Nodage(span=siter.root.part.span.qb64,
                                limb=siter.root.part.limb.qb64,
                                  left=siter.root.part.left.qb64,
                                  right=siter.root.part.right.qb64))
    assert nqb64._asdict() == \
    {
        'said': 'ECNZXtp5rJ6AbUnpYgrCMtw6_I3fwcBQlcHorSOYK6dh',
        'part': Nodage(span='MAAA',
                       limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                       left='EArbnstk0UD1VExNPdcgyNMXI9OGKb340wUhqilbcfP6',
                       right='EG-4J3gbg5ok_XNVHxEizVRL6SclilBLf4O971f4DeYn')}

    trace, metrics = siter.trace()
    assert trace == \
    [
        'left#2=01000000@010@root',
        'rght#2=01010000@010@root',
        'left#2=10000000@10@root',
        'rght#2=10100000@10@root'
    ]
    metrics['depthave'] = metrics['depthsum'] / metrics['leafcount']
    assert metrics == \
    {
        'depthmax': 2,
        'depthmin': 2,
        'depthsum': 8,
        'depthave': 2.0,
        'leafcount': 4
    }
    assert math.log2(metrics["leafcount"]) == 2.0

    # walk down
    assert siter.isNode(siter.root.part.right)
    nodage = siter.getNode(siter.root.part.right)
    assert siter.isLeaf(nodage.left)
    assert siter.isLeaf(nodage.right)

    rootsaid0 = siter.root.said.qb64  # keep around to compare later

    # test attempt to insert same leaf a second time
    with pytest.raises(ValueError):
        root = siter._insert(leaf, siter.root)

    with pytest.raises(ValueError):
        root = siter._insert(leaf0, siter.root)

    assert siter.root.said.qb64 == rootsaid0  # no change to siter

    siter0 = siter  # keep around to compare root later

    ##########################
    # Refresh siter start over with new sequence of leaf inserts
    siter = Siter(tuid=tuid)  # create Siter with known tuid
    # New siter  ._siter
    # test insert leaves on empty node children

    # test right child
    # manually create leaf using  leafer '10000000'
    leafage = Leafage(span=Number(num=256),
                            limb=leafers['10000000'])
    saider = siter.sayLeaf(leafage)  # compute leaf said
    assert saider.qb64 == 'EDLbCF6fGry4Bsi8bIX8ZsQ0UNTPP4zQxmQciUfEjROE'
    leaf = Partage(said=saider, part=leafage)  # matter primitives

    root = siter._insert(leaf, siter.root)
    siter.pinLeaf(leaf.said, leaf.part)
    assert root.said.qb64 != siter.root.said.qb64  # changed value
    assert siter.cntNode() == 1  # no new nodes just filled in leaf
    assert not siter.getNode(siter.root.said)  # old root node was removed
    assert siter.getNode(root.said)  # new root node was inserted
    assert root.part.right.qb64 == saider.qb64  # leaf said at right child

    siter.root = root # update root with new root
    nqb64 = Partage(said=siter.root.said.qb64,
                    part=Nodage(span=siter.root.part.span.qb64,
                                limb=siter.root.part.limb.qb64,
                                  left=siter.root.part.left.qb64,
                                  right=siter.root.part.right.qb64))
    assert nqb64._asdict() == \
    {
        'said': 'EM0NjOCHy__YVpM2axo0mqVj8_Enzferzedr7cBxH9T1',
        'part': Nodage(span='MAAA', limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                       left='1AAP',
                       right='EDLbCF6fGry4Bsi8bIX8ZsQ0UNTPP4zQxmQciUfEjROE')
    }

    # test left child
    # manually create leaf using  leafer '01000000'
    leafage = Leafage(span=Number(num=256),
                            limb=leafers['01000000'])
    saider = siter.sayLeaf(leafage)  # compute leaf said
    assert saider.qb64 == 'EJznHYoQUmXOV9q1BhUc7TzgsiAlxX-8Kow3_I_8PCC-'
    leaf = Partage(said=saider, part=leafage)  # matter primitives

    root = siter._insert(leaf, siter.root)
    siter.pinLeaf(leaf.said, leaf.part)
    assert root.said.qb64 != siter.root.said.qb64  # changed value
    assert siter.cntNode() == 1  # no new nodes just filled in leaf
    assert not siter.getNode(siter.root.said)  # old root node was removed
    assert siter.getNode(root.said)  # new root node was inserted
    assert root.part.left.qb64 == saider.qb64  # leaf said at left child

    siter.root = root # update root with new root
    nqb64 = Partage(said=siter.root.said.qb64,
                    part=Nodage(span=siter.root.part.span.qb64,
                                limb=siter.root.part.limb.qb64,
                                  left=siter.root.part.left.qb64,
                                  right=siter.root.part.right.qb64))
    assert nqb64._asdict() == \
    {
        'said': 'EBxJZyJZiHIEdh_LYAGXsiI4211HjgGtn5ktEafekbft',
        'part': Nodage(span='MAAA', limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                       left='EJznHYoQUmXOV9q1BhUc7TzgsiAlxX-8Kow3_I_8PCC-',
                       right='EDLbCF6fGry4Bsi8bIX8ZsQ0UNTPP4zQxmQciUfEjROE')}

    # test fork right child  where MSb of leaf is 1
    # manually create leaf using  leafer '10100000'
    leafage = Leafage(span=Number(num=256),
                            limb=leafers['10100000'])
    saider = siter.sayLeaf(leafage)  # compute leaf said
    assert saider.qb64 == 'EKJiinLOmPefFZf41HHgHRBR7qaX5gzdyq6MKuFIbC3O'
    leaf = Partage(said=saider, part=leafage)  # matter primitives

    root = siter._insert(leaf, siter.root)
    siter.pinLeaf(leaf.said, leaf.part)
    assert root.said.qb64 != siter.root.said.qb64  # changed value
    assert siter.cntNode() == 2  # new forking node
    assert not siter.getNode(siter.root.said)  # old root node was removed
    assert siter.getNode(root.said)  # new root node was inserted
    assert root.part.right.qb64 != saider.qb64  # leaf said not at right child

    siter.root = root # update root with new root
    nqb64 = Partage(said=siter.root.said.qb64,
                    part=Nodage(span=siter.root.part.span.qb64,
                                limb=siter.root.part.limb.qb64,
                                  left=siter.root.part.left.qb64,
                                  right=siter.root.part.right.qb64))
    assert nqb64._asdict() == \
    {
        'said': 'EKS_3YmKF5Wgw1RzPAT12DiO1dJnC0ACuRbdsY3e0QXk',
        'part': Nodage(span='MAAA', limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                       left='EJznHYoQUmXOV9q1BhUc7TzgsiAlxX-8Kow3_I_8PCC-',
                       right='EG-4J3gbg5ok_XNVHxEizVRL6SclilBLf4O971f4DeYn')}

    # walk down
    assert siter.isNode(siter.root.part.right)
    nodage = siter.getNode(siter.root.part.right)
    assert siter.isLeaf(nodage.left)
    assert siter.isLeaf(nodage.right)


    # test fork left child  where MSb of leaf is 0
    # manually create leaf using  leafer '01010000'
    leafage = Leafage(span=Number(num=256),
                            limb=leafers['01010000'])
    saider = siter.sayLeaf(leafage)  # compute leaf said
    assert saider.qb64 == 'EKzxoQ2y54I_iwOJOlavCEnq52673S9oSKoBOkUAeWyD'
    leaf = Partage(said=saider, part=leafage)  # matter primitives

    root = siter._insert(leaf, siter.root)
    siter.pinLeaf(leaf.said, leaf.part)
    assert root.said.qb64 != siter.root.said.qb64  # changed value
    assert siter.cntNode() == 3  # new forking node
    assert not siter.getNode(siter.root.said)  # old root node was removed
    assert siter.getNode(root.said)  # new root node was inserted
    assert root.part.left.qb64 != saider.qb64  # leaf said not at left child

    siter.root = root # update root with new root
    nqb64 = Partage(said=siter.root.said.qb64,
                    part=Nodage(span=siter.root.part.span.qb64,
                                limb=siter.root.part.limb.qb64,
                                  left=siter.root.part.left.qb64,
                                  right=siter.root.part.right.qb64))
    assert nqb64._asdict() == \
    {
        'said': 'ECNZXtp5rJ6AbUnpYgrCMtw6_I3fwcBQlcHorSOYK6dh',
        'part': Nodage(span='MAAA',
                       limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                       left='EArbnstk0UD1VExNPdcgyNMXI9OGKb340wUhqilbcfP6',
                       right='EG-4J3gbg5ok_XNVHxEizVRL6SclilBLf4O971f4DeYn')
    }


    # walk down
    assert siter.isNode(siter.root.part.left)
    nodage = siter.getNode(siter.root.part.left)
    assert siter.isLeaf(nodage.left)
    assert siter.isLeaf(nodage.right)
    siter1 = siter

    # Test if trees are equal despite different order of adding leafs
    assert siter1.root.said.qb64 == siter0.root.said.qb64  # !!!! root saids match


    # already inserted '10000000', '01000000', '10100000', '01010000'
    # insert a bunch more in siter1
    leaf = siter1.leafFromLeafer(leafers['11100000'])
    siter1.root = siter1._insert(leaf, siter1.root)
    siter1.pinLeaf(leaf.said, leaf.part)

    leaf = siter1.leafFromLeafer(leafers['11110000'])
    siter1.root = siter1._insert(leaf, siter1.root)
    siter1.pinLeaf(leaf.said, leaf.part)

    leaf = siter1.leafFromLeafer(leafers['01100000'])
    siter1.root = siter1._insert(leaf, siter1.root)
    siter1.pinLeaf(leaf.said, leaf.part)

    leaf = siter1.leafFromLeafer(leafers['01110000'])
    siter1.root = siter1._insert(leaf, siter1.root)
    siter1.pinLeaf(leaf.said, leaf.part)

    assert siter1.cntNode() == 7

    # insert same but in different order into siter0
    leaf = siter0.leafFromLeafer(leafers['01100000'])
    siter0.root = siter0._insert(leaf, siter0.root)
    siter0.pinLeaf(leaf.said, leaf.part)

    leaf = siter0.leafFromLeafer(leafers['11100000'])
    siter0.root = siter0._insert(leaf, siter0.root)
    siter0.pinLeaf(leaf.said, leaf.part)

    leaf = siter0.leafFromLeafer(leafers['01110000'])
    siter0.root = siter0._insert(leaf, siter0.root)
    siter0.pinLeaf(leaf.said, leaf.part)

    leaf = siter0.leafFromLeafer(leafers['11110000'])
    siter0.root = siter0._insert(leaf, siter0.root)
    siter0.pinLeaf(leaf.said, leaf.part)

    assert siter0.cntNode() == 7

    # Test if trees are equal despite different order of adding leafs
    assert siter1.root.said.qb64 == siter0.root.said.qb64  # !!!! root saids match

    trace0, metrics0 = siter0.trace()
    assert trace0 == \
    [
        'left#3=01000000@010@01@root',
        'rght#3=01010000@010@01@root',
        'left#3=01100000@011@01@root',
        'rght#3=01110000@011@01@root',
        'left#3=10000000@10@1@root',
        'rght#3=10100000@10@1@root',
        'left#3=11100000@111@1@root',
        'rght#3=11110000@111@1@root'
    ]
    assert metrics0 == \
    {
        'depthmax': 3,
        'depthmin': 3,
        'depthsum': 24,
        'depthave': 3.0,
        'leafcount': 8
    }
    assert math.log2(metrics0["leafcount"]) == 3.0


    trace1, metrics1 = siter1.trace()
    metrics1['depthave'] = metrics1['depthsum'] / metrics1['leafcount']
    assert trace1 == trace0
    assert metrics1 == metrics0


    # Verity that order of insertion does not change root. I.e. structrure of
    # tree is stable for same set of leaves

    # Test special set known to fail for old rules when change order
    # test forward  order
    leaves = [leafers['01000000'],
              leafers['00100000'],
              leafers['00010000'],
              leafers['00001000']]

    siter = Siter(tuid=tuid)  # create Siter with known tuid
    for leafer in leaves:
        leaf = siter.insert(leaf=leafer)  # use leafer param not infoer default

    assert siter.cntLeaf() == len(leaves)
    assert siter.cntNode() == len(leaves)

    siterT0 = siter
    traceT0, metricsT0 = siter.trace()
    assert traceT0 == \
    [
        'left#4=00001000@000@00@0@root',
        'rght#4=00010000@000@00@0@root',
        'rght#3=00100000@00@0@root',
        'rght#2=01000000@0@root',
        'rght#1=empty@root'
    ]
    assert metricsT0 == \
    {
        'depthmax': 4,
        'depthmin': 2,
        'depthsum': 13,
        'depthave': 3.25,
        'leafcount': 4
    }

    # test reverse  order
    leaves = [leafers['00001000'],
              leafers['00010000'],
              leafers['00100000'],
              leafers['01000000']]

    siter = Siter(tuid=tuid)  # create Siter with known tuid
    for leafer in leaves:
        leaf = siter.insert(leaf=leafer)  # use leafer param not infoer default
        #leaf = siter.leafFromLeafer(leafer)
        #siter.root = siter._insert(leaf, siter.root)
        #siter.pinLeaf(leaf.said, leaf.part)

    assert siter.cntLeaf() == len(leaves)
    assert siter.cntNode() == len(leaves)

    siterT1 = siter
    traceT1, metricsT1 = siter.trace()
    assert traceT1 == traceT0
    assert metricsT1 == metricsT0
    assert siterT1.root.said.qb64 == siterT0.root.said.qb64 # !yes equiv


    # do random sample insertions of all leafers to compare
    size = len(leafers)
    assert size == 18
    values = list(leafers.values())

    #sample = random.sample(range(0, size), k=size)
    sample = [10, 2, 8, 0, 9, 7, 1, 12, 16, 6, 5, 13, 17, 11, 4, 14, 3, 15]
    assert len(sample) == size

    siter = Siter(tuid=tuid)  # create Siter with known tuid
    for i in sample:
        leaf = siter.insert(leaf=values[i])  # use leafer not default infoer
        #leaf = siter.leafFromLeafer(values[i])
        #siter.root = siter._insert(leaf, siter.root)
        #siter.pinLeaf(leaf.said, leaf.part)

    assert siter.cntLeaf() == size
    assert siter.cntNode() == size - 1

    siterA = siter

    #sample = random.sample(range(0, size), k=size)
    sample = [14, 11, 6, 4, 2, 9, 15, 12, 8, 13, 7, 3, 0, 16, 10, 5, 1, 17]
    assert len(sample) == size

    siter = Siter(tuid=tuid)  # create Siter with known tuid
    for i in sample:
        leaf = siter.insert(leaf=values[i])  # use leafer not default infoer
        #leaf = siter.leafFromLeafer(values[i])
        #siter.root = siter._insert(leaf, siter.root)
        #siter.pinLeaf(leaf.said, leaf.part)

    assert siter.cntLeaf() == size
    assert siter.cntNode() == size - 1

    siterB = siter

    #sample = random.sample(range(0, size), k=size)
    sample =[16, 3, 7, 2, 4, 12, 8, 0, 14, 13, 10, 6, 15, 5, 9, 1, 17, 11]
    assert len(sample) == size

    siter = Siter(tuid=tuid)  # create Siter with known tuid
    for i in sample:
        leaf = siter.insert(leaf=values[i])  # use leafer not default infoer
        #leaf = siter.leafFromLeafer(values[i])
        #siter.root = siter._insert(leaf, siter.root)
        #siter.pinLeaf(leaf.said, leaf.part)

    assert siter.cntLeaf() == size
    assert siter.cntNode() == size - 1

    siterC = siter

    # verify order independent
    assert siterB.root.said.qb64 == siterA.root.said.qb64
    assert siterC.root.said.qb64 == siterB.root.said.qb64
    assert siterC.root.said.qb64 == siterA.root.said.qb64


    traceA, metricsA = siterA.trace()
    assert traceA == \
    [
        'left#5=00000000@0000@000@00@0@root',
        'rght#5=00001000@0000@000@00@0@root',
        'rght#4=00010000@000@00@0@root',
        'left#4=00100000@001@00@0@root',
        'rght#4=00110000@001@00@0@root',
        'left#4=01000000@010@01@0@root',
        'rght#4=01010000@010@01@0@root',
        'left#4=01100000@011@01@0@root',
        'rght#4=01110000@011@01@0@root',
        'left#4=10000000@100@10@1@root',
        'rght#4=10010000@100@10@1@root',
        'left#4=10100000@101@10@1@root',
        'rght#4=10110000@101@10@1@root',
        'left#4=11000000@110@11@1@root',
        'rght#4=11010000@110@11@1@root',
        'left#4=11100000@111@11@1@root',
        'left#5=11110000@1111@111@11@1@root',
        'rght#5=11111111@1111@111@11@1@root'
    ]
    assert metricsA == \
    {
        'depthmax': 5,
        'depthmin': 4,
        'depthsum': 76,
        'depthave': 4.222222222222222,
        'leafcount': 18
    }
    assert math.log2(metricsA['leafcount']) == 4.169925001442312

    # test dense key space (limbs are densly packed at lower elevations)
    assert code == DigDex.Blake3_256
    leafers = [Noncer(num=limb, code=code) for limb in range(16)]

    limbs = [leafer.numh for leafer in leafers]
    assert limbs == \
    ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f']

    siter = Siter(tuid=tuid, code=code)  # create Siter with known tuid
    for leafer in leafers:
        leaf = siter.insert(leaf=leafer)  # use leafer not default infoer
        #leaf = siter.leafFromLeafer(leafer)
        #siter.root = siter._insert(leaf, siter.root)
        #siter.pinLeaf(leaf.said, leaf.part)

    # notice SIT tree compression to low elevation subtree
    trace, metrics = siter.trace(terse=False)
    assert trace == \
    [
        'left#5=00000000000000000000000000000000@s255:x.0000000000000000000000000000000000000000000000000000000000000000@s254:x.0000000000000000000000000000000000000000000000000000000000000000@s253:x.0000000000000000000000000000000000000000000000000000000000000000@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'rght#5=00000000000000000000000000000001@s255:x.0000000000000000000000000000000000000000000000000000000000000000@s254:x.0000000000000000000000000000000000000000000000000000000000000000@s253:x.0000000000000000000000000000000000000000000000000000000000000000@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'left#5=00000000000000000000000000000002@s255:x.0000000000000000000000000000000000000000000000000000000000000001@s254:x.0000000000000000000000000000000000000000000000000000000000000000@s253:x.0000000000000000000000000000000000000000000000000000000000000000@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'rght#5=00000000000000000000000000000003@s255:x.0000000000000000000000000000000000000000000000000000000000000001@s254:x.0000000000000000000000000000000000000000000000000000000000000000@s253:x.0000000000000000000000000000000000000000000000000000000000000000@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'left#5=00000000000000000000000000000004@s255:x.0000000000000000000000000000000000000000000000000000000000000002@s254:x.0000000000000000000000000000000000000000000000000000000000000001@s253:x.0000000000000000000000000000000000000000000000000000000000000000@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'rght#5=00000000000000000000000000000005@s255:x.0000000000000000000000000000000000000000000000000000000000000002@s254:x.0000000000000000000000000000000000000000000000000000000000000001@s253:x.0000000000000000000000000000000000000000000000000000000000000000@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'left#5=00000000000000000000000000000006@s255:x.0000000000000000000000000000000000000000000000000000000000000003@s254:x.0000000000000000000000000000000000000000000000000000000000000001@s253:x.0000000000000000000000000000000000000000000000000000000000000000@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'rght#5=00000000000000000000000000000007@s255:x.0000000000000000000000000000000000000000000000000000000000000003@s254:x.0000000000000000000000000000000000000000000000000000000000000001@s253:x.0000000000000000000000000000000000000000000000000000000000000000@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'left#5=00000000000000000000000000000008@s255:x.0000000000000000000000000000000000000000000000000000000000000004@s254:x.0000000000000000000000000000000000000000000000000000000000000002@s253:x.0000000000000000000000000000000000000000000000000000000000000001@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'rght#5=00000000000000000000000000000009@s255:x.0000000000000000000000000000000000000000000000000000000000000004@s254:x.0000000000000000000000000000000000000000000000000000000000000002@s253:x.0000000000000000000000000000000000000000000000000000000000000001@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'left#5=0000000000000000000000000000000a@s255:x.0000000000000000000000000000000000000000000000000000000000000005@s254:x.0000000000000000000000000000000000000000000000000000000000000002@s253:x.0000000000000000000000000000000000000000000000000000000000000001@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'rght#5=0000000000000000000000000000000b@s255:x.0000000000000000000000000000000000000000000000000000000000000005@s254:x.0000000000000000000000000000000000000000000000000000000000000002@s253:x.0000000000000000000000000000000000000000000000000000000000000001@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'left#5=0000000000000000000000000000000c@s255:x.0000000000000000000000000000000000000000000000000000000000000006@s254:x.0000000000000000000000000000000000000000000000000000000000000003@s253:x.0000000000000000000000000000000000000000000000000000000000000001@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'rght#5=0000000000000000000000000000000d@s255:x.0000000000000000000000000000000000000000000000000000000000000006@s254:x.0000000000000000000000000000000000000000000000000000000000000003@s253:x.0000000000000000000000000000000000000000000000000000000000000001@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'left#5=0000000000000000000000000000000e@s255:x.0000000000000000000000000000000000000000000000000000000000000007@s254:x.0000000000000000000000000000000000000000000000000000000000000003@s253:x.0000000000000000000000000000000000000000000000000000000000000001@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'rght#5=0000000000000000000000000000000f@s255:x.0000000000000000000000000000000000000000000000000000000000000007@s254:x.0000000000000000000000000000000000000000000000000000000000000003@s253:x.0000000000000000000000000000000000000000000000000000000000000001@s252:x.000000000000000000000000000000000000000000000000000000000000000@root',
        'rght#1=empty@root'
    ]

    assert metrics == \
    {
        'depthmax': 5,
        'depthmin': 5,
        'depthsum': 80,
        'depthave': 5.0,
        'leafcount': 16
    }
    assert math.log2(metrics['leafcount']) == 4.0  # worst case depthave only 1 more than optimal

    """Done Test"""


def test_insert():
    """Test .insert method of Siter"""
    code = DigDex.Blake3_256
    tuid = '0ACiicCYoKAqao8qDdnlFVrY'

    # make infoers
    count = 8
    infoers = {}
    for i in range(0, count):
        key = f"info_{i:04x}"
        val = Noncer(ser=key.encode(), code=code)
        infoers[key] = val

    infoersqb64 = {key: val.qb64 for key, val in infoers.items()}
    assert infoersqb64 == \
    {
        'info_0000': 'EPEyrH2H4BwnYnoBMa1f_BgOUGkjbgb4401f74WkXiq9',
        'info_0001': 'EBg0nWFi_-_5S_qmdHAMuHEN5S5lR3BWRmX9q27O8Sdj',
        'info_0002': 'EBnVf13snqclzWJ6TRZJ2IpBu_YlHBMD0v4urifXoCNF',
        'info_0003': 'ECwvvGbzhpdbKnM-PCYaDFi984QYP5jH_1nto6O8xSzR',
        'info_0004': 'EHFqFW8w0TUZTs53RdI5CH5nLMGDN_laoKTqJd444tK-',
        'info_0005': 'EPgOUHTHcRHuY4uaQ2UMr0SgWWe_i8Vw0LX4tGmNpbCm',
        'info_0006': 'ENlDE5eJ-HfSSdURrQ8P313-ymKScOeadQEc7T6GSqHj',
        'info_0007': 'EAkFX_ou2tauGDzxd7rRGehYiq3xRjL5TW7wVzDQ6TAe'
    }


    vals = list(infoers.values())

    siter = Siter(tuid=tuid, code=code)  # create Siter with known tuid
    for val in vals:  # infoers
        siter.insert(val)

    assert siter.cntLeaf() == count
    assert siter.cntNode() == count - 1

    trace, metrics = siter.trace(terse=False)
    assert trace == \
    [
        'left#3=ee8fc4bd560627e1ba3e33ed4072944baf8e933fdc743c32ccf0c8a3d033f09@s2:b.00@s1:b.0@root',
        'rght#3=3d05ff9c14164230252336772735e5207854ab1299354943b385bbf49757cda6@s2:b.00@s1:b.0@root',
        'left#3=77e35efae9259e8ae736742eea02125cca5f8d128043dd48fb659e501c8dfa70@s4:b.0111@s1:b.0@root',
        'rght#3=7ffd88672ca59d90ccfc95ab3a04fe0fbe72ccbbb308ef6d689ae5e901e3266e@s4:b.0111@s1:b.0@root',
        'left#2=c0f2ebb06d504f2db08af969e214ca0684f7d2f7871fd3f60e1d80067d29c76b@s2:b.11@root',
        'left#4=e1140255cba4a5b5094fdd7a92a6e4bd6900fb1200daa06b1176915af9cd0f39@s4:b.1110@s3:b.111@s2:b.11@root',
        'rght#4=efd2967d7e1f40a10aaae753fddb640a890d21f025594e1407f2587ab7dccd3a@s4:b.1110@s3:b.111@s2:b.11@root',
        'rght#3=f6d55301eacd40026ae43df53bffb7c07f69073d15f35a573363e4664b61cdf8@s3:b.111@s2:b.11@root'
    ]
    assert metrics == \
    {
        'depthmax': 4,
        'depthmin': 2,
        'depthsum': 25,
        'depthave': 3.125,
        'leafcount': 8
    }
    assert math.log2(metrics['leafcount']) == 3.0


    # make infoers
    count = 1024
    infoers = {}
    for i in range(0, count):
        key = f"info_{i:04x}"
        val = Noncer(ser=key.encode(), code=code)
        infoers[key] = val


    sample = random.sample(range(0, count), k=count)
    assert len(sample) == count
    vals = list(infoers.values())

    roots = set()
    runs = 4
    for i in range(0, runs):
        siter = Siter(tuid=tuid, code=code)  # create Siter with known tuid
        for i in sample:
            siter.insert(vals[i])
        roots.add(siter.root.said.qb64)

    assert len(roots) == 1  # set only adds unique values


    # test metrics
    # make infoers
    count = 1024
    infoers = {}
    for i in range(0, count):
        key = f"info_{i:04x}"
        val = Noncer(ser=key.encode(), code=code)
        infoers[key] = val

    vals = list(infoers.values())

    siter = Siter(tuid=tuid, code=code)  # create Siter with known tuid
    for val in vals:
        siter.insert(val)

    leaves, metrics =siter.trace(terse=False, leafive=False)
    assert not leaves
    assert metrics == \
    {
        'depthmax': 13,
        'depthmin': 8,
        'depthsum': 10586,
        'depthave': 10.337890625,
        'leafcount': 1024
    }
    assert math.log2(metrics["leafcount"]) == 10.0
    # good metrics well balanced tree
    # depthave ~= log2(leafcount)
    # depthmax only 3 greater than log2(leafcount)
    # depthmin only 2 less than log2(leafcount)
    """Done Test"""


def test_delete():
    """Test .delete and ._delete logic"""
    code = DigDex.Blake3_256

    # Basic Tests
    tuid = '0ACiicCYoKAqao8qDdnlFVrY'
    siter = Siter(tuid=tuid)  # create Siter with known tuid
    emptyroot = siter.root

    # try to delete empty from empty tree (root with empty children)
    infoer = Noncer(nonce="")  # empty infoer
    assert siter.delete(infoer) is None

    leafers = setup_leafer_vectors(code=code)
    # test ._delete logic
    leaf0 = siter.leafFromLeafer(leafers['01000000'])
    leaf1 = siter.leafFromLeafer(leafers['10000000'])

    # try to delete leaf not in tree
    assert siter._delete(leaf=leaf0, node=siter.root) == None
    assert siter._delete(leaf=leaf1, node=siter.root) == None

    # insert and delete left leaf on empty root
    siter.root = siter._insert(leaf0, siter.root)
    siter.pinLeaf(leaf0.said, leaf0.part)
    assert siter.getNode(siter.root.said)
    rootleft = siter.root
    assert rootleft.said.qb64 != emptyroot.said.qb64

    siter.root = siter._delete(leaf=leaf0, node=siter.root)
    assert siter.getNode(siter.root.said)
    siter.remLeaf(leaf0.said)
    assert siter.root.said.qb64 == emptyroot.said.qb64

    # insert and delete right leaf on empty root
    siter.root = siter._insert(leaf1, siter.root)
    siter.pinLeaf(leaf1.said, leaf1.part)
    rootright = siter.root
    assert rootright.said.qb64 != emptyroot.said.qb64 != rootleft.said.qb64

    siter.root = siter._delete(leaf=leaf1, node=siter.root)
    assert siter.getNode(siter.root.said)
    siter.remLeaf(leaf1.said)
    assert siter.root.said.qb64 == emptyroot.said.qb64

    # siter back to empty
    assert siter.cntNode() == 1
    assert siter.getNode(siter.root.said)
    assert siter.root.said.qb64 == emptyroot.said.qb64

    # ok add enough leaves so have nodes
    leaf2 = siter.leafFromLeafer(leafers['00100000'])
    leaf3 = siter.leafFromLeafer(leafers['11000000'])
    leaf4 = siter.leafFromLeafer(leafers['01100000'])
    leaf5 = siter.leafFromLeafer(leafers['10100000'])

    leaf = siter.insert(leaf=leaf0.part.limb)
    leaf = siter.insert(leaf=leaf1.part.limb)
    leaf = siter.insert(leaf=leaf2.part.limb)
    leaf = siter.insert(leaf=leaf3.part.limb)
    rootA = siter.root
    leaf = siter.insert(leaf=leaf4.part.limb)
    rootB = siter.root
    leaf = siter.insert(leaf=leaf5.part.limb)
    rootC = siter.root

    trace, metrics = siter.trace()
    assert trace == \
    [
        'left#2=00100000@0@root',
        'left#3=01000000@01@0@root',
        'rght#3=01100000@01@0@root',
        'left#3=10000000@10@1@root',
        'rght#3=10100000@10@1@root',
        'rght#2=11000000@1@root'
    ]

    leaf = siter.delete(leaf=leaf5.part.limb)
    assert siter.root.said.qb64 == rootB.said.qb64

    leaf = siter.delete(leaf=leaf4.part.limb)
    assert siter.root.said.qb64 == rootA.said.qb64

    # reinsert in different order to see if get same root as before
    leaf = siter.insert(leaf=leaf5.part.limb)
    leaf = siter.insert(leaf=leaf4.part.limb)
    assert siter.root.said.qb64 == rootC.said.qb64  # get same root as before

    # Test .delete with infoers
    # make infoers and insert so can delete
    count = 8
    infoers = {}
    for i in range(0, count):
        key = f"info_{i:04x}"
        val = Noncer(ser=key.encode(), code=code)
        infoers[key] = val

    vals = list(infoers.values())
    roots = deque()  # roots after every insert

    siter = Siter(tuid=tuid, code=code)  # create Siter with known tuid
    roots.appendleft(siter.root)
    for val in vals:  # infoers
        siter.insert(val)
        roots.appendleft(siter.root)

    assert siter.cntLeaf() == count
    assert siter.cntNode() == count - 1

    leaves = []
    roots.popleft()
    vals.reverse()  # delete in opposite order of insert
    for val in vals:
        leaves.append(siter.delete(val))
        assert roots.popleft().said.qb64 == siter.root.said.qb64

    assert siter.cntLeaf() == 0
    assert siter.cntNode() == 1

    for leaf, val in zip(leaves, vals):
        assert leaf.said.qb64 == siter.leafFromInfoer(val).said.qb64

    """Done Test"""


def test_shake():
    """Test .shake method of Siter"""
    code = DigDex.Blake3_256
    tuid = '0ACiicCYoKAqao8qDdnlFVrY'

    # make infoers
    count = 8
    infoers = {}
    for i in range(0, count):
        key = f"info_{i:04x}"
        val = Noncer(ser=key.encode(), code=code)
        infoers[key] = val

    infoersqb64 = {key: val.qb64 for key, val in infoers.items()}
    assert infoersqb64 == \
    {
        'info_0000': 'EPEyrH2H4BwnYnoBMa1f_BgOUGkjbgb4401f74WkXiq9',
        'info_0001': 'EBg0nWFi_-_5S_qmdHAMuHEN5S5lR3BWRmX9q27O8Sdj',
        'info_0002': 'EBnVf13snqclzWJ6TRZJ2IpBu_YlHBMD0v4urifXoCNF',
        'info_0003': 'ECwvvGbzhpdbKnM-PCYaDFi984QYP5jH_1nto6O8xSzR',
        'info_0004': 'EHFqFW8w0TUZTs53RdI5CH5nLMGDN_laoKTqJd444tK-',
        'info_0005': 'EPgOUHTHcRHuY4uaQ2UMr0SgWWe_i8Vw0LX4tGmNpbCm',
        'info_0006': 'ENlDE5eJ-HfSSdURrQ8P313-ymKScOeadQEc7T6GSqHj',
        'info_0007': 'EAkFX_ou2tauGDzxd7rRGehYiq3xRjL5TW7wVzDQ6TAe'
    }

    vals = list(infoers.values())
    siter = Siter(tuid=tuid, code=code)  # create Siter with known tuid
    for val in vals:  # infoers
        siter.insert(info=val)

    assert siter.cntLeaf() == count
    assert siter.cntNode() == count - 1

    # test with FullLeaf
    leaves = siter.shake()  # default top is root
    assert len(leaves) == siter.cntLeaf() + 1 == count + 1
    assert isinstance(leaves[0], Treeage)
    treeage = leaves.popleft()
    assert treeage.tuid == siter.tuider
    assert treeage.root == siter.root.said
    assert treeage.root.code == siter.code

    for leaf in leaves:
        assert isinstance(leaf, FullLeaf)

    limbs = [f"{leaf.limb.num:064x}" for leaf in leaves]
    # note lexocographic order
    assert limbs == \
    [
        '0ee8fc4bd560627e1ba3e33ed4072944baf8e933fdc743c32ccf0c8a3d033f09',
        '3d05ff9c14164230252336772735e5207854ab1299354943b385bbf49757cda6',
        '77e35efae9259e8ae736742eea02125cca5f8d128043dd48fb659e501c8dfa70',
        '7ffd88672ca59d90ccfc95ab3a04fe0fbe72ccbbb308ef6d689ae5e901e3266e',
        'c0f2ebb06d504f2db08af969e214ca0684f7d2f7871fd3f60e1d80067d29c76b',
        'e1140255cba4a5b5094fdd7a92a6e4bd6900fb1200daa06b1176915af9cd0f39',
        'efd2967d7e1f40a10aaae753fddb640a890d21f025594e1407f2587ab7dccd3a',
        'f6d55301eacd40026ae43df53bffb7c07f69073d15f35a573363e4664b61cdf8'
    ]


    saids = [leaf.said.qb64 for leaf in leaves]
    assert saids == \
    [
        'EPFA7TpL4woxbIRKdxJ2-_v2QlrO1Zc9YpqkMC8OmqEg',
        'EJrK2x7ojZE3vo4cCkTzDTyGJyZTqxa15BHv_QQu5Od0',
        'EGIK6F3HdaSH-MAaMV1fiE6nixkNPyoE0g6rP9LZOO8x',
        'EMs__9vLhHjMPVJE9_A9RXpbpdcm_038adcBqmk44aHr',
        'EAg8rh4JTPDkkqlGcOJ4tAFWc-2NDttU4Fx0JFVrVH6k',
        'EBEhinYWICSacLzrFrbGBoZX1VaEZBz50-0vuSAKRS9E',
        'ELLHZlyYW_se8wUIqFQDO15X2DnAFmNZTcwN_2iDEUuD',
        'EA7Xgl10wbxYKC8VQ5R6ERNT9TABtSaRmL6fyCE6oAU1'
    ]

    # test with compact PartLeaf
    leaves = siter.shake(full=False)  # default top is root
    assert len(leaves) == siter.cntLeaf() + 1 == count + 1
    assert isinstance(leaves[0], Treeage)
    treeage = leaves.popleft()
    assert treeage.tuid == siter.tuider
    assert treeage.root == siter.root.said
    assert treeage.root.code == siter.code

    for leaf in leaves:
        assert isinstance(leaf, PartLeaf)

    limbs = [f"{leaf.limb.num:064x}" for leaf in leaves]
    # note lexocographic order
    assert limbs == \
    [
        '0ee8fc4bd560627e1ba3e33ed4072944baf8e933fdc743c32ccf0c8a3d033f09',
        '3d05ff9c14164230252336772735e5207854ab1299354943b385bbf49757cda6',
        '77e35efae9259e8ae736742eea02125cca5f8d128043dd48fb659e501c8dfa70',
        '7ffd88672ca59d90ccfc95ab3a04fe0fbe72ccbbb308ef6d689ae5e901e3266e',
        'c0f2ebb06d504f2db08af969e214ca0684f7d2f7871fd3f60e1d80067d29c76b',
        'e1140255cba4a5b5094fdd7a92a6e4bd6900fb1200daa06b1176915af9cd0f39',
        'efd2967d7e1f40a10aaae753fddb640a890d21f025594e1407f2587ab7dccd3a',
        'f6d55301eacd40026ae43df53bffb7c07f69073d15f35a573363e4664b61cdf8'
    ]


    # make infoers
    count = 16
    infoers = {}
    for i in range(0, count):
        key = f"info_{i:04x}"
        val = Noncer(ser=key.encode(), code=code)
        infoers[key] = val

    vals = list(infoers.values())
    siter = Siter(tuid=tuid, code=code)  # create Siter with known tuid
    for val in vals:
        siter.insert(info=val)

    assert siter.cntLeaf() == count
    assert siter.cntNode() == count - 1

    # test with FullLeaf
    leaves = siter.shake()  # default top is root
    assert len(leaves) == siter.cntLeaf() + 1 == count + 1
    assert isinstance(leaves[0], Treeage)
    treeage = leaves.popleft()
    assert treeage.tuid == siter.tuider
    assert treeage.root == siter.root.said
    assert treeage.root.code == siter.code
    for leaf in leaves:
        assert isinstance(leaf, FullLeaf)

    limbs = [f"{leaf.limb.num:064x}" for leaf in leaves]
    # note lexocographic order
    assert limbs == \
    [
        '0263582df23879fa6486a0c8d831effb89528d72ad6055f22a9cded6451b9cb4',
        '0ee8fc4bd560627e1ba3e33ed4072944baf8e933fdc743c32ccf0c8a3d033f09',
        '14cf8bf483f2bbae9c850d20cc5d436a40e3482d095d8800db75136c617c19d5',
        '3d05ff9c14164230252336772735e5207854ab1299354943b385bbf49757cda6',
        '54de11a15c2391507d68c3713a72cc9d89369ef3e8d021604fe64728d6ab41d3',
        '77e35efae9259e8ae736742eea02125cca5f8d128043dd48fb659e501c8dfa70',
        '7ffd88672ca59d90ccfc95ab3a04fe0fbe72ccbbb308ef6d689ae5e901e3266e',
        '86d0cafbc61585b7d1ecf47af35497395d86794cd3f7a95dc8572435b357053c',
        'ab2d66050285f4205426844954fb8bc2f38fa7677a4d499d28b46110ffd91be2',
        'c0f2ebb06d504f2db08af969e214ca0684f7d2f7871fd3f60e1d80067d29c76b',
        'c7c8ffeffc65f6e648072c13c7422b65c795aa03a75bd2a979e7b59493ddc350',
        'ca447728fee84fca4e1e4c87fcf7d3fe9163ae5a1781b50472ae9c018ff507f0',
        'e1140255cba4a5b5094fdd7a92a6e4bd6900fb1200daa06b1176915af9cd0f39',
        'efd2967d7e1f40a10aaae753fddb640a890d21f025594e1407f2587ab7dccd3a',
        'f6d55301eacd40026ae43df53bffb7c07f69073d15f35a573363e4664b61cdf8',
        'ff13ffbee64b1e8988756eea05a46d9ccba7002f57b0530c7ecf9b0abf134db4'
    ]

    saids = [leaf.said.qb64 for leaf in leaves]
    assert saids == \
    [
        'EHLkRBOMblTAuXRStEHLg_Cu36v_atm_VoCj6Ip8ZI4A',
        'EPFA7TpL4woxbIRKdxJ2-_v2QlrO1Zc9YpqkMC8OmqEg',
        'EIhZwNg1hmuf5a14k61PzSKUtkdFQgltn4daMSz2fHk6',
        'EJrK2x7ojZE3vo4cCkTzDTyGJyZTqxa15BHv_QQu5Od0',
        'EJfnI4fpbAhXzfKsf5cBaAj2TwyyxHDX_xLB7qdsCF9a',
        'EGIK6F3HdaSH-MAaMV1fiE6nixkNPyoE0g6rP9LZOO8x',
        'EMs__9vLhHjMPVJE9_A9RXpbpdcm_038adcBqmk44aHr',
        'EETJjOj4l6ycPCRlcfLRmzgMYh7Df_yEx8YqkIaEA3Wd',
        'EG8sNiYqaQYrKuumsp6n_XET5vsaCZjD2ubHsfvcUbRt',
        'EAg8rh4JTPDkkqlGcOJ4tAFWc-2NDttU4Fx0JFVrVH6k',
        'EOxe-vI0_qnrzNT9VGcYj0EXRaDVHupYHSdA9tc9LTn1',
        'EFmFYy0dUaQWHM98Guv8b_NutzDjBA3AyZRWHAkhQAEY',
        'EBEhinYWICSacLzrFrbGBoZX1VaEZBz50-0vuSAKRS9E',
        'ELLHZlyYW_se8wUIqFQDO15X2DnAFmNZTcwN_2iDEUuD',
        'EA7Xgl10wbxYKC8VQ5R6ERNT9TABtSaRmL6fyCE6oAU1',
        'EJ7hW-IYOX6bgm0NONatsoqNFHQHLvxJkfqM854yx51V'
    ]

    # test with compact PartLeaf
    leaves = siter.shake(full=False)  # default top is root
    assert len(leaves) == siter.cntLeaf() + 1 == count + 1
    assert isinstance(leaves[0], Treeage)
    treeage = leaves.popleft()
    assert treeage.tuid == siter.tuider
    assert treeage.root == siter.root.said
    assert treeage.root.code == siter.code

    for leaf in leaves:
        assert isinstance(leaf, PartLeaf)

    limbs = [f"{leaf.limb.num:064x}" for leaf in leaves]
    # note lexocographic order
    assert limbs == \
    [
        '0263582df23879fa6486a0c8d831effb89528d72ad6055f22a9cded6451b9cb4',
        '0ee8fc4bd560627e1ba3e33ed4072944baf8e933fdc743c32ccf0c8a3d033f09',
        '14cf8bf483f2bbae9c850d20cc5d436a40e3482d095d8800db75136c617c19d5',
        '3d05ff9c14164230252336772735e5207854ab1299354943b385bbf49757cda6',
        '54de11a15c2391507d68c3713a72cc9d89369ef3e8d021604fe64728d6ab41d3',
        '77e35efae9259e8ae736742eea02125cca5f8d128043dd48fb659e501c8dfa70',
        '7ffd88672ca59d90ccfc95ab3a04fe0fbe72ccbbb308ef6d689ae5e901e3266e',
        '86d0cafbc61585b7d1ecf47af35497395d86794cd3f7a95dc8572435b357053c',
        'ab2d66050285f4205426844954fb8bc2f38fa7677a4d499d28b46110ffd91be2',
        'c0f2ebb06d504f2db08af969e214ca0684f7d2f7871fd3f60e1d80067d29c76b',
        'c7c8ffeffc65f6e648072c13c7422b65c795aa03a75bd2a979e7b59493ddc350',
        'ca447728fee84fca4e1e4c87fcf7d3fe9163ae5a1781b50472ae9c018ff507f0',
        'e1140255cba4a5b5094fdd7a92a6e4bd6900fb1200daa06b1176915af9cd0f39',
        'efd2967d7e1f40a10aaae753fddb640a890d21f025594e1407f2587ab7dccd3a',
        'f6d55301eacd40026ae43df53bffb7c07f69073d15f35a573363e4664b61cdf8',
        'ff13ffbee64b1e8988756eea05a46d9ccba7002f57b0530c7ecf9b0abf134db4'
    ]


    """Done Test"""



def test_prove_verify():
    """Test Siter.proof and Siter.verify methods"""
    code = DigDex.Blake3_256
    tuid = '0ACiicCYoKAqao8qDdnlFVrY'
    siter = Siter(tuid=tuid, code=code)  # create Siter with known tuid and code

    # create infoers to build tree
    infoers = {f"info_{i:04x}": Noncer(ser=f"info_{i:04x}".encode(), code=code)
                                                            for i in range(16)}
    infoersqb64 = {key: val.qb64 for key, val in infoers.items()}
    assert infoersqb64 == \
    {
        'info_0000': 'EPEyrH2H4BwnYnoBMa1f_BgOUGkjbgb4401f74WkXiq9',
        'info_0001': 'EBg0nWFi_-_5S_qmdHAMuHEN5S5lR3BWRmX9q27O8Sdj',
        'info_0002': 'EBnVf13snqclzWJ6TRZJ2IpBu_YlHBMD0v4urifXoCNF',
        'info_0003': 'ECwvvGbzhpdbKnM-PCYaDFi984QYP5jH_1nto6O8xSzR',
        'info_0004': 'EHFqFW8w0TUZTs53RdI5CH5nLMGDN_laoKTqJd444tK-',
        'info_0005': 'EPgOUHTHcRHuY4uaQ2UMr0SgWWe_i8Vw0LX4tGmNpbCm',
        'info_0006': 'ENlDE5eJ-HfSSdURrQ8P313-ymKScOeadQEc7T6GSqHj',
        'info_0007': 'EAkFX_ou2tauGDzxd7rRGehYiq3xRjL5TW7wVzDQ6TAe',
        'info_0008': 'EAnGd4LBqVE3WahAIyUv9bVjP_iCVx8HFs9BlhWxLAaa',
        'info_0009': 'ENedSCupUwuEVTW80mw4FVY4Der5wF8jaYFAaFMGMFD1',
        'info_000a': 'EDutYkYEq02bANrsWWWhfNylWHWxCCPtKKlV5es6bEXt',
        'info_000b': 'EEFzMPXyGxSdb7ogrxQle1M8FMATatdgg4jsmZRlSyHh',
        'info_000c': 'EOUEu55gf2tZBkG0L3la5wQ7t-1HTpwUPFPbDV5BcEXe',
        'info_000d': 'EAGaqrvDEfasmdvy5_RajoV7r9ZwYTkQekaekVk8yBZv',
        'info_000e': 'EBLmt_4Xj-zsnpozq8FBn-sdeHraFon0iILCGraDZDuh',
        'info_000f': 'EIc1hX3Ithl24BsE8yLA7tTIKv7o36Fe7qkAr08t0b2t'
    }

    # build tree from subset of infoers using .insert
    items = list(infoers.items())
    leaves = {}
    for i in range(2, 14):
        infoer = items[i][1]
        leaf = siter.insert(infoer)
        leaves[items[i][0]] = leaf

    # qb64 of limbs of leaves so can see path
    leavesqb64 =  {key: val.part.limb.qb64 for key, val in leaves.items()}
    assert leavesqb64 == \
    {
        'info_0002': 'EPbVUwHqzUACauQ99Tv_t8B_aQc9FfNaVzNj5GZLYc34',
        'info_0003': 'EO_Sln1-H0ChCqrnU_3bZAqJDSHwJVlOFAfyWHq33M06',
        'info_0004': 'ED0F_5wUFkIwJSM2dyc15SB4VKsSmTVJQ7OFu_SXV82m',
        'info_0005': 'EH_9iGcspZ2QzPyVqzoE_g--csy7swjvbWia5ekB4yZu',
        'info_0006': 'EOEUAlXLpKW1CU_depKm5L1pAPsSANqgaxF2kVr5zQ85',
        'info_0007': 'EHfjXvrpJZ6K5zZ0LuoCElzKX40SgEPdSPtlnlAcjfpw',
        'info_0008': 'EP8T_77mSx6JiHVu6gWkbZzLpwAvV7BTDH7Pmwq_E020',
        'info_0009': 'EKstZgUChfQgVCaESVT7i8Lzj6dnek1JnSi0YRD_2Rvi',
        'info_000a': 'EFTeEaFcI5FQfWjDcTpyzJ2JNp7z6NAhYE_mRyjWq0HT',
        'info_000b': 'EAJjWC3yOHn6ZIagyNgx7_uJUo1yrWBV8iqc3tZFG5y0',
        'info_000c': 'EMpEdyj-6E_KTh5Mh_z30_6RY65aF4G1BHKunAGP9Qfw',
        'info_000d': 'EBTPi_SD8ruunIUNIMxdQ2pA40gtCV2IANt1E2xhfBnV'
    }

    # make some proofs from infoers
    key = 'info_0002'
    proof, kind = siter.prove(infoers[key])
    assert kind
    assert len(proof) == 7
    assert proof[1].said.qb64 == siter.root.said.qb64  # top is root
    assert proof[-1].said.qb64 == leaves[key].said.qb64  # bottom is leaf from infoer

    assert Siter.verify(proof, kind)  # root and leaf default extract from proof
    assert Siter.verify(proof, kind, root=siter.root, leaf=leaves[key], tuid=tuid)
    assert not Siter.verify(proof, not kind)  # verify with opposite kind

    key = 'info_0007'
    proof, kind = siter.prove(infoers[key])
    assert kind
    assert len(proof) == 6
    assert proof[1].said.qb64 == siter.root.said.qb64  # top is root
    assert proof[-1].said.qb64 == leaves[key].said.qb64  # bottom is leaf from infoer

    assert Siter.verify(proof, kind)  # root and leaf default extract from proof
    assert Siter.verify(proof, kind, root=siter.root.said,
                        leaf=leaves[key].part.limb, tuid=Noncer(qb64=tuid))
    assert not Siter.verify(proof, not kind)  # verify with opposite kind

    # Test bad proof by giving node invalid span
    badnode = proof[1]._replace(span=Number(num=256))
    assert badnode.span.num == 256
    badnode = Siter.saidify(badnode, code=badnode.said.code)
    badproof = list(proof)
    badproof[1] = badnode
    newroot = proof[1]._replace(right=badnode.said)
    newroot = Siter.saidify(newroot, code=newroot.said.code)
    badproof[1] = newroot
    assert badnode.said.qb64 == newroot.right.qb64
    assert Siter.verify(badproof, kind) is None

    # test bad proof by giving root invalid span
    badroot = proof[1]._replace(span=Number(num=1))
    badroot = Siter.saidify(badroot, code=badroot.said.code)
    badproof = list(proof)
    badproof[1] = badroot
    assert Siter.verify(badproof, kind) is None

    # test bad proof by giving node different tuid than tree wide
    badtuid = Noncer(nonce='0ACYoKAqao8qDdnlFVrYCiic')
    badnode = proof[2]
    badnode = badnode._replace(tuid=badtuid)
    badnode = Siter.saidify(badnode, code=badnode.said.code)
    badproof = list(proof)
    badproof[2] = badnode
    newroot = proof[1]._replace(right=badnode.said)
    newroot = Siter.saidify(newroot, code=newroot.said.code)
    badproof[1] = newroot
    assert badnode.tuid.qb64 != newroot.tuid.qb64
    assert Siter.verify(badproof, kind) is None

    # test bad proof by giving node different said digest code than tree wide
    badnode = proof[1]
    assert DigDex.Blake2b_256 != badnode.said.code
    badnode = Siter.saidify(badnode, code=DigDex.Blake2b_256)
    badproof = list(proof)
    badproof[2] = badnode
    newroot = proof[1]._replace(right=badnode.said)
    newroot = Siter.saidify(newroot, code=newroot.said.code)
    badproof[1] = newroot
    assert badnode.said.code != newroot.said.code
    assert Siter.verify(badproof, kind) is None

    # test bad proof by giving node different limb digest code than tree wide
    badnode = proof[2]
    assert DigDex.Blake2b_256 != badnode.limb.code
    limber = Noncer(num=badnode.limb.num, code=DigDex.Blake2b_256)
    badnode = badnode._replace(limb=limber)
    badnode = Siter.saidify(badnode, code=badnode.said.code)
    badproof = list(proof)
    badproof[2] = badnode
    newroot = proof[1]._replace(right=badnode.said)
    newroot = Siter.saidify(newroot, code=newroot.said.code)
    badproof[1] = newroot
    assert badnode.said.code == newroot.said.code
    assert badnode.limb.code != newroot.said.code
    assert Siter.verify(badproof, kind) is None

    # test bad proof by giving leaf different said digest code than tree wide
    badleaf = proof[4]  # last is leaf
    assert DigDex.Blake2b_256 != badleaf.said.code
    badleaf = Siter.saidify(badleaf, code=DigDex.Blake2b_256)
    badproof = list(proof)
    badproof[4] = badleaf
    node = proof[3]._replace(right=badleaf.said)
    node = Siter.saidify(node, code=node.said.code)
    badproof[3] = node
    node = proof[2]._replace(right=node.said)
    node = Siter.saidify(node, code=node.said.code)
    badproof[2] = node
    root = proof[1]._replace(right=node.said)
    root = Siter.saidify(root, code=root.said.code)
    badproof[1] = root
    assert badleaf.said.code != root.said.code
    assert Siter.verify(badproof, kind) is None

    # test bad proof by giving leaf different limb digest code than tree wide
    badleaf = proof[len(proof)-1]
    assert DigDex.Blake2b_256 != badleaf.limb.code
    limber = Noncer(num=badleaf.limb.num, code=DigDex.Blake2b_256)
    badleaf = badleaf._replace(limb=limber)
    badleaf = Siter.saidify(badleaf, code=badleaf.said.code)
    badproof = list(proof)
    badproof[len(proof)-1] = badleaf
    root = proof[1]
    assert badleaf.said.code == root.said.code
    assert badleaf.limb.code != root.said.code
    assert Siter.verify(badproof, kind) is None

    # test inclusion with compact proofs using PartNode and PartLeaf
    key = 'info_0007'
    proof, kind = siter.prove(infoers[key], full=False)  # compact proof
    assert kind
    assert len(proof) == 6  # includes proofage
    assert isinstance(proof[0], Proofage)
    assert proof[0].tuid.qb64 == siter.tuider.qb64
    assert proof[0].root.qb64 == siter.root.said.qb64
    assert proof[0].root.code == siter.code
    assert proof[0].kind.truth == kind

    assert Siter.verify(proof, kind)  # root and leaf default extract from proof
    assert Siter.verify(proof, kind, root=siter.root.said,
                                     leaf=leaves[key].part.limb, tuid=tuid)
    assert not Siter.verify(proof, not kind)  # verify with opposite kind

    key = 'info_000d'
    proof, kind = siter.prove(infoers[key])
    assert kind
    assert len(proof) == 6
    assert proof[1].said.qb64 == siter.root.said.qb64  # top is root
    assert proof[-1].said.qb64 == leaves[key].said.qb64  # bottom is leaf from infoer

    assert Siter.verify(proof, kind)  # root and leaf default extract from proof
    assert Siter.verify(proof, kind, root=siter.root.said.qb64,
                        leaf=leaves[key].part.limb.qb64, tuid=Noncer(qb64=tuid))
    assert not Siter.verify(proof, not kind)  # verify with opposite kind

    # test all leaves
    for key in leaves.keys():
        proof, kind = siter.prove(infoers[key])
        assert proof[-1].said.qb64 == leaves[key].said.qb64  # bottom is leaf from infoer
        assert Siter.verify(proof, kind)

    # make exclusion proof
    key = 'info_0000'  # key not in leaves
    infoer = infoers[key]
    leaf = siter.leafFromInfoer(infoer)
    proof, kind = siter.prove(infoer)
    assert not kind
    assert proof[1].said.qb64 == siter.root.said.qb64
    assert len(proof) == 6  # bottom + target when exclusion
    assert proof[-1].said.qb64 == leaf.said.qb64  # exclusion so last is target
    assert proof[-2].said.qb64 != leaf.said.qb64  # different said bottom

    assert Siter.verify(proof, kind)
    assert not Siter.verify(proof, not kind)  # verify with opposite kind

    # make exclusion with compact proofs using PartNode and PartLeaf
    key = 'info_0000'  # key not in leaves
    infoer = infoers[key]
    leaf = siter.leafFromInfoer(infoer)
    proof, kind = siter.prove(infoer, full=False)  # compact proof
    assert not kind
    assert len(proof) == 6  # proofage + bottom + target when exclusion
    assert isinstance(proof[0], Proofage)
    assert proof[0].tuid.qb64 == siter.tuider.qb64
    assert proof[0].root.qb64 == siter.root.said.qb64
    assert proof[0].root.code == siter.code
    assert proof[0].kind.truth == kind

    assert Siter.verify(proof, kind)
    assert not Siter.verify(proof, not kind)  # verify with opposite kind

    # test exclusion with empty siter
    siter = Siter(tuid=tuid, code=code)  # create Siter with known tuid and code
    proof, kind = siter.prove(infoer)
    assert not kind
    assert proof[1].said.qb64 == siter.root.said.qb64
    assert len(proof) == 3  # so root + target  when exclusion
    assert proof[-1].said.qb64 == leaf.said.qb64  # exclusion so last is target
    assert proof[-2].said.qb64 != leaf.said.qb64  # different said root at bottom

    assert Siter.verify(proof, kind)
    assert not Siter.verify(proof, not kind)  # verify with opposite kind

    # add leaf to root
    siter.insert(infoers['info_0003'])  # limb starts with 0
    infoer = infoers['info_000f' ]  # key not in leaves
    leaf = siter.leafFromInfoer(infoer)
    proof, kind = siter.prove(infoer)
    assert not kind
    assert proof[1].said.qb64 == siter.root.said.qb64
    assert len(proof) == 4  # so root plus target  when exclusion
    assert proof[-1].said.qb64 == leaf.said.qb64  # exclusion so last is target
    assert proof[-2].said.qb64 != leaf.said.qb64  # different said root at bottom
    assert siter.cntLeaf() == 1
    assert siter.cntNode() == 1

    assert Siter.verify(proof, kind)
    assert not Siter.verify(proof, not kind)  # verify with opposite kind

    infoer = infoers['info_0000' ]  # key not in leaves
    leaf = siter.leafFromInfoer(infoer)
    proof, kind = siter.prove(infoer)
    assert not kind
    assert proof[1].said.qb64 == siter.root.said.qb64
    assert len(proof) == 4  # so root plus node plus target  when exclusion
    assert proof[-1].said.qb64 == leaf.said.qb64  # exclusion so last is target
    assert proof[-2].said.qb64 != leaf.said.qb64  # different said root at bottom
    assert siter.cntLeaf() == 1
    assert siter.cntNode() == 1

    assert Siter.verify(proof, kind)
    assert not Siter.verify(proof, not kind)  # verify with opposite kind

    # add another leaf to root
    siter.insert(infoers['info_000b'])

    infoer = infoers['info_000f' ]  # key not in leaves
    leaf = siter.leafFromInfoer(infoer)
    proof, kind = siter.prove(infoer)
    assert not kind
    assert proof[1].said.qb64 == siter.root.said.qb64
    assert len(proof) == 4  # so root when exclusion
    assert proof[-1].said.qb64 == leaf.said.qb64  # exclusion so last is target
    assert proof[-2].said.qb64 != leaf.said.qb64  # different said root at bottom
    assert siter.cntLeaf() == 2
    assert siter.cntNode() == 1

    assert Siter.verify(proof, kind)
    assert not Siter.verify(proof, not kind)  # verify with opposite kind

    infoer = infoers['info_0000' ]  # key not in leaves
    proof, kind = siter.prove(infoer)
    leaf = siter.leafFromInfoer(infoer)
    assert not kind
    assert proof[1].said.qb64 == siter.root.said.qb64
    assert len(proof) == 4  # so root when exclusion
    assert proof[-1].said.qb64 == leaf.said.qb64  # exclusion so last is target
    assert proof[-2].said.qb64 != leaf.said.qb64  # different said root at bottom
    assert siter.cntLeaf() == 2
    assert siter.cntNode() == 1

    assert Siter.verify(proof, kind)
    assert not Siter.verify(proof, not kind)  # verify with opposite kind

    # build tree from leaves from leafers (leaf limbers) directly using .insert
    leafers = setup_leafer_vectors(code=code)

    # setup leaves from leafers
    leaves = {key: siter.leafFromLeafer(val) for key, val in leafers.items()}
    # qb64 of limbs of leaves so can see paths
    leavesqb64 = {key: val.part.limb.qb64 for key, val in leaves.items()}
    assert leavesqb64 == \
    {
        '00000000': 'EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '00010000': 'EBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '00100000': 'ECAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '00110000': 'EDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '01000000': 'EEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '01010000': 'EFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '01100000': 'EGAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '01110000': 'EHAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '10000000': 'EIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '10010000': 'EJAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '10100000': 'EKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '10110000': 'ELAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '11000000': 'EMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '11010000': 'ENAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '11100000': 'EOAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '11110000': 'EPAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '00001000': 'EAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        '11111111': 'EP__________________________________________'
    }


    # build tree from leaves using ._insert
    siter = Siter(tuid=tuid, code=code)  # create Siter with known tuid and code

    items = list(leaves.items())
    for i in range(2, 14):
        leaf = items[i][1]
        siter.root = siter._insert(leaf, siter.root)
        siter.pinLeaf(leaf.said, leaf.part)

    # now create some proofs using leafers
    key = '00100000'
    proof, kind = siter.prove(leaf=leafers[key])
    assert kind
    assert len(proof) == 5
    assert proof[1].said.qb64 == siter.root.said.qb64  # top is root
    assert proof[-1].said.qb64 == leaves[key].said.qb64  # bottom is leaf

    assert Siter.verify(proof, kind)
    assert not Siter.verify(proof, not kind)  # verify with opposite kind


    key = '10000000'
    proof, kind = siter.prove(leaf=leafers[key])
    assert kind
    assert len(proof) == 6
    assert proof[1].said.qb64 == siter.root.said.qb64  # top is root
    assert proof[-1].said.qb64 == leaves[key].said.qb64  # bottom is leaf

    assert Siter.verify(proof, kind)
    assert not Siter.verify(proof, not kind)  # verify with opposite kind

    # now create exclusion proof
    key = '00010000'
    proof, kind = siter.prove(leaf=leafers[key])
    assert not kind
    assert len(proof) == 5
    assert proof[1].said.qb64 == siter.root.said.qb64  # top is root
    assert proof[-1].said.qb64 == leaves[key].said.qb64  # exclusion last is leaf
    assert proof[-2].said.qb64 != leaf.said.qb64  # different said of bottom

    assert Siter.verify(proof, kind)
    assert not Siter.verify(proof, not kind)  # verify with opposite kind

    # now test all inserted leaves
    for i in range(2, 14):
        leaf = items[i][1]
        proof, kind = siter.prove(leaf=leaf)
        assert kind
        assert proof[-1].said.qb64 == leaf.said.qb64  # bottom is leaf
        assert Siter.verify(proof, kind)
        assert not Siter.verify(proof, not kind)  # verify with opposite kind

    # now test all inserted leaves again but with qb64 for leaf
    for i in range(2, 14):
        leaf = items[i][1]
        proof, kind = siter.prove(leaf=leaf.part.limb.qb64)
        assert kind
        assert proof[-1].said.qb64 == leaf.said.qb64  # bottom is leaf
        assert Siter.verify(proof, kind)
        assert not Siter.verify(proof, not kind)  # verify with opposite kind


    # now serialize proof with proofage in front to indicate that its a proof
    # and kind of proof

    """Done Test"""


def test_struct_suber_store():
    """Test Siter with persistant store StructSuber

    """
    code = DigDex.Blake3_256


    with openLMDB() as db:
        assert isinstance(db, LMDBer)
        assert db.name == "test"
        assert db.opened

        suber = StructSuber(db=db, subkey='sits.')
        assert isinstance(suber, StructSuber)
        assert not suber.sdb.flags()["dupsort"]
        assert suber.clan is None
        assert not suber.strict

        # create Siter with store StructSuber
        tuid = '0ACiicCYoKAqao8qDdnlFVrY'
        siter = Siter(tuid=tuid, code=code, store=suber)
        assert siter.tuider.qb64 == tuid
        assert siter.code == code
        assert siter.store == suber
        assert siter.root.part.span.num == 0
        assert siter.root.part.limb.num == 0


        # make infoers
        count = 8
        infoers = {}
        for i in range(0, count):
            key = f"info_{i:04x}"
            val = Noncer(ser=key.encode(), code=code)
            infoers[key] = val

        infoersqb64 = {key: val.qb64 for key, val in infoers.items()}
        assert infoersqb64 == \
        {
            'info_0000': 'EPEyrH2H4BwnYnoBMa1f_BgOUGkjbgb4401f74WkXiq9',
            'info_0001': 'EBg0nWFi_-_5S_qmdHAMuHEN5S5lR3BWRmX9q27O8Sdj',
            'info_0002': 'EBnVf13snqclzWJ6TRZJ2IpBu_YlHBMD0v4urifXoCNF',
            'info_0003': 'ECwvvGbzhpdbKnM-PCYaDFi984QYP5jH_1nto6O8xSzR',
            'info_0004': 'EHFqFW8w0TUZTs53RdI5CH5nLMGDN_laoKTqJd444tK-',
            'info_0005': 'EPgOUHTHcRHuY4uaQ2UMr0SgWWe_i8Vw0LX4tGmNpbCm',
            'info_0006': 'ENlDE5eJ-HfSSdURrQ8P313-ymKScOeadQEc7T6GSqHj',
            'info_0007': 'EAkFX_ou2tauGDzxd7rRGehYiq3xRjL5TW7wVzDQ6TAe'
        }
        vals = list(infoers.values())
        for val in vals:  # infoers
            siter.insert(val)

        assert siter.cntLeaf() == count
        assert siter.cntNode() == count - 1

        trace, metrics = siter.trace(terse=False)
        assert trace == \
        [
            'left#3=ee8fc4bd560627e1ba3e33ed4072944baf8e933fdc743c32ccf0c8a3d033f09@s2:b.00@s1:b.0@root',
            'rght#3=3d05ff9c14164230252336772735e5207854ab1299354943b385bbf49757cda6@s2:b.00@s1:b.0@root',
            'left#3=77e35efae9259e8ae736742eea02125cca5f8d128043dd48fb659e501c8dfa70@s4:b.0111@s1:b.0@root',
            'rght#3=7ffd88672ca59d90ccfc95ab3a04fe0fbe72ccbbb308ef6d689ae5e901e3266e@s4:b.0111@s1:b.0@root',
            'left#2=c0f2ebb06d504f2db08af969e214ca0684f7d2f7871fd3f60e1d80067d29c76b@s2:b.11@root',
            'left#4=e1140255cba4a5b5094fdd7a92a6e4bd6900fb1200daa06b1176915af9cd0f39@s4:b.1110@s3:b.111@s2:b.11@root',
            'rght#4=efd2967d7e1f40a10aaae753fddb640a890d21f025594e1407f2587ab7dccd3a@s4:b.1110@s3:b.111@s2:b.11@root',
            'rght#3=f6d55301eacd40026ae43df53bffb7c07f69073d15f35a573363e4664b61cdf8@s3:b.111@s2:b.11@root'
        ]
        assert metrics == \
        {
            'depthmax': 4,
            'depthmin': 2,
            'depthsum': 25,
            'depthave': 3.125,
            'leafcount': 8
        }
        assert math.log2(metrics['leafcount']) == 3.0

        leaf2 = siter.leafFromInfoer(infoers['info_0002'])
        assert siter.delete(leaf=leaf2, strict=2)

        leaf3 = siter.leafFromInfoer(infoers['info_0003'])
        assert siter.delete(leaf=leaf3)

        assert siter.cntLeaf() == 6
        assert siter.cntNode() == 5

        leafs = [leafage for (saider, leafage) in siter.getLeafItemIter()]  # just values
        assert len(leafs) == 6

        nodes = [nodage for (saider, nodage) in siter.getNodeItemIter()]  # just values
        assert len(nodes) == 5


        # test metrics same database but different siter with differen tuid
        # create Siter with store StructSuber
        #tuid = Noncer(nonce=None).qb64
        tuid = '0AC1n_H145R9vJf1XK3TBphn'
        siter = Siter(tuid=tuid, code=code, store=suber)  # same suber different tuid
        assert siter.tuider.qb64 == tuid
        assert siter.code == code
        assert siter.store == suber
        assert siter.root.part.span.num == 0
        assert siter.root.part.limb.num == 0
        assert siter.cntNode() == 1  # only root
        assert siter.cntLeaf() == 0


        # make infoers
        count = 64
        infoers = {}
        for i in range(0, count):
            key = f"info_{i:04x}"
            val = Noncer(ser=key.encode(), code=code)
            infoers[key] = val

        vals = list(infoers.values())
        for val in vals:
            siter.insert(val)

        leaves, metrics = siter.trace(terse=False, leafive=False)
        assert not leaves
        assert metrics == \
        {
            'depthmax': 8,
            'depthmin': 5,
            'depthsum': 406,
            'depthave': 6.34375,
            'leafcount': 64
        }
        assert math.log2(metrics["leafcount"]) == 6.0

    assert not os.path.exists(db.path)
    assert not db.opened
    """Done Test"""


def test_tab_struct_suber_store():
    """Test Siter with persistant store TabStructSuber
    For proofs and tree leaf sets
    """
    code = DigDex.Blake3_256


    with openLMDB() as db:
        assert isinstance(db, LMDBer)
        assert db.name == "test"
        assert db.opened



        suber = StructSuber(db=db, subkey='sits.')
        assert isinstance(suber, StructSuber)
        assert not suber.sdb.flags()["dupsort"]
        assert suber.clan is None
        assert not suber.strict

        # create Siter with store StructSuber
        tuid = '0ACiicCYoKAqao8qDdnlFVrY'
        siter = Siter(tuid=tuid, code=code, store=suber)
        assert siter.tuider.qb64 == tuid
        assert siter.code == code
        assert siter.store == suber
        assert siter.root.part.span.num == 0
        assert siter.root.part.limb.num == 0

        # make infoers
        count = 8
        infoers = {}
        for i in range(0, count):
            key = f"info_{i:04x}"
            val = Noncer(ser=key.encode(), code=code)
            infoers[key] = val

        infoersqb64 = {key: val.qb64 for key, val in infoers.items()}
        assert infoersqb64 == \
        {
            'info_0000': 'EPEyrH2H4BwnYnoBMa1f_BgOUGkjbgb4401f74WkXiq9',
            'info_0001': 'EBg0nWFi_-_5S_qmdHAMuHEN5S5lR3BWRmX9q27O8Sdj',
            'info_0002': 'EBnVf13snqclzWJ6TRZJ2IpBu_YlHBMD0v4urifXoCNF',
            'info_0003': 'ECwvvGbzhpdbKnM-PCYaDFi984QYP5jH_1nto6O8xSzR',
            'info_0004': 'EHFqFW8w0TUZTs53RdI5CH5nLMGDN_laoKTqJd444tK-',
            'info_0005': 'EPgOUHTHcRHuY4uaQ2UMr0SgWWe_i8Vw0LX4tGmNpbCm',
            'info_0006': 'ENlDE5eJ-HfSSdURrQ8P313-ymKScOeadQEc7T6GSqHj',
            'info_0007': 'EAkFX_ou2tauGDzxd7rRGehYiq3xRjL5TW7wVzDQ6TAe'
        }
        vals = list(infoers.values())
        for val in vals:  # infoers
            siter.insert(val)

        assert siter.cntLeaf() == count
        assert siter.cntNode() == count - 1

        trace, metrics = siter.trace(terse=False)
        assert trace == \
        [
            'left#3=ee8fc4bd560627e1ba3e33ed4072944baf8e933fdc743c32ccf0c8a3d033f09@s2:b.00@s1:b.0@root',
            'rght#3=3d05ff9c14164230252336772735e5207854ab1299354943b385bbf49757cda6@s2:b.00@s1:b.0@root',
            'left#3=77e35efae9259e8ae736742eea02125cca5f8d128043dd48fb659e501c8dfa70@s4:b.0111@s1:b.0@root',
            'rght#3=7ffd88672ca59d90ccfc95ab3a04fe0fbe72ccbbb308ef6d689ae5e901e3266e@s4:b.0111@s1:b.0@root',
            'left#2=c0f2ebb06d504f2db08af969e214ca0684f7d2f7871fd3f60e1d80067d29c76b@s2:b.11@root',
            'left#4=e1140255cba4a5b5094fdd7a92a6e4bd6900fb1200daa06b1176915af9cd0f39@s4:b.1110@s3:b.111@s2:b.11@root',
            'rght#4=efd2967d7e1f40a10aaae753fddb640a890d21f025594e1407f2587ab7dccd3a@s4:b.1110@s3:b.111@s2:b.11@root',
            'rght#3=f6d55301eacd40026ae43df53bffb7c07f69073d15f35a573363e4664b61cdf8@s3:b.111@s2:b.11@root'
        ]
        assert metrics == \
        {
            'depthmax': 4,
            'depthmin': 2,
            'depthsum': 25,
            'depthave': 3.125,
            'leafcount': 8
        }
        assert math.log2(metrics['leafcount']) == 3.0

        # Create tree leaf set
        tree = []
        treeage = Treeage(tab=Tagger(tag=Tabs.tree),
                          tuid=siter.tuider,
                          root=siter.root.said)
        structor = Structor(data=treeage)
        assert structor.qb64 == 'Xtre0ACiicCYoKAqao8qDdnlFVrYEA-D34EzjC3qDfmm1mX9iMEOqnoZFLpjpyTK6QT7CMSK'

        tree.append(treeage)
        for val in infoers.values():
            tree.append(Infoage(tab=Tagger(tag=Tabs.info), info=val))
        assert len(tree) == count + 1

        treeqb64 = [Structor(data=part).qb64 for part in tree]
        assert treeqb64 == \
        [
            'Xtre0ACiicCYoKAqao8qDdnlFVrYEA-D34EzjC3qDfmm1mX9iMEOqnoZFLpjpyTK6QT7CMSK',
            'XifoEPEyrH2H4BwnYnoBMa1f_BgOUGkjbgb4401f74WkXiq9',
            'XifoEBg0nWFi_-_5S_qmdHAMuHEN5S5lR3BWRmX9q27O8Sdj',
            'XifoEBnVf13snqclzWJ6TRZJ2IpBu_YlHBMD0v4urifXoCNF',
            'XifoECwvvGbzhpdbKnM-PCYaDFi984QYP5jH_1nto6O8xSzR',
            'XifoEHFqFW8w0TUZTs53RdI5CH5nLMGDN_laoKTqJd444tK-',
            'XifoEPgOUHTHcRHuY4uaQ2UMr0SgWWe_i8Vw0LX4tGmNpbCm',
            'XifoENlDE5eJ-HfSSdURrQ8P313-ymKScOeadQEc7T6GSqHj',
            'XifoEAkFX_ou2tauGDzxd7rRGehYiq3xRjL5TW7wVzDQ6TAe'
        ]

        # create proof
        proof0, kind0 = siter.prove(info=infoers['info_0001'], full=False)
        assert len(proof0) == 5

        proof0qb64 = [Structor(data=part).qb64 for part in proof0]
        assert proof0qb64 == \
        [
            'Xprf0ACiicCYoKAqao8qDdnlFVrYEA-D34EzjC3qDfmm1mX9iMEOqnoZFLpjpyTK6QT7CMSK1AAM',
            'XpndMAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEKWV7AyWmy-xjc91ZOGFnLK5uXiiI9Qa8PmnJ3wyQJCyEJmPlwM5xVs1gTjThbOzJFakg7Yc3Rkg_STXdBij_Hql',
            'XpndMAABEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEOAiYcixsvqU78wMLQKDiwWQakrtbxQ5II-JlNsfx8YIENZyOoW5-efLbtrx8fIf3FmgA7sDpndDsceaDsafslFi',
            'XpndMAACEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEPFA7TpL4woxbIRKdxJ2-_v2QlrO1Zc9YpqkMC8OmqEgEJrK2x7ojZE3vo4cCkTzDTyGJyZTqxa15BHv_QQu5Od0',
            'XplfMAEAEA7o_EvVYGJ-G6PjPtQHKUS6-Okz_cdDwyzPDIo9Az8J'
        ]

        # create proof
        proof1, kind1 = siter.prove(info=infoers['info_0003'], full=False)
        assert len(proof0) == 5

        proof1qb64 = [Structor(data=part).qb64 for part in proof1]
        assert proof1qb64 == \
        [
            'Xprf0ACiicCYoKAqao8qDdnlFVrYEA-D34EzjC3qDfmm1mX9iMEOqnoZFLpjpyTK6QT7CMSK1AAM',
            'XpndMAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEKWV7AyWmy-xjc91ZOGFnLK5uXiiI9Qa8PmnJ3wyQJCyEJmPlwM5xVs1gTjThbOzJFakg7Yc3Rkg_STXdBij_Hql',
            'XpndMAACEMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAg8rh4JTPDkkqlGcOJ4tAFWc-2NDttU4Fx0JFVrVH6kEDSEOA9-ztycBFsZuq_kZd8PVAH-JQLWHHRrleSYuH5V',
            'XpndMAADEOAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEJ9q5kEGv5ftf2z0BJT-kV8UiK89khKSwklDZuKdyeVQEA7Xgl10wbxYKC8VQ5R6ERNT9TABtSaRmL6fyCE6oAU1',
            'XpndMAAEEOAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEBEhinYWICSacLzrFrbGBoZX1VaEZBz50-0vuSAKRS9EELLHZlyYW_se8wUIqFQDO15X2DnAFmNZTcwN_2iDEUuD',
            'XplfMAEAEO_Sln1-H0ChCqrnU_3bZAqJDSHwJVlOFAfyWHq33M06'
        ]

        # now make a place to store proofs and trees as leaf sets
        tabsuber = TabStructSuber(db=db, subkey='pofs.')
        assert isinstance(tabsuber, TabStructSuber)
        assert not tabsuber.sdb.flags()["dupsort"]
        assert tabsuber.cnt() == 0

        # store tree
        # (tree tuid, tree tab, tree root)
        treekeys = (tree[0].tuid, tree[0].tab, tree[0].root)
        assert tabsuber.put(treekeys, tree)
        assert tabsuber.cnt() == 1
        rtree = tabsuber.get(treekeys)  # roundtrip of tree
        rtreeqb64 = [Structor(data=part).qb64 for part in rtree]
        assert rtreeqb64 == treeqb64

        # store proof0
        # (proof tree tuid, proof tab, proof tree root, proof kind, proven leaf limb)
        proofkeys = (proof0[0].tuid, proof0[0].tab, proof0[0].root, proof0[0].kind, proof0[-1].limb)
        assert tabsuber.put(proofkeys, proof0)
        assert tabsuber.cnt() == 2
        rproof = tabsuber.get(proofkeys)  # roundtrip of proof
        rproof0qb64 = [Structor(data=part).qb64 for part in rproof]
        assert rproof0qb64 == proof0qb64

        # store proof1
        # (proof tree tuid, proof tab, proof tree root, proof kind, proven leaf limb)
        proofkeys = (proof1[0].tuid, proof1[0].tab, proof1[0].root, proof1[0].kind, proof1[-1].limb)
        assert tabsuber.put(proofkeys, proof1)
        assert tabsuber.cnt() == 3
        rproof = tabsuber.get(proofkeys)  # roundtrip of proof
        rproof1qb64 = [Structor(data=part).qb64 for part in rproof]
        assert rproof1qb64 == proof1qb64


    assert not os.path.exists(db.path)
    assert not db.opened
    """Done Test"""


def test_hier_siters():
    """Test hierarchical siters"""
    code = DigDex.Blake3_256

    # create shared store
    store = Store()

    # create tuids 1 for each siter
    #Noncer(nonce=None).qb64 to make tuid
    tuids = \
    [
        '0ACiicCYoKAqao8qDdnlFVrY',
        '0ADwgF-5GhxTBQUv9cIIhl89',
        '0AAWrf1yuYl74kcl6WAuoiyL',
        '0AD721sRJDzWRqOu2KRVYlpV',
    ]

    # create base siters from tuids with known tuid and code
    basesiters = [Siter(tuid=tuid, code=code, store=store) for tuid in tuids]

    count = 4  # leafs per tree
    for s, siter in enumerate(basesiters):
        infoers = [Noncer(ser=f"Siter{s}_Info{i}".encode(), code=code) for i in range(count)]
        for infoer in infoers:
            assert siter.insert(info=infoer)
        assert siter.cntLeaf() == count

    # create top siter
    tuid = '0ADwcJSfDSq2j4lLMtLqFDxc'
    topsiter = Siter(tuid=tuid, code=code, store=store)

    # make stemmer and leafers
    topcount = len(basesiters)
    stemmers = [siter.root.said for siter in basesiters]
    leafers = [Noncer(num=(i << 254), code=code) for i in range(topcount)]

    show = [(leafer.numh, stemmer.qb64) for leafer, stemmer in zip(leafers, stemmers)]
    show == \
    [
        ('0', 'EG_rjAftQQASHaZ7dMIYc8ZJQj-mtUx1pYsD-NRkPv7B'),
        ('4000000000000000000000000000000000000000000000000000000000000000',
         'ENfAsGcLeSJTzk0BpxWIQZqvXLzRQguwVEWq-bAnu1L2'),
        ('8000000000000000000000000000000000000000000000000000000000000000',
         'ECkDt18TcH4g64RZtRxJD0hFSNaDvJ73uLIIODTmQmfp'),
        ('c000000000000000000000000000000000000000000000000000000000000000',
         'EFglFUq4th-PYaMkCuZYHfAy4Fa6ULtp8uOZ62sl8XTk')
    ]

    for leaf, stem in zip(leafers, stemmers):
        assert topsiter.insert(leaf=leaf, stem=stem)

    assert topsiter.cntLeaf() == topcount
    leaves = topsiter.shake(full=False)
    show = [Structor(data=leaf).crew for leaf in leaves]
    assert show == \
    [
        Treeage(tab='tre', tuid='0ADwcJSfDSq2j4lLMtLqFDxc', root='ENAqKmKWwzp91XsgWMY3QMS-6DRLFq2pQpxPQpTM5qMM'),
        HierPartLeaf(tab='hpl',
                     span='100',
                     limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                     stem='EG_rjAftQQASHaZ7dMIYc8ZJQj-mtUx1pYsD-NRkPv7B'),
        HierPartLeaf(tab='hpl',
                     span='100',
                     limb='EEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                     stem='ENfAsGcLeSJTzk0BpxWIQZqvXLzRQguwVEWq-bAnu1L2'),
        HierPartLeaf(tab='hpl',
                     span='100',
                     limb='EIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                     stem='ECkDt18TcH4g64RZtRxJD0hFSNaDvJ73uLIIODTmQmfp'),
        HierPartLeaf(tab='hpl',
                     span='100',
                     limb='EMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                     stem='EFglFUq4th-PYaMkCuZYHfAy4Fa6ULtp8uOZ62sl8XTk')
    ]


    proof0, kind0 = topsiter.prove(leaf=leafers[1], stem=stemmers[1], full=True)
    assert proof0
    assert kind0
    show = [Structor(data=part).crew for part in proof0]
    assert show == \
    [
        Proofage(tab='prf',
                 tuid='0ADwcJSfDSq2j4lLMtLqFDxc',
                 root='ENAqKmKWwzp91XsgWMY3QMS-6DRLFq2pQpxPQpTM5qMM',
                 kind=True),
        FullNode(tab='nod',
                 tuid='0ADwcJSfDSq2j4lLMtLqFDxc',
                 said='ENAqKmKWwzp91XsgWMY3QMS-6DRLFq2pQpxPQpTM5qMM',
                 span='0',
                 limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                 left='EHGVodm0HpIa2g32r_JhCXHhT2mPPWIHDdAjklGzqw9U',
                 right='ECV-kThOvZr8b6mB9iRDnnc0pFhXXq2Wykv5Y35Ph4sU'),
        FullNode(tab='nod',
                 tuid='0ADwcJSfDSq2j4lLMtLqFDxc',
                 said='EHGVodm0HpIa2g32r_JhCXHhT2mPPWIHDdAjklGzqw9U',
                 span='1',
                 limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                 left='EFSE7uonQbzyLClD-Gb4DeovYepgm-QhtQ6f0zKfvaAm',
                 right='EKXtn3JCVph1erNX2go_LZIewlgUxMB_0HDWW7C3twbB'),
        HierFullLeaf(tab='hfl',
                     tuid='0ADwcJSfDSq2j4lLMtLqFDxc',
                     said='EKXtn3JCVph1erNX2go_LZIewlgUxMB_0HDWW7C3twbB',
                     span='100',
                     limb='EEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                     stem='ENfAsGcLeSJTzk0BpxWIQZqvXLzRQguwVEWq-bAnu1L2')
    ]

    assert Siter.verify(proof0, kind=kind0)

    proof1, kind1 = topsiter.prove(leaf=leafers[0], stem=stemmers[0], full=False)
    assert proof1
    assert kind1
    show = [Structor(data=part).crew for part in proof1]
    assert show == \
    [
        Proofage(tab='prf',
                 tuid='0ADwcJSfDSq2j4lLMtLqFDxc',
                 root='ENAqKmKWwzp91XsgWMY3QMS-6DRLFq2pQpxPQpTM5qMM',
                 kind=True),
        PartNode(tab='pnd',
                 span='0',
                 limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                 left='EHGVodm0HpIa2g32r_JhCXHhT2mPPWIHDdAjklGzqw9U',
                 right='ECV-kThOvZr8b6mB9iRDnnc0pFhXXq2Wykv5Y35Ph4sU'),
        PartNode(tab='pnd',
                 span='1',
                 limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                 left='EFSE7uonQbzyLClD-Gb4DeovYepgm-QhtQ6f0zKfvaAm',
                 right='EKXtn3JCVph1erNX2go_LZIewlgUxMB_0HDWW7C3twbB'),
        HierPartLeaf(tab='hpl',
                     span='100',
                     limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                     stem='EG_rjAftQQASHaZ7dMIYc8ZJQj-mtUx1pYsD-NRkPv7B')
    ]

    assert Siter.verify(proof1, kind=kind1)

    assert topsiter.delete(leaf=leafers[0], stem=stemmers[0])

    proof2, kind2 = topsiter.prove(leaf=leafers[0], stem=stemmers[0], full=False)
    assert proof2
    assert kind2 == False
    show = [Structor(data=part).crew for part in proof2]
    [
        Proofage(tab='prf',
                 tuid='0ADwcJSfDSq2j4lLMtLqFDxc',
                 root='ED1oNK6X4_qwIpYnGjMGOFhZ8qBc13kENF2XsI65VM9t',
                 kind=False),
        PartNode(tab='pnd',
                 span='0',
                 limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                 left='EKXtn3JCVph1erNX2go_LZIewlgUxMB_0HDWW7C3twbB',
                 right='ECV-kThOvZr8b6mB9iRDnnc0pFhXXq2Wykv5Y35Ph4sU'),
        HierPartLeaf(tab='hpl',
                     span='100',
                     limb='EEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                     stem='ENfAsGcLeSJTzk0BpxWIQZqvXLzRQguwVEWq-bAnu1L2'),
        HierPartLeaf(tab='hpl',
                     span='100',
                     limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                     stem='EG_rjAftQQASHaZ7dMIYc8ZJQj-mtUx1pYsD-NRkPv7B')
    ]



    assert Siter.verify(proof2, kind=kind2)

    # now test storing proofs in TabStructSuber
    with openLMDB() as db:
        assert isinstance(db, LMDBer)
        assert db.name == "test"
        assert db.opened

        # now make a place to store proofs and trees as leaf sets
        tabsuber = TabStructSuber(db=db, subkey='pofs.')
        assert isinstance(tabsuber, TabStructSuber)
        assert not tabsuber.sdb.flags()["dupsort"]
        assert tabsuber.cnt() == 0

        # store proof0
        proof0qb64 = [Structor(data=part).qb64 for part in proof0]
        # (proof tree tuid, proof tab, proof tree root, proof kind, proven leaf limb)
        proofkeys = (proof0[0].tuid, proof0[0].tab, proof0[0].root, proof0[0].kind, proof0[-1].limb)
        assert tabsuber.put(proofkeys, proof0)
        assert tabsuber.cnt() == 1
        rproof = tabsuber.get(proofkeys)  # roundtrip of proof
        rproof0qb64 = [Structor(data=part).qb64 for part in rproof]
        assert rproof0qb64 == proof0qb64

        # store proof1
        proof1qb64 = [Structor(data=part).qb64 for part in proof1]
        # (proof tree tuid, proof tab, proof tree root, proof kind, proven leaf limb)
        proofkeys = (proof1[0].tuid, proof1[0].tab, proof1[0].root, proof1[0].kind, proof1[-1].limb)
        assert tabsuber.put(proofkeys, proof1)
        assert tabsuber.cnt() == 2
        rproof = tabsuber.get(proofkeys)  # roundtrip of proof
        rproof1qb64 = [Structor(data=part).qb64 for part in rproof]
        assert rproof1qb64 == proof1qb64

        # store proof2
        proof2qb64 = [Structor(data=part).qb64 for part in proof2]
        # (proof tree tuid, proof tab, proof tree root, proof kind, proven leaf limb)
        proofkeys = (proof2[0].tuid, proof2[0].tab, proof2[0].root, proof2[0].kind, proof2[-1].limb)
        assert tabsuber.put(proofkeys, proof2)
        assert tabsuber.cnt() == 3
        rproof = tabsuber.get(proofkeys)  # roundtrip of proof
        rproof2qb64 = [Structor(data=part).qb64 for part in rproof]
        assert rproof2qb64 == proof2qb64


    assert not os.path.exists(db.path)
    assert not db.opened


    """Done Test"""

def test_fetch_leaf():
    """Test the siter.fetchLeaf method"""
    code = DigDex.Blake3_256
    tuid = '0ACiicCYoKAqao8qDdnlFVrY'

    # make leafers
    count = 16
    leafers = [Noncer(num=i << 252, code=code) for i in range(count)]

    leafersqb64 = [leafer.qb64 for leafer in leafers]
    assert leafersqb64 == \
    [
        'EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'EBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'ECAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'EDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'EEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'EFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'EGAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'EHAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'EIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'EJAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'EKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'ELAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'EMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'ENAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'EOAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'EPAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
    ]


    siter = Siter(tuid=tuid, code=code)  # create Siter with known tuid
    for leafer in leafers:  # leafers create Leafages (non-hier)
        siter.insert(leaf=leafer)

    assert siter.cntLeaf() == count
    assert siter.cntNode() == count - 1

    leaf = siter.fetchLeaf(leaf=leafers[0])
    assert leaf is not None
    assert isinstance(leaf, Partage)
    assert isinstance(leaf.part, Leafage)
    assert leaf.part.limb.num == leafers[0].num

    for leafer in leafers:
        leaf = siter.fetchLeaf(leafer)
        assert leaf is not None
        assert isinstance(leaf.part, Leafage)

    # do hier SIT with empty stems
    siter = Siter(tuid=tuid, code=code)  # create Siter with known tuid
    for leafer in leafers:  # leafers create Leafages (non-hier)
        siter.insert(leaf=leafer, hier=True)  # make emply placeholder stems

    assert siter.cntLeaf() == count
    assert siter.cntNode() == count - 1

    leaf = siter.fetchLeaf(leaf=leafers[0])
    assert leaf is not None
    assert isinstance(leaf, Partage)
    assert isinstance(leaf.part, HierLeafage)
    assert leaf.part.limb.num == leafers[0].num

    for leafer in leafers:
        leaf = siter.fetchLeaf(leafer)
        assert leaf is not None
        assert isinstance(leaf.part, HierLeafage)


    """Done Test"""


if __name__ == "__main__":
    test_siting_siter_class()
    test_siter_basic()
    test_setup_leafer_vectors()
    test_insert_logic()
    test_insert()
    test_delete()
    test_shake()
    test_prove_verify()
    test_struct_suber_store()
    test_tab_struct_suber_store()
    test_hier_siters()
    test_fetch_leaf()
