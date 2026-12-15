# -*- coding: utf-8 -*-
"""
tests.core.test_structing module

"""
from dataclasses import asdict
import json
import pytest
from base64 import urlsafe_b64decode as decodeB64
from base64 import urlsafe_b64encode as encodeB64

from keri.kering import (ValidationError, InvalidValueError, EmptyMaterialError,
                         InvalidValueError, Colds)
from keri.core import (Diger, DigDex, Prefixer, Number, Verser, Labeler, Tagger,
                       Noncer, NonceDex, Salter, Tiers, Texter, Dater, Truther,
                       Structor, Sealer, Blinder, Mediar, Blager,
                       SealKinds, Sealage,
                       SealDigest, SealRoot,SealBack, SealEvent, SealLast,
                       SealSource, SealKind, SealNonce, BlindState, BoundState,
                       BTStates, Blindage, TypeMedia, FirstSeen,
                       Tabs, Tabage, Nodage, Leafage, HierLeafage,
                       Proofage, Treeage, FullNode, FullLeaf, HierFullLeaf,
                       PartNode, PartLeaf, HierPartLeaf, Infoage, BlindAge,
                       Castage, Codens, CodenToClans, ClanToCodens,
                       TabClanToCodens, TabToClans, ClanToTabs,
                       EmptyClanDom, EmptyCastDom, EClanDom, ECastDom,
                       SealClanDom, SealCastDom, SClanDom, SCastDom,
                       BlindStateClanDom, BlindStateCastDom, BSClanDom, BSCastDom,
                       TypeMediaClanDom, TypeMediaCastDom, TMClanDom, TMCastDom,
                       OtherClanDom, OtherCastDom, OClanDom, OCastDom,
                       TabClanDom, TabCastDom, TClanDom, TCastDom,
                       AllClanDom, AllCastDom, AClanDom, ACastDom, )


from keri.core.structing import SaidedTupleBase

def test_tabs():
    """Test Tabage and Tabs"""
    assert isinstance(Tabs, Tabage)
    assert Tabs._asdict() == \
    {
        'node': 'nod',
        'leaf': 'lea',
        'hleaf': 'hfl',
        'proof': 'prf',
        'tree': 'tre',
        'pnode': 'pnd',
        'pleaf': 'plf',
        'hpleaf': 'hpl',
        'info': 'ifo',
        'age': 'age',
    }

    """Done Proof"""

def test_btstates():
    """Test Blindage  and BTStates"""
    assert isinstance(BTStates, Blindage)
    assert BTStates._asdict() == \
    {
        'empty': '',
        'issued': 'issued',
        'revoked': 'revoked',
        'transferred': 'transferred',
        'created': 'created',
        'updated': 'updated',
        'yea': 'yea',
        'nay': 'nay'
    }

    """Done Proof"""

def test_sealkinds():
    """Test Sealage and SealKinds"""
    assert isinstance(SealKinds, Sealage)
    assert SealKinds._asdict() == {'sit': 'SIT_', 'kjf': 'KJF_'}

    """Done Proof"""


def test_saided_tuples():
    """Test saided tuples as namedtuple subclasses with class vars"""

    # Test example saided tuple
    assert SaidedTupleBase.Saidive == True
    assert SaidedTupleBase.Saids == dict(d=DigDex.Blake3_256)
    assert SaidedTupleBase.Dummy == '#'

    sti = SaidedTupleBase()  # make instance
    # test properties
    assert sti._saidive == True
    assert sti._saids == dict(d=DigDex.Blake3_256)
    assert sti._dummy == "#"
    # test class fields
    assert sti.Saidive == True
    assert sti.Saids == dict(d=DigDex.Blake3_256)
    assert sti.Saids is not sti._saids  # copy
    assert sti.Dummy == "#"


    tuid = '0ACiicCYoKAqao8qDdnlFVrY'

    # test FullNode
    assert FullNode.Saidive == True
    assert FullNode.Saids == dict(said=DigDex.Blake3_256)
    assert FullNode.Dummy == '#'

    # make instance
    limb = Diger(num=(5 << 252))
    limb = Noncer(num=(5 << 252), code=DigDex.Blake3_256)
    node = FullNode(tab=Tagger(tag=Tabs.node),
                    tuid=Noncer(nonce=tuid),
                    said=Noncer(nonce=""),
                    span=Number(num=4),
                    limb=Noncer(num= (5 << 252), code=DigDex.Blake3_256),
                    left=Noncer(nonce=""),
                    right=Noncer(nonce=""))
    # test properties
    assert node._saidive == True
    assert node._saids == dict(said=DigDex.Blake3_256)
    assert node._dummy == "#"
    # test class fields
    assert node.Saidive == True
    assert node.Saids == dict(said=DigDex.Blake3_256)
    assert node.Saids is not node._saids  # copy
    assert node.Dummy == "#"

    assert node.tab.tag == Tabs.node
    assert node.tuid.qb64 == tuid
    assert node.said.qb64 == NonceDex.Empty
    assert node.span.num == 4
    assert node.limb.qb64 == 'EFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
    assert node.left.qb64 == NonceDex.Empty
    assert node.right.qb64 == NonceDex.Empty

    # test FullLeaf
    assert FullLeaf.Saidive == True
    assert FullLeaf.Saids == dict(said=DigDex.Blake3_256)
    assert FullLeaf.Dummy == '#'

    # make instance
    limb = Diger(num=(5 << 252))
    limb = Noncer(num=(5 << 252), code=DigDex.Blake3_256)
    leaf = FullLeaf(tab=Tagger(tag=Tabs.leaf),
                    tuid=Noncer(nonce=tuid),
                    said=Noncer(nonce=""),
                    span=Number(num=256),
                    limb=Noncer(num= (1 << 255), code=DigDex.Blake3_256))
    # test properties
    assert leaf._saidive == True
    assert leaf._saids == dict(said=DigDex.Blake3_256)
    assert leaf._dummy == "#"
    # test class fields
    assert leaf.Saidive == True
    assert leaf.Saids == dict(said=DigDex.Blake3_256)
    assert leaf.Saids is not leaf._saids  # copy
    assert leaf.Dummy == "#"

    assert leaf.tab.tag == Tabs.leaf
    assert leaf.tuid.qb64 == tuid
    assert leaf.said.qb64 == NonceDex.Empty
    assert leaf.span.num == 256
    assert leaf.limb.qb64 == 'EIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
    assert leaf.limb.numh == '8000000000000000000000000000000000000000000000000000000000000000'

    """Done Test"""

def test_structor_doms():
    """Test doms in structure"""

    assert isinstance(EClanDom, EmptyClanDom)
    assert isinstance(ECastDom, EmptyCastDom)
    assert isinstance(SClanDom, SealClanDom)
    assert isinstance(SCastDom, SealCastDom)
    assert isinstance(BSClanDom, BlindStateClanDom)
    assert isinstance(BSCastDom, BlindStateCastDom)
    assert isinstance(TMClanDom, TypeMediaClanDom)
    assert isinstance(TMCastDom, TypeMediaCastDom)
    assert isinstance(OClanDom, OtherClanDom)
    assert isinstance(OCastDom, OtherCastDom)
    assert isinstance(TClanDom, TabClanDom)
    assert isinstance(TCastDom, TabCastDom)
    assert isinstance(AClanDom, AllClanDom)
    assert isinstance(ACastDom, AllCastDom)

    assert asdict(EClanDom) == {}
    assert asdict(ECastDom) == {}

    assert asdict(SClanDom) == \
    {
        'SealDigest': SealDigest,
        'SealRoot': SealRoot,
        'SealEvent': SealEvent,
        'SealSource': SealSource,
        'SealLast': SealLast,
        'SealBack': SealBack,
        'SealKind': SealKind,
        'SealNonce': SealNonce,
    }


    assert asdict(SCastDom) == \
    {
        'SealDigest': SealDigest(d=Castage(kls=Diger, ipn=None)),
        'SealRoot': SealRoot(rd=Castage(kls=Diger, ipn=None)),
        'SealEvent': SealEvent(i=Castage(kls=Prefixer, ipn=None),
                               s=Castage(kls=Number, ipn='numh'),
                               d=Castage(kls=Diger, ipn=None)),
        'SealSource': SealSource(s=Castage(kls=Number, ipn='numh'),
                               d=Castage(kls=Diger, ipn=None)),
        'SealLast': SealLast(i=Castage(kls=Prefixer, ipn=None)),
        'SealBack': SealBack(bi=Castage(kls=Prefixer, ipn=None),
                                 d=Castage(kls=Diger, ipn=None)),
        'SealKind': SealKind(t=Castage(kls=Verser, ipn=None),
                                 d=Castage(kls=Noncer, ipn=None)),
        'SealNonce': SealNonce(nd=Castage(kls=Noncer, ipn=None)),
    }


    assert asdict(BSClanDom) == \
    {
        'BlindState': BlindState,
        'BoundState': BoundState
    }


    assert asdict(BSCastDom) == \
    {
        'BlindState': BlindState(d=Castage(kls=Noncer, ipn='nonce'),
                                 u=Castage(kls=Noncer, ipn='nonce'),
                                 td=Castage(kls=Noncer, ipn='nonce'),
                                 ts=Castage(kls=Labeler, ipn='text')),
        'BoundState': BoundState(d=Castage(Noncer, 'nonce'),
                                u=Castage(Noncer, ipn='nonce'),
                                td=Castage(Noncer, ipn='nonce'),
                                ts=Castage(Labeler, ipn='text'),
                                bn=Castage(Number, ipn='numh'),
                                bd=Castage(Noncer, ipn='nonce'))
    }

    assert asdict(TMClanDom) == \
    {
        'TypeMedia': TypeMedia,
    }


    assert asdict(TMCastDom) == \
    {
        'TypeMedia': TypeMedia(d=Castage(kls=Noncer, ipn='nonce'),
                               u=Castage(kls=Noncer, ipn='nonce'),
                               mt=Castage(kls=Labeler, ipn='text'),
                               mv=Castage(kls=Texter, ipn='text')),
    }

    assert asdict(OClanDom) == \
    {
        'FirstSeen': FirstSeen,
        'Nodage': Nodage,
        'Leafage': Leafage,
        'HierLeafage': HierLeafage,
    }


    assert asdict(OCastDom) == \
    {
        'FirstSeen': FirstSeen(f=Castage(kls=Number, ipn='numh'),
                               dt=Castage(kls=Dater, ipn='dts')),
        'Nodage': Nodage(span=Castage(Number, 'numh'),
                         limb=Castage(Noncer, 'nonce'),
                         left=Castage(Noncer, 'nonce'),
                         right=Castage(Noncer, 'nonce')),
        'Leafage': Leafage(span=Castage(Number, 'numh'),
                           limb=Castage(Noncer, 'nonce')),
        'HierLeafage': HierLeafage(span=Castage(Number, 'numh'),
                                   limb=Castage(Noncer, 'nonce'),
                                   stem=Castage(Noncer, 'nonce')),
    }

    assert asdict(TClanDom) == \
    {
        'FullNode': FullNode,
        'FullLeaf': FullLeaf,
        'HierFullLeaf': HierFullLeaf,
        'Proofage': Proofage,
        'Treeage': Treeage,
        'PartNode': PartNode,
        'PartLeaf': PartLeaf,
        'HierPartLeaf': HierPartLeaf,
        'Infoage': Infoage,
        'BlindAge': BlindAge,
    }


    assert asdict(TCastDom) == \
    {
        'FullNode': FullNode(tab=Castage(Tagger, 'tag'),
                             tuid=Castage(Noncer, 'nonce'),
                             said=Castage(Noncer, 'nonce'),
                             span=Castage(Number, 'numh'),
                             limb=Castage(Noncer, 'nonce'),
                             left=Castage(Noncer, 'nonce'),
                             right=Castage(Noncer, 'nonce')),
        'FullLeaf': FullLeaf(tab=Castage(Tagger, 'tag'),
                             tuid=Castage(Noncer, 'nonce'),
                             said=Castage(Noncer, 'nonce'),
                             span=Castage(Number, 'numh'),
                             limb=Castage(Noncer, 'nonce')),
        'HierFullLeaf': HierFullLeaf(tab=Castage(Tagger, 'tag'),
                                     tuid=Castage(Noncer, 'nonce'),
                                     said=Castage(Noncer, 'nonce'),
                                     span=Castage(Number, 'numh'),
                                     limb=Castage(Noncer, 'nonce'),
                                     stem=Castage(Noncer, 'nonce')),
        'Proofage': Proofage(tab=Castage(Tagger, 'tag'),
                             tuid=Castage(Noncer, 'nonce'),
                             root=Castage(Noncer, 'nonce'),
                             kind=Castage(Truther, 'truth')),
        'Treeage': Treeage(tab=Castage(Tagger, 'tag'),
                           tuid=Castage(Noncer, 'nonce'),
                           root=Castage(Noncer, 'nonce')),
        'PartNode': PartNode(tab=Castage(Tagger, 'tag'),
                             span=Castage(Number, 'numh'),
                             limb=Castage(Noncer, 'nonce'),
                             left=Castage(Noncer, 'nonce'),
                             right=Castage(Noncer, 'nonce')),
        'PartLeaf': PartLeaf(tab=Castage(Tagger, 'tag'),
                             span=Castage(Number, 'numh'),
                             limb=Castage(Noncer, 'nonce')),
        'HierPartLeaf': HierPartLeaf(tab=Castage(Tagger, 'tag'),
                                     span=Castage(Number, 'numh'),
                                     limb=Castage(Noncer, 'nonce'),
                                     stem=Castage(Noncer, 'nonce')),
        'Infoage': Infoage(tab=Castage(Tagger, 'tag'),
                           info=Castage(Noncer, 'nonce')),
        'BlindAge': BlindAge(tab=Castage(Tagger, 'tag'),
                                        blid=Castage(Noncer, 'nonce'),
                                        ue=Castage(Noncer, 'nonce'),
                                        date=Castage(Dater, 'ld'),
                                        age=Castage(Number, 'numh'),
                                        met=Castage(Labeler, 'text')),
    }

    assert TabClanToCodens == \
    {
        TClanDom.FullNode.__name__: Codens.TypedStructs,
        TClanDom.FullLeaf.__name__: Codens.TypedStructs,
        TClanDom.HierFullLeaf.__name__: Codens.TypedStructs,
        TClanDom.Proofage.__name__: Codens.TypedStructs,
        TClanDom.Treeage.__name__: Codens.TypedStructs,
        TClanDom.PartNode.__name__: Codens.TypedStructs,
        TClanDom.PartLeaf.__name__: Codens.TypedStructs,
        TClanDom.HierPartLeaf.__name__: Codens.TypedStructs,
        TClanDom.Infoage.__name__: Codens.TypedStructs,
        TClanDom.BlindAge.__name__: Codens.TypedStructs,
    }
    assert TabClanToCodens == \
    {
        'FullNode': 'TypedStructs',
        'FullLeaf': 'TypedStructs',
        'HierFullLeaf': 'TypedStructs',
        'Proofage': 'TypedStructs',
        'Treeage': 'TypedStructs',
        'PartNode': 'TypedStructs',
        'PartLeaf': 'TypedStructs',
        'HierPartLeaf': 'TypedStructs',
        'Infoage': 'TypedStructs',
        'BlindAge': 'TypedStructs',
    }

    assert TabToClans == \
    {
        Tabs.node: TClanDom.FullNode.__name__,
        Tabs.leaf: TClanDom.FullLeaf.__name__,
        Tabs.hleaf: TClanDom.HierFullLeaf.__name__,
        Tabs.proof: TClanDom.Proofage.__name__,
        Tabs.tree: TClanDom.Treeage.__name__,
        Tabs.pnode: TClanDom.PartNode.__name__,
        Tabs.pleaf: TClanDom.PartLeaf.__name__,
        Tabs.hpleaf: TClanDom.HierPartLeaf.__name__,
        Tabs.info: TClanDom.Infoage.__name__,
        Tabs.age: TClanDom.BlindAge.__name__,
    }

    assert TabToClans == \
    {
        'nod': 'FullNode',
        'lea': 'FullLeaf',
        'hfl': 'HierFullLeaf',
        'prf': 'Proofage',
        'tre': 'Treeage',
        'pnd': 'PartNode',
        'plf': 'PartLeaf',
        'hpl': 'HierPartLeaf',
        'ifo': 'Infoage',
        'age': 'BlindAge',
    }

    assert ClanToTabs == \
    {
        TClanDom.FullNode.__name__: Tabs.node,
        TClanDom.FullLeaf.__name__: Tabs.leaf,
        TClanDom.HierFullLeaf.__name__: Tabs.hleaf,
        TClanDom.Proofage.__name__: Tabs.proof,
        TClanDom.Treeage.__name__: Tabs.tree,
        TClanDom.PartNode.__name__: Tabs.pnode,
        TClanDom.PartLeaf.__name__: Tabs.pleaf,
        TClanDom.HierPartLeaf.__name__: Tabs.hpleaf,
        TClanDom.Infoage.__name__: Tabs.info,
        TClanDom.BlindAge.__name__: Tabs.age,
    }

    assert ClanToTabs == \
    {
        'FullNode': 'nod',
        'FullLeaf': 'lea',
        'HierFullLeaf': 'hfl',
        'Proofage': 'prf',
        'Treeage': 'tre',
        'PartNode': 'pnd',
        'PartLeaf': 'plf',
        'HierPartLeaf': 'hpl',
        'Infoage': 'ifo',
        'BlindAge': 'age',
    }


    assert asdict(AClanDom) == \
    {
        'SealDigest': SealDigest,
        'SealRoot': SealRoot,
        'SealEvent': SealEvent,
        'SealSource': SealSource,
        'SealLast': SealLast,
        'SealBack': SealBack,
        'SealKind': SealKind,
        'SealNonce': SealNonce,
        'BlindState': BlindState,
        'BoundState': BoundState,
        'TypeMedia': TypeMedia,
        'FirstSeen': FirstSeen,
        'Nodage': Nodage,
        'Leafage': Leafage,
        'HierLeafage': HierLeafage,
        'FullNode': FullNode,
        'FullLeaf': FullLeaf,
        'HierFullLeaf': HierFullLeaf,
        'Proofage': Proofage,
        'Treeage': Treeage,
        'PartNode': PartNode,
        'PartLeaf': PartLeaf,
        'HierPartLeaf': HierPartLeaf,
        'Infoage': Infoage,
        'BlindAge': BlindAge,
    }


    assert asdict(ACastDom) == \
    {
        'SealDigest': SealDigest(d=Castage(kls=Diger, ipn=None)),
        'SealRoot': SealRoot(rd=Castage(kls=Diger, ipn=None)),
        'SealEvent': SealEvent(i=Castage(kls=Prefixer, ipn=None),
                               s=Castage(kls=Number, ipn='numh'),
                               d=Castage(kls=Diger, ipn=None)),
        'SealSource': SealSource(s=Castage(kls=Number, ipn='numh'),
                               d=Castage(kls=Diger, ipn=None)),
        'SealLast': SealLast(i=Castage(kls=Prefixer, ipn=None)),
        'SealBack': SealBack(bi=Castage(kls=Prefixer, ipn=None),
                                 d=Castage(kls=Diger, ipn=None)),
        'SealKind': SealKind(t=Castage(kls=Verser, ipn=None),
                                 d=Castage(kls=Noncer, ipn=None)),
        'SealNonce': SealNonce(nd=Castage(kls=Noncer, ipn=None)),
        'BlindState': BlindState(d=Castage(kls=Noncer, ipn='nonce'),
                                 u=Castage(kls=Noncer, ipn='nonce'),
                                 td=Castage(kls=Noncer, ipn='nonce'),
                                 ts=Castage(kls=Labeler, ipn='text')),
        'BoundState': BoundState(d=Castage(Noncer, 'nonce'),
                                u=Castage(Noncer, ipn='nonce'),
                                td=Castage(Noncer, ipn='nonce'),
                                ts=Castage(Labeler, ipn='text'),
                                bn=Castage(Number, ipn='numh'),
                                bd=Castage(Noncer, ipn='nonce')),
        'TypeMedia': TypeMedia(d=Castage(kls=Noncer, ipn='nonce'),
                               u=Castage(kls=Noncer, ipn='nonce'),
                               mt=Castage(kls=Labeler, ipn='text'),
                               mv=Castage(kls=Texter, ipn='text')),
        'FirstSeen': FirstSeen(f=Castage(kls=Number, ipn='numh'),
                               dt=Castage(kls=Dater, ipn='dts')),
        'Nodage': Nodage(span=Castage(Number, 'numh'),
                         limb=Castage(Noncer, 'nonce'),
                         left=Castage(Noncer, 'nonce'),
                         right=Castage(Noncer, 'nonce')),
        'Leafage': Leafage(span=Castage(Number, 'numh'),
                           limb=Castage(Noncer, 'nonce')),
        'HierLeafage': HierLeafage(span=Castage(Number, 'numh'),
                                   limb=Castage(Noncer, 'nonce'),
                                   stem=Castage(Noncer, 'nonce')),
        'FullNode': FullNode(tab=Castage(Tagger, 'tag'),
                            tuid=Castage(Noncer, 'nonce'),
                            said=Castage(Noncer, 'nonce'),
                            span=Castage(Number, 'numh'),
                            limb=Castage(Noncer, 'nonce'),
                            left=Castage(Noncer, 'nonce'),
                            right=Castage(Noncer, 'nonce')),
        'FullLeaf': FullLeaf(tab=Castage(Tagger, 'tag'),
                            tuid=Castage(Noncer, 'nonce'),
                            said=Castage(Noncer, 'nonce'),
                            span=Castage(Number, 'numh'),
                            limb=Castage(Noncer, 'nonce')),
        'HierFullLeaf': HierFullLeaf(tab=Castage(Tagger, 'tag'),
                                     tuid=Castage(Noncer, 'nonce'),
                                     said=Castage(Noncer, 'nonce'),
                                     span=Castage(Number, 'numh'),
                                     limb=Castage(Noncer, 'nonce'),
                                     stem=Castage(Noncer, 'nonce')),
        'Proofage': Proofage(tab=Castage(Tagger, 'tag'),
                             tuid=Castage(Noncer, 'nonce'),
                             root=Castage(Noncer, 'nonce'),
                             kind=Castage(Truther, 'truth')),
        'Treeage': Treeage(tab=Castage(Tagger, 'tag'),
                           tuid=Castage(Noncer, 'nonce'),
                           root=Castage(Noncer, 'nonce')),
        'PartNode': PartNode(tab=Castage(Tagger, 'tag'),
                             span=Castage(Number, 'numh'),
                             limb=Castage(Noncer, 'nonce'),
                             left=Castage(Noncer, 'nonce'),
                             right=Castage(Noncer, 'nonce')),
        'PartLeaf': PartLeaf(tab=Castage(Tagger, 'tag'),
                             span=Castage(Number, 'numh'),
                             limb=Castage(Noncer, 'nonce')),
        'HierPartLeaf': HierPartLeaf(tab=Castage(Tagger, 'tag'),
                                     span=Castage(Number, 'numh'),
                                     limb=Castage(Noncer, 'nonce'),
                                     stem=Castage(Noncer, 'nonce')),
        'Infoage': Infoage(tab=Castage(Tagger, 'tag'),
                           info=Castage(Noncer, 'nonce')),
        'BlindAge': BlindAge(tab=Castage(Tagger, 'tag'),
                                        blid=Castage(Noncer, 'nonce'),
                                        ue=Castage(Noncer, 'nonce'),
                                        date=Castage(Dater, 'ld'),
                                        age=Castage(Number, 'numh'),
                                        met=Castage(Labeler, 'text')),
    }


    assert ClanToCodens == \
    {
        'SealDigest': 'DigestSealSingles',
        'SealRoot': 'MerkleRootSealSingles',
        'SealSource': 'SealSourceCouples',
        'SealEvent': 'SealSourceTriples',
        'SealLast': 'SealSourceLastSingles',
        'SealBack': 'BackerRegistrarSealCouples',
        'SealKind': 'TypedDigestSealCouples',
        'SealNonce': 'NonceSealSingles',
        'BlindState': 'BlindedStateQuadruples',
        'BoundState': 'BoundStateSextuples',
        'TypeMedia': 'TypedMediaQuadruples',
        'FirstSeen': 'FirstSeenReplayCouples'
    }
    assert CodenToClans == \
    {
        'DigestSealSingles': 'SealDigest',
        'MerkleRootSealSingles': 'SealRoot',
        'SealSourceCouples': 'SealSource',
        'SealSourceTriples': 'SealEvent',
        'SealSourceLastSingles': 'SealLast',
        'BackerRegistrarSealCouples': 'SealBack',
        'TypedDigestSealCouples': 'SealKind',
        'NonceSealSingles': 'SealNonce',
        'BlindedStateQuadruples': 'BlindState',
        'BoundStateSextuples': 'BoundState',
        'TypedMediaQuadruples': 'TypeMedia',
        'FirstSeenReplayCouples': 'FirstSeen'
    }


    """End Test"""


def test_structor_class():
    """test Structor class variables etc"""

    assert Structor.Clans == AClanDom
    assert Structor.Casts == ACastDom
    assert Structor.Names == \
    {
        ('d',): 'SealDigest',
        ('rd',): 'SealRoot',
        ('i', 's', 'd'): 'SealEvent',
        ('s', 'd'): 'SealSource',
        ('i',): 'SealLast',
        ('bi', 'd'): 'SealBack',
        ('t', 'd'): 'SealKind',
        ('nd',): 'SealNonce',
        ('d', 'u', 'td', 'ts'): 'BlindState',
        ('d', 'u', 'td', 'ts', 'bn', 'bd'): 'BoundState',
        ('d', 'u', 'mt', 'mv'): 'TypeMedia',
        ('f', 'dt'): 'FirstSeen',
        ('span', 'limb', 'left', 'right'): 'Nodage',
        ('span', 'limb'): 'Leafage',
        ('span', 'limb', 'stem'): 'HierLeafage',
        ('tab', 'tuid', 'said', 'span', 'limb', 'left', 'right'): 'FullNode',
        ('tab', 'tuid', 'said', 'span', 'limb'): 'FullLeaf',
        ('tab', 'tuid', 'said', 'span', 'limb', 'stem'): 'HierFullLeaf',
        ('tab', 'tuid', 'root', 'kind'): 'Proofage',
        ('tab', 'tuid', 'root'): 'Treeage',
        ('tab', 'span', 'limb', 'left', 'right'): 'PartNode',
        ('tab', 'span', 'limb'): 'PartLeaf',
        ('tab', 'span', 'limb', 'stem'): 'HierPartLeaf',
        ('tab', 'info'): 'Infoage',
        ('tab', 'blid', 'ue', 'date', 'age', 'met'): 'BlindAge',
    }

    assert Structor.ClanCodens == ClanToCodens == \
    {
        'SealDigest': 'DigestSealSingles',
        'SealRoot': 'MerkleRootSealSingles',
        'SealEvent': 'SealSourceTriples',
        'SealSource': 'SealSourceCouples',
        'SealLast': 'SealSourceLastSingles',
        'SealBack': 'BackerRegistrarSealCouples',
        'SealKind': 'TypedDigestSealCouples',
        'SealNonce': 'NonceSealSingles',
        'BlindState': 'BlindedStateQuadruples',
        'BoundState': 'BoundStateSextuples',
        'TypeMedia': 'TypedMediaQuadruples',
        'FirstSeen': 'FirstSeenReplayCouples',
    }

    assert Structor.CodenClans == CodenToClans == \
    {
        'DigestSealSingles': 'SealDigest',
        'MerkleRootSealSingles': 'SealRoot',
        'SealSourceTriples': 'SealEvent',
        'SealSourceCouples': 'SealSource',
        'SealSourceLastSingles': 'SealLast',
        'BackerRegistrarSealCouples': 'SealBack',
        'TypedDigestSealCouples': 'SealKind',
        'NonceSealSingles': 'SealNonce',
        'BlindedStateQuadruples': 'BlindState',
        'BoundStateSextuples': 'BoundState',
        'TypedMediaQuadruples': 'TypeMedia',
        'FirstSeenReplayCouples': 'FirstSeen',
    }

    assert Structor.AllTabCoden == Codens.TypedStructs

    assert Structor.TabClanCodens == TabClanToCodens == \
    {
        'FullNode': 'TypedStructs',
        'FullLeaf': 'TypedStructs',
        'HierFullLeaf': 'TypedStructs',
        'Proofage': 'TypedStructs',
        'Treeage': 'TypedStructs',
        'PartNode': 'TypedStructs',
        'PartLeaf': 'TypedStructs',
        'HierPartLeaf': 'TypedStructs',
        'Infoage': 'TypedStructs',
        'BlindAge': 'TypedStructs',
    }
    assert Structor.TabClans == TabToClans == \
    {
        'nod': 'FullNode',
        'lea': 'FullLeaf',
        'hfl': 'HierFullLeaf',
        'prf': 'Proofage',
        'tre': 'Treeage',
        'pnd': 'PartNode',
        'plf': 'PartLeaf',
        'hpl': 'HierPartLeaf',
        'ifo': 'Infoage',
        'age': 'BlindAge',
    }
    assert Structor.ClanTabs == ClanToTabs == \
    {
        'FullNode': 'nod',
        'FullLeaf': 'lea',
        'HierFullLeaf': 'hfl',
        'Proofage': 'prf',
        'Treeage': 'tre',
        'PartNode': 'pnd',
        'PartLeaf': 'plf',
        'HierPartLeaf': 'hpl',
        'Infoage': 'ifo',
        'BlindAge': 'age',
    }


    assert Structor.Saidive == False
    assert Structor.Saids == dict(d=DigDex.Blake3_256)
    assert Structor.Dummy == '#'

    """End Test"""


def test_structor():
    """test Structor instance"""

    with pytest.raises(InvalidValueError):
        structor = Structor()  # test default


    aid = 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zR'
    prefixer = Prefixer(qb64=aid)
    num = 14
    number = Number(num=num)
    snq = number.qb64
    snh = number.numh
    assert snh == 'e'
    dig = 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'
    diger = Diger(qb64=dig)

    # Test with single field namedtuple for data

    data = SealDigest(d=diger)
    clan = SealDigest
    cast = SealDigest(d=Castage(Diger))
    crew = SealDigest(d=dig)
    gang = SealDigest(d=dig)
    name = SealDigest.__name__

    dcast = cast._asdict()
    dcrew = crew._asdict()

    assert data._fields == SealDigest._fields
    klas = data.__class__
    assert klas == clan

    qb64 = diger.qb64
    qb2 = diger.qb2
    enclqb64 =  bytearray(b'-QALELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux')
    enclqb2 = bytearray(b'\xf9\x00\x0b\x10\xb0\xb9/x\x81T>\xfbw\xf3\x18m\x81\x86\tD \xa9\x00c'
                        b'\xbbZ8\xc7U\x1d\xfb=\xac/\xeb\xb1')

    # Test data
    structor = Structor(data=data)
    assert structor.data == data
    assert structor.clan == clan
    assert structor.name == name
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.gang == crew
    assert structor.asdict == dcrew == {'d': dig} # data._asdict()
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2
    assert not structor.saidive
    assert structor.saids == dict(d=DigDex.Blake3_256)
    assert structor.dummy == "#"

    # rountrip with extract
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped

    # Test data with cast
    structor = Structor(data=data, cast=cast)
    assert structor.data == data
    assert structor.clan == clan
    assert structor.name == name
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew == {'d': dig} # data._asdict()
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # Test cast
    structor = Structor(cast=cast, crew=crew)
    #assert structor.data == data different instances so not ==
    assert structor.clan == clan
    assert structor.name == name
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # rountrip with extract
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped

    structor = Structor(cast=cast, qb64b=qb64)
    assert structor.clan == clan
    assert structor.name == name
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # rountrip with extract
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped

    structor = Structor(cast=cast, qb64b=qb64.encode())
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # rountrip with extract
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped

    structor = Structor(cast=cast, qb64b=qb64.encode(), strip=True)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # rountrip with extract
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped

    ba = bytearray(qb64.encode())
    structor = Structor(cast=cast, qb64b=ba, strip=True)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert not ba  # stripped so empty

    structor = Structor(cast=cast, qb2=qb2)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(cast=cast, qb2=qb2, strip=True)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    ba = bytearray(qb2)
    structor = Structor(cast=cast, qb2=ba, strip=True)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert not ba  # stripped so empty

    # Test clan and cast
    structor = Structor(clan=clan, cast=cast, crew=crew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.gang == gang
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(clan=clan, cast=cast, gang=gang)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.gang == gang
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(clan=clan, cast=cast, qb64b=qb64)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(clan=clan, cast=cast, qb64b=qb64.encode())
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(clan=clan, cast=cast, qb2=qb2)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    # Test clan with cast and crew as dicts
    structor = Structor(clan=clan, cast=dcast, crew=dcrew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    # Test no clan but with one or the other of cast and crew as dict or namedtuple
    structor = Structor(cast=cast, crew=dcrew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(cast=dcast, crew=crew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    # Although both cast and crew are dicts the mark matches existing clan
    structor = Structor(cast=dcast, crew=dcrew)
    assert structor.data.__class__.__name__ == name
    assert structor.clan == clan
    assert structor.name == name
    assert structor.cast == cast  # tuple compare is by field value not type
    assert structor.cast.__class__.__name__ == name
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # rountrip with extract
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped

    # pick cast and crew as dict that does not match mark of any in AllClanDom AllCastDom
    dcast = {'e': Castage(kls=Diger, ipn=None)}
    dcrew = {'e': 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'}
    structor = Structor(cast=dcast, crew=dcrew)
    assert structor.data.__class__.__name__ == "e"
    assert structor.clan.__name__ == 'e'
    assert structor.name == "e"
    assert structor.cast.__class__.__name__ == "e"
    assert structor.crew.__class__.__name__ == "e"
    assert structor.asdict == dcrew == {'e': 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'}
    assert structor.qb64 == 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'
    assert structor.qb64b == b'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'
    assert structor.qb2 ==(b'\x10\xb0\xb9/x\x81T>\xfbw\xf3\x18m\x81\x86\tD \xa9\x00c\xbbZ8\xc7U\x1d\xfb'
                          b'=\xac/\xeb\xb1')
    with pytest.raises(InvalidValueError):  # # on the fly clan not in ClanCodens
        assert structor.enclose([structor]) == enclqb64
    with pytest.raises(InvalidValueError):  # # on the fly clan not in ClanCodens
        assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # Test with multiple field namedtuple for data.  Using ipn parameter name
    # allows a different value than default numh instead of qb64
    data = SealEvent(i=prefixer, s=number, d=diger)
    clan = SealEvent
    cast = SealEvent(i=Castage(Prefixer),
                     s=Castage(Number, 'numh'),
                     d=Castage(Diger))

    #naive cast doesn't know about ipn for Number
    ncast = SealEvent(i=Castage(Prefixer),
                     s=Castage(Number),
                     d=Castage(Diger))
    crew = SealEvent(i=aid, s=snh, d=dig)
    gang = SealEvent(i=aid, s=snq, d=dig)

    # naive crew does't know about ipn for Number (ipn init parameter name)
    # so value must be the default of qb64.
    ncrew = SealEvent(i=aid, s=snq, d=dig)
    name = SealEvent.__name__

    dcast = cast._asdict()
    dcrew = crew._asdict()
    dncrew = ncrew._asdict()

    assert data._fields == SealEvent._fields
    klas = data.__class__
    assert klas == clan

    qb64 = prefixer.qb64 + number.qb64 + diger.qb64  # ''.join(crew)
    qb2 = prefixer.qb2 + number.qb2 + diger.qb2
    enclqb64 = bytearray(b'-TAXBN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zRMAAOELC5L3iBVD77'
                         b'd_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux')
    enclqb2 = bytearray(b'\xf90\x17\x04\xdeK\xbbDj\xa6\xd9\x89\x0b\xe8\x97\x12WL2\xb9'
                        b'D{\x0e\xd0\xd3[^\xd9\xf2\xe0\xaaV\xea[\xdc\xd10\x00\x0e\x10'
                        b'\xb0\xb9/x\x81T>\xfbw\xf3\x18m\x81\x86\tD \xa9\x00c\xbbZ8\xc7'
                        b'U\x1d\xfb=\xac/\xeb\xb1')

    # Test data with naive
    structor = Structor(data=data, naive=True)
    assert structor.data == data
    assert structor.clan == clan
    assert structor.cast == ncast
    assert structor.crew == ncrew
    assert structor.gang == ncrew
    assert structor.asdict == dncrew ==  \
    {
        'i': 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zR',
        's': 'MAAO',
        'd': 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux',
    }
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # does not rountrip with extract since not cast
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew != structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew != structor.crew
    assert not buf  # stripped

    # Test data not naive
    structor = Structor(data=data)
    assert structor.data == data
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.gang == ncrew
    assert structor.asdict == dcrew ==  \
    {
        'i': 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zR',
        's': 'e',
        'd': 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux',
    }
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    structor = Structor(gang=gang, clan=clan)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.gang == gang == ncrew
    assert structor.asdict == dcrew ==  \
    {
        'i': 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zR',
        's': 'e',
        'd': 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux',
    }
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # rountrip with extract
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped

    # Test cast
    structor = Structor(cast=cast, crew=crew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew == \
    {
        'i': 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zR',
        's': 'e',
        'd': 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux',
    }
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # rountrip with extract
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped

    structor = Structor(cast=cast, qb64b=qb64)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(cast=cast, qb64b=qb64.encode())
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(cast=cast, qb64b=qb64.encode(), strip=True)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    ba = bytearray(qb64.encode())
    structor = Structor(cast=cast, qb64b=ba, strip=True)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert not ba  # stripped so empty

    structor = Structor(cast=cast, qb2=qb2)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(cast=cast, qb2=qb2, strip=True)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    ba = bytearray(qb2)
    structor = Structor(cast=cast, qb2=ba, strip=True)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert not ba  # stripped so empty

    # Test clan and cast
    structor = Structor(clan=clan, cast=cast, crew=crew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(clan=clan, cast=cast, qb64b=qb64)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(clan=clan, cast=cast, qb64b=qb64.encode())
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(clan=clan, cast=cast, qb2=qb2)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    # Test clan with cast and crew as dicts
    structor = Structor(clan=clan, cast=dcast, crew=dcrew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    # Test no clan but with one or the other of cast and crew as dict or namedtuple
    structor = Structor(cast=cast, crew=dcrew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(cast=dcast, crew=crew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    # both cast and crew are dicts but finds matching mark for clan
    structor = Structor(cast=dcast, crew=dcrew)
    assert structor.data.__class__.__name__ == 'SealEvent'
    assert structor.clan == clan
    assert structor.name == 'SealEvent'
    assert structor.cast == cast  # tuple compare is by field value not type
    assert structor.cast.__class__.__name__ == 'SealEvent'
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # rountrip with extract
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped

    # Test no clan and cast or crew as dict
    with pytest.raises(EmptyMaterialError):
        structor = Structor(cast=dcast)  # missing both crew and data need one or the other


    # creaes custom clan because pick cast and crew as dict that does not match
    # mark of any in AllClanDom AllCastDom
    dcast = {
                'f': Castage(Prefixer),
                'g': Castage(Number, ipn='numh'),
                'h': Castage(Diger)
            }

    dcrew = {
                'f': 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zR',
                'g': 'a',
                'h': 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux',
            }

    structor = Structor(cast=dcast, crew=dcrew)
    assert structor.data.__class__.__name__ == "f_g_h"
    assert structor.clan.__name__ == "f_g_h"
    assert structor.name == "f_g_h"
    assert structor.cast.__class__.__name__ == "f_g_h"
    assert structor.crew.__class__.__name__ == "f_g_h"
    assert structor.asdict == dcrew
    assert structor.qb64 == 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zRMAAKELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'
    assert structor.qb64b == b'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zRMAAKELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'
    assert structor.qb2 ==(b'\x04\xdeK\xbbDj\xa6\xd9\x89\x0b\xe8\x97\x12WL2\xb9D{\x0e\xd0\xd3[^'
                           b'\xd9\xf2\xe0\xaaV\xea[\xdc\xd10\x00\n\x10\xb0\xb9/x\x81T>\xfbw\xf3\x18'
                           b'm\x81\x86\tD \xa9\x00c\xbbZ8\xc7U\x1d\xfb=\xac/\xeb\xb1')

    with pytest.raises(InvalidValueError):  # # on the fly clan not in ClanCodens
        assert structor.enclose([structor]) == enclqb64
    with pytest.raises(InvalidValueError):  # # on the fly clan not in ClanCodens
        assert structor.enclose([structor], cold=Colds.bny) == enclqb2


    # Test no clan and cast or crew as dict
    with pytest.raises(EmptyMaterialError):
        structor = Structor(cast=dcast)  # missing crew or data need one or the other

    with pytest.raises(InvalidValueError):
        structor = Structor(crew=dcrew)  # missing cast for custom clan from crew


    # test multiple structors in  enclose and extract
    assert aid == 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zR'
    assert dig == 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'
    cast = ACastDom.SealEvent  # defined dom cast with non-None ipns
    snh = '0'
    crew0 = SealEvent(i=aid, s=snh, d=dig)
    structor0 = Structor(cast=cast, crew=crew0)
    assert structor0.crew == crew0

    snh = '1'
    crew1 = SealEvent(i=aid, s=snh, d=dig)
    structor1 = Structor(cast=cast, crew=crew1)
    assert structor1.crew == crew1

    snh = '2'
    crew2 = SealEvent(i=aid, s=snh, d=dig)
    structor2 = Structor(cast=cast, crew=crew2)
    assert structor2.crew == crew2

    crews = [crew0, crew1, crew2]
    structors = [structor0, structor1, structor2]

    enclosure = Structor.enclose(structors)
    assert enclosure == bytearray(b'-TBFBN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zRMAAAELC5L3iBVD77'
          b'd_MYbYGGCUQgqQBju1o4x1Ud-z2sL-uxBN5Lu0RqptmJC-iXEldMMrlEew7Q01te'
          b'2fLgqlbqW9zRMAABELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-uxBN5L'
          b'u0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zRMAACELC5L3iBVD77d_MYbYGG'
          b'CUQgqQBju1o4x1Ud-z2sL-ux')

    # round trip
    extracts = Structor.extract(qb64b=enclosure)
    ecrews = [extract.crew for extract in extracts]
    assert ecrews == crews

    """End Test"""


def test_structor_firstseen():
    """test Structor instance with FirstSeen """
    num = 14
    number = Number(num=num)
    snq = number.qb64
    snh = number.numh
    assert snh == 'e'

    dts = '2026-07-12T15:43:38.666614+00:00' # nowIso8601()
    dater = Dater(dts=dts)
    dtq = dater.qb64
    assert dtq == '1AAG2026-07-12T15c43c38d666614p00c00'

    #aid = 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zR'
    #prefixer = Prefixer(qb64=aid)
    #dig = 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'
    #diger = Diger(qb64=dig)


    # Test with multiple field namedtuple for data.  Using ipn parameter name
    # allows a different value than default numh instead of qb64
    data = FirstSeen(f=number, dt=dater)
    clan = FirstSeen
    cast = FirstSeen(f=Castage(Number, 'numh'), dt=Castage(Dater, 'dts'))
    # naive cast doesn't know about ipn for Number
    ncast = FirstSeen(f=Castage(Number), dt=Castage(Dater))
    crew = FirstSeen(f=snh, dt=dts)
    # naive crew does't know about ipn for Number (ipn init parameter name)
    # so value must be the default of qb64.
    ncrew = FirstSeen(f=snq, dt=dtq)
    name = FirstSeen.__name__

    dcast = cast._asdict()  # dict versions
    dcrew = crew._asdict()
    dncrew = ncrew._asdict()

    assert data._fields == FirstSeen._fields
    klas = data.__class__
    assert klas == clan

    qb64 = number.qb64 + dater.qb64  # ''.join(crew)
    qb2 = number.qb2 + dater.qb2
    #structor.enclose([structor]) == enclqb64
    enclqb64 = b'-OAKMAAO1AAG2026-07-12T15c43c38d666614p00c00'
    #structor.enclose([structor], cold=Colds.bny)
    enclqb2 = (b'\xf8\xe0\n0\x00\x0e\xd4\x00\x06\xdbM\xba\xfbN\xfe\xd7d\xf5\xe5\xce'
               b'7s\x7f\x1d\xeb\xae\xba\xd7\x8at\xd1\xcd4')

    # Test create structer from data with naive flag True
    structor = Structor(data=data, naive=True)
    assert structor.data == data
    assert structor.clan == clan
    assert structor.cast == ncast
    assert structor.crew == ncrew
    assert structor.asdict == dncrew ==  \
    {
        'f': 'MAAO',
        'dt': '1AAG2026-07-12T15c43c38d666614p00c00'
    }
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # does not rountrip with extract since used naive cast
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew != structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew != structor.crew
    assert not buf  # stripped

    # Test create structor from data not naive
    structor = Structor(data=data)
    assert structor.data == data
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew ==  \
    {
        'f': 'e',
        'dt': '2026-07-12T15:43:38.666614+00:00'
    }
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # rountrip with extract
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped

    # Test create structor from cast and crew
    structor = Structor(cast=cast, crew=crew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew == \
    {
        'f': 'e',
        'dt': '2026-07-12T15:43:38.666614+00:00'
    }
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # rountrip with extract
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped

    # create structure from cast and qb64
    structor = Structor(cast=cast, qb64b=qb64)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(cast=cast, qb64b=qb64.encode())
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(cast=cast, qb64b=qb64.encode(), strip=True)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    ba = bytearray(qb64.encode())
    structor = Structor(cast=cast, qb64b=ba, strip=True)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert not ba  # stripped so empty

    # create structor from cast and qb2
    structor = Structor(cast=cast, qb2=qb2)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(cast=cast, qb2=qb2, strip=True)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    ba = bytearray(qb2)
    structor = Structor(cast=cast, qb2=ba, strip=True)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert not ba  # stripped so empty

    # Test create structor from clan, cast, and crew
    structor = Structor(clan=clan, cast=cast, crew=crew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    # Test create structor from clan, cast, and qb64
    structor = Structor(clan=clan, cast=cast, qb64b=qb64)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(clan=clan, cast=cast, qb64b=qb64.encode())
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    # Test create structor from clan, cast, and qb2
    structor = Structor(clan=clan, cast=cast, qb2=qb2)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    # Test create structor from clan with cast and crew as dicts
    structor = Structor(clan=clan, cast=dcast, crew=dcrew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    # Test create structor no clan but with one or the other of cast and crew
    # as dict or namedtuple
    structor = Structor(cast=cast, crew=dcrew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    structor = Structor(cast=dcast, crew=crew)
    assert structor.clan == clan
    assert structor.cast == cast
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.name == name
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2

    # both cast and crew are dicts but finds matching mark for clan
    structor = Structor(cast=dcast, crew=dcrew)
    assert structor.data.__class__.__name__ == 'FirstSeen'
    assert structor.clan == clan
    assert structor.name == 'FirstSeen'
    assert structor.cast == cast  # tuple compare is by field value not type
    assert structor.cast.__class__.__name__ == 'FirstSeen'
    assert structor.crew == crew
    assert structor.asdict == dcrew
    assert structor.qb64 == qb64
    assert structor.qb64b == qb64.encode()
    assert structor.qb2 == qb2
    assert structor.enclose([structor]) == enclqb64
    assert structor.enclose([structor], cold=Colds.bny) == enclqb2

    # rountrip with extract
    buf = bytearray(enclqb64)
    estructors = Structor.extract(qb64b=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped
    buf = bytearray(enclqb2)
    estructors = Structor.extract(qb2=buf, strip=True)
    assert estructors[0].crew == structor.crew
    assert not buf  # stripped

    # Test error when no clan and cast or crew as dict
    with pytest.raises(EmptyMaterialError):
        structor = Structor(cast=dcast)  # missing both crew and data need one or the other

    # creates custom clan because pick cast and crew as dict that does not match
    # mark of any in AllClanDom AllCastDom, changed field labels from f, dt to fn,dts)
    dcast = {
                'fn': Castage(Number, ipn='numh'),
                'dts': Castage(Dater, ipn='dts')
            }

    dcrew = {
                'fn': 'a',
                'dts': '2026-07-12T15:43:52.000000+00:00',
            }

    structor = Structor(cast=dcast, crew=dcrew)
    assert structor.data.__class__.__name__ == 'fn_dts'
    assert structor.clan.__name__ == 'fn_dts'
    assert structor.name == 'fn_dts'
    assert structor.cast.__class__.__name__ == 'fn_dts'
    assert structor.crew.__class__.__name__ == 'fn_dts'
    assert structor.asdict == dcrew
    assert structor.qb64 == 'MAAK1AAG2026-07-12T15c43c52d000000p00c00'
    assert structor.qb64b == b'MAAK1AAG2026-07-12T15c43c52d000000p00c00'
    assert structor.qb2 ==(b'0\x00\n\xd4\x00\x06\xdbM\xba\xfbN\xfe\xd7d\xf5\xe5\xce7s\x9d\x9d\xd3M4'
                           b'\xd3Jt\xd1\xcd4')

    with pytest.raises(InvalidValueError):  # # on the fly clan not in ClanCodens
        assert structor.enclose([structor]) == enclqb64
    with pytest.raises(InvalidValueError):  # # on the fly clan not in ClanCodens
        assert structor.enclose([structor], cold=Colds.bny) == enclqb2


    # Test no clan and cast or crew as dict
    with pytest.raises(EmptyMaterialError):
        structor = Structor(cast=dcast)  # missing crew or data need one or the other

    with pytest.raises(InvalidValueError):
        structor = Structor(crew=dcrew)  # missing cast for custom clan from crew


    # test multiple structors in  enclose and extract
    num = 36
    number = Number(num=num)
    snq = number.qb64
    assert snq == 'MAAk'
    snh = number.snh
    assert snh == "24"

    dts = '2026-07-12T16:41:51.347874+00:00' # nowIso8601()
    dater = Dater(dts=dts)
    dtq = dater.qb64
    assert dtq == '1AAG2026-07-12T16c41c51d347874p00c00'

    cast = ACastDom.FirstSeen  # non-naive cast with non-None ipns
    crew0 = FirstSeen(f=snh, dt=dts)  # use crew (non-naive)
    structor0 = Structor(cast=cast, crew=crew0)
    assert structor0.crew == crew0

    num = 11
    number = Number(num=num)
    snq = number.qb64
    assert snq == 'MAAL'
    snh = number.snh
    assert snh == "b"

    dts = '2026-07-12T16:43:32.798103+00:00' # nowIso8601()
    dater = Dater(dts=dts)
    dtq = dater.qb64
    assert dtq == '1AAG2026-07-12T16c43c32d798103p00c00'

    data1 = FirstSeen(f=number, dt=dater)  # use data
    structor1 = Structor(data=data1)
    structor1.data == data1
    crew1 = structor1.crew

    num = 0
    number = Number(num=num)
    snq = number.qb64
    assert snq == 'MAAA'
    snh = number.snh
    assert snh == "0"

    dts = '2026-07-12T16:48:52.431388+00:00' # nowIso8601()
    dater = Dater(dts=dts)
    dtq = dater.qb64
    assert dtq == '1AAG2026-07-12T16c48c52d431388p00c00'

    ncast = FirstSeen(f=Castage(Number),
                      dt=Castage(Dater))   # naive no ipn
    ncrew2 = FirstSeen(f=snq, dt=dtq)  # naive crew
    crew2 = FirstSeen(f=snh, dt=dts)  # non naive crew
    structor2 = Structor(cast=ncast, crew=ncrew2)  # naive with ncast and ncrew
    assert structor2.crew == ncrew2

    structors = [structor0, structor1, structor2]

    enclosure = Structor.enclose(structors)
    assert enclosure == (b'-OAeMAAk1AAG2026-07-12T16c41c51d347874p00c00'
                         b'MAAL1AAG2026-07-12T16c43c32d798103p00c00'
                         b'MAAA1AAG2026-07-12T16c48c52d431388p00c00')

    # round trip
    crews = [crew0, crew1, crew2]  # roundtrips as non naive crew
    extracts = Structor.extract(qb64b=enclosure)
    ecrews = [extract.crew for extract in extracts]
    assert ecrews == crews
    eqb64s = [extract.qb64 for extract in extracts]
    assert eqb64s == \
    [
        'MAAk1AAG2026-07-12T16c41c51d347874p00c00',
        'MAAL1AAG2026-07-12T16c43c32d798103p00c00',
        'MAAA1AAG2026-07-12T16c48c52d431388p00c00'
    ]

    """End Test"""


def test_structor_saidive():
    """Test Structor with saids"""

    nonceq = 'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd'
    noncer = Noncer(nonce=nonceq)
    anonceq = 'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ'
    anoncer = Noncer(nonce=anonceq)
    labeler = Labeler(text="issued")
    text = labeler.text
    textq = labeler.qb64

    # manually compute said
    tail = ''.join([nonceq, anonceq, textq])
    code = DigDex.Blake3_256
    size = Noncer._fullSize(code=code)
    ser = '#' * size + tail  # prepend dummy to tail end
    assert ser == '############################################aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPdEBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ0Missued'
    snoncer = Noncer(ser=ser.encode(), code=code)  # said nonce
    snonceq = snoncer.qb64
    said = snonceq
    assert said == 'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769'
    qb64 = 'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPdEBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ0Missued'
    crew = BlindState(d='EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769',
                                       u='aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd',
                                       td='EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
                                       ts='issued')
    cast = ACastDom.BlindState  # defined dom cast with non-None ipns

    # create said using makify  said nonce
    mnoncer = Noncer(nonce='')
    data = BlindState(d=mnoncer, u=noncer, td=anoncer, ts=labeler)  # data with empty mnoncer

    structor = Structor(data=data, cast=cast, makify=True, saidive=True)
    assert structor.said == said
    assert structor.saidb == said.encode()
    assert structor.crew == crew
    assert structor.qb64 == qb64


    # test round trip with verify
    structor = Structor(qb64=qb64, cast=cast, saidive=True)
    assert structor.said == said
    assert structor.crew == crew


    # test FullNode and FullLeaf Structors with non-default saidive field label
    tuid = '0ACiicCYoKAqao8qDdnlFVrY'

    # FullNode Structuremake instance
    data = FullNode(tab=Tagger(tag=Tabs.node),
                    tuid=Noncer(nonce=tuid),
                    said=Noncer(nonce=""),  # empty said
                    span=Number(num=4),
                    limb=Noncer(num= (5 << 252), code=DigDex.Blake3_256),
                    left=Noncer(nonce=""),
                    right=Noncer(nonce=""))

    structor = Structor(data=data, makify=True)  # makify so compute said
    assert structor.saidive == True == FullNode.Saidive
    assert structor.saids == dict(said=DigDex.Blake3_256) == FullNode.Saids
    assert structor.dummy == FullNode.Dummy == "#"
    assert structor.said == 'EAo-U46Ka5hcqbFzE7UZkHibM1RtuTJ2XZqCyq1SOq6s'
    assert structor.data.said.qb64 == structor.said

    data = structor.data
    structor = Structor(data=data, verify=True)  # test verify
    assert structor.said == 'EAo-U46Ka5hcqbFzE7UZkHibM1RtuTJ2XZqCyq1SOq6s'

    data = FullLeaf(tab=Tagger(tag=Tabs.leaf),
                    tuid=Noncer(nonce=tuid),
                    said=Noncer(nonce=""),
                    span=Number(num=256),
                    limb=Noncer(num= (1 << 255), code=DigDex.Blake3_256))

    structor = Structor(data=data, makify=True)  # makify so compute said
    assert structor.saidive == True == FullLeaf.Saidive
    assert structor.saids == dict(said=DigDex.Blake3_256) == FullLeaf.Saids
    assert structor.dummy == FullLeaf.Dummy == "#"
    assert structor.said == 'EDLbCF6fGry4Bsi8bIX8ZsQ0UNTPP4zQxmQciUfEjROE'
    assert structor.data.said.qb64 == structor.said

    data = structor.data
    structor = Structor(data=data, verify=True)  # test verify
    assert structor.said == 'EDLbCF6fGry4Bsi8bIX8ZsQ0UNTPP4zQxmQciUfEjROE'
    """Done Test"""


def test_structor_enclose_extract_tabbed():
    """Test Structor .enclose and .extract with tabbed clans"""

    # test FullNode and FullLeaf Structors with non-default saidive field label
    tuid = '0ACiicCYoKAqao8qDdnlFVrY'

    # FullNode Structor make instance
    data = FullNode(tab=Tagger(tag=Tabs.node),
                    tuid=Noncer(nonce=tuid),
                    said=Noncer(nonce=""),  # empty said
                    span=Number(num=4),
                    limb=Noncer(num= (5 << 252), code=DigDex.Blake3_256),
                    left=Noncer(nonce=""),
                    right=Noncer(nonce=""))

    fullnode = Structor(data=data, makify=True)  # makify so compute said
    assert fullnode.clan == FullNode
    assert fullnode.clan in TClanDom

    # FullLeaf Structor make instance
    data = FullLeaf(tab=Tagger(tag=Tabs.leaf),
                    tuid=Noncer(nonce=tuid),
                    said=Noncer(nonce=""),
                    span=Number(num=256),
                    limb=Noncer(num= (1 << 255), code=DigDex.Blake3_256))

    fullleaf = Structor(data=data, makify=True)  # makify so compute said
    assert fullleaf.clan == FullLeaf
    assert fullleaf.clan in TClanDom

    # Proofage Structor make instance
    data = Proofage(tab=Tagger(tag=Tabs.proof),
                    tuid=Noncer(nonce=tuid),
                    root=Noncer(nonce=fullnode.said),
                    kind=Truther(truth=True))

    proof = Structor(data=data, makify=True)  # makify so compute said
    assert proof.clan == Proofage
    assert proof.clan in TClanDom

    # Treeage Structor make instance
    data = Treeage(tab=Tagger(tag=Tabs.tree),
                   tuid=Noncer(nonce=tuid),
                   root=Noncer(nonce=fullnode.said))

    tree = Structor(data=data, makify=True)  # makify so compute said
    assert tree.clan == Treeage
    assert tree.clan in TClanDom


    # make infos
    isaid0 = 'EPEyrH2H4BwnYnoBMa1f_BgOUGkjbgb4401f74WkXiq9'
    data = Infoage(tab=Tagger(tag=Tabs.info),
                   info=Noncer(nonce=isaid0))
    info0 = Structor(data=data, makify=True)  # makify so compute said
    assert info0.data.info.qb64 == isaid0
    assert info0.clan == Infoage
    assert info0.clan in TClanDom

    isaid1 = 'EBg0nWFi_-_5S_qmdHAMuHEN5S5lR3BWRmX9q27O8Sdj'
    data = Infoage(tab=Tagger(tag=Tabs.info),
                   info=Noncer(nonce=isaid1))
    info1 = Structor(data=data, makify=True)  # makify so compute said
    assert info1.data.info.qb64 == isaid1
    assert info1.clan == Infoage
    assert info1.clan in TClanDom

    # test enclose and extract
    enstructors = [fullnode, fullleaf]
    ims = Structor.enclose(enstructors)
    tims = bytes(ims)  # save for later
    assert ims == (b'-dA-Xnod0ACiicCYoKAqao8qDdnlFVrYEAo-U46Ka5hcqbFzE7UZkHibM1RtuTJ2'
                   b'XZqCyq1SOq6sMAAEEFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1AAP'
                   b'1AAPXlea0ACiicCYoKAqao8qDdnlFVrYEDLbCF6fGry4Bsi8bIX8ZsQ0UNTPP4zQ'
                   b'xmQciUfEjROEMAEAEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')

    exstructors = Structor.extract(qb64b=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2

    ims = Structor.enclose(enstructors, cold=Colds.bny)
    assert ims == decodeB64(tims)

    exstructors = Structor.extract(qb2=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2

    enstructors = [fullleaf, fullnode]
    ims = Structor.enclose(enstructors)
    tims = bytes(ims)  # save for later
    assert ims == (b'-dA-Xlea0ACiicCYoKAqao8qDdnlFVrYEDLbCF6fGry4Bsi8bIX8ZsQ0UNTPP4zQ'
                   b'xmQciUfEjROEMAEAEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAXnod'
                   b'0ACiicCYoKAqao8qDdnlFVrYEAo-U46Ka5hcqbFzE7UZkHibM1RtuTJ2XZqCyq1S'
                   b'Oq6sMAAEEFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1AAP1AAP')

    exstructors = Structor.extract(qb64b=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2

    ims = Structor.enclose(enstructors, cold=Colds.bny)
    assert ims == decodeB64(tims)

    exstructors = Structor.extract(qb2=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2

    enstructors = [fullnode, fullnode]
    ims = Structor.enclose(enstructors)
    tims = bytes(ims)  # save for later
    assert ims == (b'-dBAXnod0ACiicCYoKAqao8qDdnlFVrYEAo-U46Ka5hcqbFzE7UZkHibM1RtuTJ2'
                   b'XZqCyq1SOq6sMAAEEFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1AAP'
                   b'1AAPXnod0ACiicCYoKAqao8qDdnlFVrYEAo-U46Ka5hcqbFzE7UZkHibM1RtuTJ2'
                   b'XZqCyq1SOq6sMAAEEFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1AAP'
                   b'1AAP')

    exstructors = Structor.extract(qb64b=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2

    ims = Structor.enclose(enstructors, cold=Colds.bny)
    assert ims == decodeB64(tims)

    exstructors = Structor.extract(qb2=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2

    enstructors = [fullleaf, fullleaf]
    ims = Structor.enclose(enstructors)
    tims = bytes(ims)  # save for later
    assert ims == (b'-dA8Xlea0ACiicCYoKAqao8qDdnlFVrYEDLbCF6fGry4Bsi8bIX8ZsQ0UNTPP4zQ'
                   b'xmQciUfEjROEMAEAEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAXlea'
                   b'0ACiicCYoKAqao8qDdnlFVrYEDLbCF6fGry4Bsi8bIX8ZsQ0UNTPP4zQxmQciUfE'
                   b'jROEMAEAEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')

    exstructors = Structor.extract(qb64b=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2

    ims = Structor.enclose(enstructors, cold=Colds.bny)
    assert ims == decodeB64(tims)

    exstructors = Structor.extract(qb2=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2

    enstructors = [proof, fullnode, fullleaf]
    ims = Structor.enclose(enstructors)
    tims = bytes(ims)  # save for later
    assert ims == (b'-dBRXprf0ACiicCYoKAqao8qDdnlFVrYEAo-U46Ka5hcqbFzE7UZkHibM1RtuTJ2'
                b'XZqCyq1SOq6s1AAMXnod0ACiicCYoKAqao8qDdnlFVrYEAo-U46Ka5hcqbFzE7UZ'
                b'kHibM1RtuTJ2XZqCyq1SOq6sMAAEEFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
                b'AAAAAAAA1AAP1AAPXlea0ACiicCYoKAqao8qDdnlFVrYEDLbCF6fGry4Bsi8bIX8'
                b'ZsQ0UNTPP4zQxmQciUfEjROEMAEAEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
                b'AAAAAAAA')

    exstructors = Structor.extract(qb64b=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2

    ims = Structor.enclose(enstructors, cold=Colds.bny)
    assert ims == decodeB64(tims)

    exstructors = Structor.extract(qb2=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2

    enstructors = [tree, fullleaf, fullleaf]
    ims = Structor.enclose(enstructors)
    tims = bytes(ims)  # save for later
    assert ims == (b'-dBOXtre0ACiicCYoKAqao8qDdnlFVrYEAo-U46Ka5hcqbFzE7UZkHibM1RtuTJ2'
          b'XZqCyq1SOq6sXlea0ACiicCYoKAqao8qDdnlFVrYEDLbCF6fGry4Bsi8bIX8ZsQ0'
          b'UNTPP4zQxmQciUfEjROEMAEAEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
          b'AAAAXlea0ACiicCYoKAqao8qDdnlFVrYEDLbCF6fGry4Bsi8bIX8ZsQ0UNTPP4zQ'
          b'xmQciUfEjROEMAEAEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')


    exstructors = Structor.extract(qb64b=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2

    ims = Structor.enclose(enstructors, cold=Colds.bny)
    assert ims == decodeB64(tims)

    exstructors = Structor.extract(qb2=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2


    enstructors = [tree, info0, info1]
    ims = Structor.enclose(enstructors)
    tims = bytes(ims)  # save for later
    assert ims == (b'-dAqXtre0ACiicCYoKAqao8qDdnlFVrYEAo-U46Ka5hcqbFzE7UZkHibM1RtuTJ2'
          b'XZqCyq1SOq6sXifoEPEyrH2H4BwnYnoBMa1f_BgOUGkjbgb4401f74WkXiq9Xifo'
          b'EBg0nWFi_-_5S_qmdHAMuHEN5S5lR3BWRmX9q27O8Sdj')


    exstructors = Structor.extract(qb64b=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2

    ims = Structor.enclose(enstructors, cold=Colds.bny)
    assert ims == decodeB64(tims)

    exstructors = Structor.extract(qb2=ims, strip=True)
    assert not ims
    for i in range(len(enstructors)):
        assert enstructors[i].qb64 == exstructors[i].qb64
        assert enstructors[i].qb2 == exstructors[i].qb2


    """Done Test"""


def test_sealer_class():
    """test Sealer class variables etc"""
    assert Sealer.Clans == SClanDom
    assert Sealer.Casts == SCastDom
    assert Sealer.Names == \
    {
        ('d',): 'SealDigest',
        ('rd',): 'SealRoot',
        ('i', 's', 'd'): 'SealEvent',
        ('s', 'd'): 'SealSource',
        ('i',): 'SealLast',
        ('bi', 'd'): 'SealBack',
        ('t', 'd'): 'SealKind',
        ('nd',): 'SealNonce',
    }
    assert Sealer.ClanCodens == \
    {
        'SealDigest': 'DigestSealSingles',
        'SealRoot': 'MerkleRootSealSingles',
        'SealEvent': 'SealSourceTriples',
        'SealSource': 'SealSourceCouples',
        'SealLast': 'SealSourceLastSingles',
        'SealBack': 'BackerRegistrarSealCouples',
        'SealKind': 'TypedDigestSealCouples',
        'SealNonce': 'NonceSealSingles',
    }

    assert Sealer.CodenClans == \
    {
        'DigestSealSingles': 'SealDigest',
        'MerkleRootSealSingles': 'SealRoot',
        'SealSourceTriples': 'SealEvent',
        'SealSourceCouples': 'SealSource',
        'SealSourceLastSingles': 'SealLast',
        'BackerRegistrarSealCouples': 'SealBack',
        'TypedDigestSealCouples': 'SealKind',
        'NonceSealSingles': 'SealNonce',
    }

    """End Test"""


def test_sealer():
    """test sealer instance"""

    with pytest.raises(InvalidValueError):
        sealer = Sealer()  # test default


    aid = 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zR'
    prefixer = Prefixer(qb64=aid)
    num = 14
    number = Number(num=num)
    snq = number.qb64
    assert snq == 'MAAO'
    snh = number.snh
    assert snh == 'e'
    dig = 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'
    diger = Diger(qb64=dig)

    # Test with single field namedtuple for data

    data = SealDigest(d=diger)
    clan = SealDigest
    cast = SCastDom.SealDigest  # defined dom cast
    ncast = SealDigest(d=Castage(Diger))  # naive cast
    crew = SealDigest(d=dig)
    ncrew = crew  # since Castage.ipn is None
    name = SealDigest.__name__

    dncast = ncast._asdict()
    dcrew = crew._asdict()

    assert data._fields == SealDigest._fields
    klas = data.__class__
    assert klas == clan

    qb64 = diger.qb64
    qb2 = diger.qb2

    # Test data
    sealer = Sealer(data=data)
    assert sealer.data == data
    assert sealer.clan == clan
    assert sealer.name == name
    assert sealer.cast == ncast
    assert sealer.crew == crew == ncrew
    assert sealer.asdict == dcrew == {'d': 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'}
    assert sealer.qb64 == qb64
    assert sealer.qb64b == qb64.encode()
    assert sealer.qb2 == qb2

    # test round trip using naive cast
    sealer = Sealer(cast=ncast, qb64=diger.qb64)
    assert isinstance(sealer.data, SealDigest)
    assert sealer.data.d.qb64 == diger.qb64 # not same instance but same serialization
    assert sealer.clan == clan
    assert sealer.name == name
    assert sealer.cast == ncast == cast  # since ipn == None
    assert sealer.crew == crew
    assert sealer.asdict == crew._asdict()

    # test round trip using known cast (not naive)
    sealer = Sealer(cast=cast, qb64=diger.qb64)
    assert isinstance(sealer.data, SealDigest)
    assert sealer.data.d.qb64 == diger.qb64 # not same instance but same serialization
    assert sealer.clan == clan
    assert sealer.name == name
    assert sealer.cast == cast == ncast  # since ipn == None
    assert sealer.crew == crew
    assert sealer.asdict == crew._asdict()

    # Test no clan but with one or the other of cast and crew as dict or namedtuple
    sealer = Sealer(crew=crew)  # crew uses known cast i.e. not naive cast
    assert sealer.clan == clan
    assert sealer.name == name
    assert sealer.cast == cast
    assert sealer.crew == crew
    assert sealer.asdict == crew._asdict()
    assert sealer.qb64 == qb64
    assert sealer.qb64b == qb64.encode()
    assert sealer.qb2 == qb2

    sealer = Sealer(crew=dcrew)  # crew uses known cast i.e. not naive cast
    assert sealer.clan == clan
    assert sealer.name == name
    assert sealer.cast == cast
    assert sealer.crew == crew
    assert sealer.asdict == crew._asdict()
    assert sealer.qb64 == qb64
    assert sealer.qb64b == qb64.encode()
    assert sealer.qb2 == qb2

    # naive cast as dict gets converted to known (not-naive) cast
    sealer = Sealer(cast=dncast, crew=dcrew)
    assert sealer.clan == clan
    assert sealer.name == name
    assert sealer.cast == cast  # tuple compare is by field value not type
    assert sealer.crew == crew
    assert sealer.asdict == crew._asdict()
    assert sealer.qb64 == qb64
    assert sealer.qb64b == qb64.encode()
    assert sealer.qb2 == qb2

    # Test with multiple field namedtuple for data

    data = SealEvent(i=prefixer, s=number, d=diger)
    clan = SealEvent
    cast = SealEvent(i=Castage(Prefixer),
                     s=Castage(Number, "numh"),
                     d=Castage(Diger))
    # naive cast since data does not provide ipn for number
    ncast = SealEvent(i=Castage(Prefixer),
                     s=Castage(Number),
                     d=Castage(Diger))

    crew = SealEvent(i=aid, s=snh, d=dig)
    # naive crew since data does not provide ipn for number
    ncrew = SealEvent(i=aid, s=snq, d=dig)

    name = SealEvent.__name__

    dncast = ncast._asdict()
    dcrew = crew._asdict()
    dncrew = ncrew._asdict()

    assert data._fields == SealEvent._fields
    klas = data.__class__
    assert klas == clan

    qb64 = prefixer.qb64 + number.qb64 + diger.qb64  # ''.join(crew)
    qb64b = qb64.encode()
    qb2 = prefixer.qb2 + number.qb2 + diger.qb2
    enclqb64 = bytearray(b'-TAXBN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zRMAAOELC5L3iBVD77'
                         b'd_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux')
    enclqb2 = bytearray(b'\xf90\x17\x04\xdeK\xbbDj\xa6\xd9\x89\x0b\xe8\x97\x12WL2\xb9'
                    b'D{\x0e\xd0\xd3[^\xd9\xf2\xe0\xaaV\xea[\xdc\xd10\x00\x0e\x10'
                    b'\xb0\xb9/x\x81T>\xfbw\xf3\x18m\x81\x86\tD \xa9\x00c\xbbZ8\xc7'
                    b'U\x1d\xfb=\xac/\xeb\xb1')

    # Test data with naive
    sealer = Sealer(data=data, naive=True)  # force naive cast
    assert sealer.data == data
    assert sealer.clan == clan
    assert sealer.name == name
    assert sealer.cast == ncast != cast  # since ipn for s is not None
    assert sealer.crew == ncrew
    assert sealer.asdict == dncrew == \
           {'i': 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zR',
            's': 'MAAO',
            'd': 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'}
    assert sealer.qb64 == qb64
    assert sealer.qb64b == qb64.encode()
    assert sealer.qb2 == qb2


    # test round trip with enclose  extract  esealer not naive via extraction process
    assert sealer.enclose([sealer]) == enclqb64
    assert sealer.enclose([sealer], cold=Colds.bny) == enclqb2

    ims = bytearray(enclqb64)
    esealer = Sealer.extract(qb64=ims)[0]
    assert isinstance(esealer, Sealer)
    assert esealer.clan == clan
    assert esealer.name == name
    assert esealer.cast == cast  # since look up cast from clan from ctr
    assert esealer.crew == crew  # since look up crew cast from clan from ctr
    assert esealer.asdict == dcrew
    assert esealer.qb64 == qb64
    assert esealer.qb64b == qb64b
    assert esealer.qb2 == qb2
    assert esealer.enclose([sealer]) == enclqb64
    assert esealer.enclose([sealer], cold=Colds.bny) == enclqb2
    assert ims  # not stripped

    esealer = Sealer.extract(qb64=ims, strip=True)[0]
    assert isinstance(esealer, Sealer)
    assert esealer.clan == clan
    assert esealer.name == name
    assert esealer.cast == cast  # since look up cast from clan from ctr
    assert esealer.crew == crew  # since look up crew cast from clan from ctr
    assert esealer.asdict == dcrew
    assert esealer.qb64 == qb64
    assert esealer.qb64b == qb64b
    assert esealer.qb2 == qb2
    assert not ims  # stripped

    # test round trip with extract qb2
    ims = bytearray(enclqb2)
    esealer = Sealer.extract(qb2=ims)[0]
    assert isinstance(esealer, Sealer)
    assert esealer.clan == clan
    assert esealer.name == name
    assert esealer.cast == cast  # since look up cast from clan from ctr
    assert esealer.crew == crew  # since look up crew cast from clan from ctr
    assert esealer.asdict == dcrew
    assert esealer.qb64 == qb64
    assert esealer.qb64b == qb64b
    assert esealer.qb2 == qb2
    assert esealer.enclose([esealer]) == enclqb64
    assert esealer.enclose([esealer], cold=Colds.bny) == enclqb2
    assert ims  # not stripped
    esealer = Sealer.extract(qb2=ims, strip=True)[0]
    assert isinstance(esealer, Sealer)
    assert esealer.clan == clan
    assert esealer.name == name
    assert esealer.cast == cast  # since look up cast from clan from ctr
    assert esealer.crew == crew  # since look up crew cast from clan from ctr
    assert esealer.asdict == dcrew
    assert esealer.qb64 == qb64
    assert esealer.qb64b == qb64b
    assert esealer.qb2 == qb2
    assert not ims  # stripped

    # test round trip using naive cast
    sealer = Sealer(cast=ncast, qb64=qb64)
    assert isinstance(sealer.data, SealEvent)
    assert sealer.data.s.qb64 == number.qb64 # not same instance but same serialization
    assert sealer.clan == clan
    assert sealer.name == name
    assert sealer.cast == ncast != cast  # since ipn for s is not None
    assert sealer.crew == ncrew
    assert sealer.asdict == dncrew == \
           {'i': 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zR',
            's': 'MAAO',
            'd': 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'}

    # test round trip using known cast (not naive)
    sealer = Sealer(cast=cast, qb64=qb64)
    assert isinstance(sealer.data, SealEvent)
    assert sealer.data.d.qb64 == diger.qb64 # not same instance but same serialization
    assert sealer.clan == clan
    assert sealer.name == name
    assert sealer.cast == cast != ncast  # since ipn for s is not None
    assert sealer.crew == crew
    assert sealer.asdict == dcrew == \
           {'i': 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zR',
            's': 'e',
            'd': 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'}

    # Test data non-naive
    sealer = Sealer(data=data)
    assert sealer.data == data
    assert sealer.clan == clan
    assert sealer.name == name
    assert sealer.cast == cast
    assert sealer.crew == crew
    assert sealer.asdict == dcrew == \
           {
               'i': 'BN5Lu0RqptmJC-iXEldMMrlEew7Q01te2fLgqlbqW9zR',
               's': 'e',
               'd': 'ELC5L3iBVD77d_MYbYGGCUQgqQBju1o4x1Ud-z2sL-ux'
           }
    assert sealer.qb64 == qb64
    assert sealer.qb64b == qb64.encode()
    assert sealer.qb2 == qb2


    # Test no clan but with one or the other of cast and crew as dict or namedtuple
    sealer = Sealer(crew=crew)  # uses known cast i.e not naive
    assert sealer.clan == clan
    assert sealer.name == name
    assert sealer.cast == cast
    assert sealer.crew == crew
    assert sealer.asdict == dcrew
    assert sealer.qb64 == qb64
    assert sealer.qb64b == qb64.encode()
    assert sealer.qb2 == qb2

    sealer = Sealer(crew=dcrew)  # uses known cast i.e. not naive
    assert sealer.clan == clan
    assert sealer.name == name
    assert sealer.cast == cast
    assert sealer.crew == crew
    assert sealer.asdict == dcrew
    assert sealer.qb64 == qb64
    assert sealer.qb64b == qb64.encode()
    assert sealer.qb2 == qb2

    # uses naive cast as dict which uses known cast (i.e. not-naive cast)
    sealer = Sealer(cast=dncast, crew=dcrew)
    assert sealer.clan == clan
    assert sealer.name == name
    assert sealer.cast == cast  # tuple compare is by field value not type
    assert sealer.crew == crew
    assert sealer.asdict == dcrew
    assert sealer.qb64 == qb64
    assert sealer.qb64b == qb64.encode()
    assert sealer.qb2 == qb2

    # Test SealKind and TypedDigestSealCouples
    verser = Verser(proto='OCSR')
    assert verser.qb64 == 'YOCSRCAA'
    crew = SealKind(t=verser.qb64, d='EHYFmR_QWCLz8gZyhc4BQ8xJ-ftZ6OA4fNmuu1ZAvyTE')
    sealer = Sealer(crew=crew)
    assert sealer.qb64 == 'YOCSRCAAEHYFmR_QWCLz8gZyhc4BQ8xJ-ftZ6OA4fNmuu1ZAvyTE'
    # enclose and extend with quadlet counter,
    ims = Sealer.enclose([sealer]) #enclose defaults to V2
    assert ims == bytearray(b'-WANYOCSRCAAEHYFmR_QWCLz8gZyhc4BQ8xJ-ftZ6OA4fNmuu1ZAvyTE')
    esealer = Sealer.extract(qb64=ims, strip=True)[0]
    assert esealer.crew == crew

    # Test SealNonce
    salt = b'saltynoncerawval'
    salter = Salter(raw=salt)
    noncer = Noncer(raw=salter.stretch(path="test"), code=NonceDex.Salt_256)
    assert noncer.qb64 == 'aJ7zsobF1x9SgXR3KWEEUZJ7yXAe_X9185GmohJE23PG'

    crew = SealNonce(nd= 'aJ7zsobF1x9SgXR3KWEEUZJ7yXAe_X9185GmohJE23PG')
    sealer = Sealer(crew=crew)
    assert sealer.qb64 == 'aJ7zsobF1x9SgXR3KWEEUZJ7yXAe_X9185GmohJE23PG'
    # enclose and extend with quadlet counter,
    ims = Sealer.enclose([sealer]) #enclose defaults to V2
    assert ims == (b'-NALaJ7zsobF1x9SgXR3KWEEUZJ7yXAe_X9185GmohJE23PG')
    esealer = Sealer.extract(qb64=ims, strip=True)[0]
    assert esealer.crew == crew
    """Done Test"""


def test_blinder_class():
    """test Blinder class variables etc"""
    assert Blinder.Clans == BSClanDom
    assert Blinder.Casts == BSCastDom
    assert Blinder.Names == \
    {
        ('d', 'u', 'td', 'ts'): 'BlindState',
        ('d', 'u', 'td', 'ts', 'bn', 'bd'): 'BoundState'
    }

    assert Blinder.ClanCodens == \
    {
        'BlindState': 'BlindedStateQuadruples',
        'BoundState': 'BoundStateSextuples'
    }

    assert Blinder.CodenClans == \
    {
        'BlindedStateQuadruples': 'BlindState',
        'BoundStateSextuples': 'BoundState'
    }

    assert Blinder.Saidive == True
    assert Blinder.Saids == dict(d=DigDex.Blake3_256)
    assert Blinder.Tier == Tiers.low

    # test makeUUID class method
    salt = '0ABdM7EmNFAlGe05ng6s1ljh'
    salter = Salter(qb64=salt)  # default tier is Tiers.low
    assert salter.qb64 == salt
    sn = 1
    path = Number(num=sn).snh
    assert path == '1'
    uuid = Noncer(raw=salter.stretch(path=path), code=NonceDex.Salt_256).qb64
    assert uuid == 'aE3_MHQbvGMppHB9ZiRxhIq6oEoYPm8AGBxMmSrcBCG_'

    muuid = Blinder.makeUE(salt=salt, sn=sn)
    assert muuid == uuid

    #Test blind classmethod
    #salt = Salter().qb64
    salt = '0ABdM7EmNFAlGe05ng6s1ljh'
    salter = Salter(qb64=salt)  # default tier is Tiers.low
    assert salter.qb64 == salt
    sn = 1
    path = Number(num=sn).snh
    assert path == '1'
    uuid = Noncer(raw=salter.stretch(path=path), code=NonceDex.Salt_256).qb64
    assert uuid == 'aE3_MHQbvGMppHB9ZiRxhIq6oEoYPm8AGBxMmSrcBCG_'
    acdc = ''
    state = ''
    said = 'EGwVS-ldAC1LTERsS34nsZITPqb4xc0CCzVTKgLST5NV'

    # test default as placeholder
    blinder = Blinder.blind(salt=salt, sn=sn)  # defaults acdc='' sn=1, tier=Tiers.low
    assert blinder.clan == BlindState
    assert blinder.said == said
    assert blinder.blid == said
    assert blinder.ue == uuid
    assert blinder.acdc == acdc
    assert blinder.state == state
    assert blinder.bsn == None
    assert blinder.bnh == None
    assert blinder.bnhb == None
    assert blinder.bd == None
    assert blinder.bdb == None
    assert blinder.crew == BlindState(d='EGwVS-ldAC1LTERsS34nsZITPqb4xc0CCzVTKgLST5NV',
                                      u='aE3_MHQbvGMppHB9ZiRxhIq6oEoYPm8AGBxMmSrcBCG_',
                                      td='',
                                      ts='')


    states = ['issued', 'revoked']
    # test if unblinded is acdc or placeholder, generate uuid from salt and sn
    unblinder = Blinder.unblind(said=said,
                                acdc='EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
                                states=states,
                                salt=salt,
                                sn=sn)
    assert unblinder
    assert unblinder.crew == blinder.crew

    salt = '0ABdM7EmNFAlGe05ng6s1ljh'
    salter = Salter(qb64=salt)  # default tier is Tiers.low
    assert salter.qb64 == salt
    sn = 2
    path = Number(num=sn).snh
    assert path == '2'
    uuid = Noncer(raw=salter.stretch(path=path), code=NonceDex.Salt_256).qb64
    assert uuid == 'aB3RS8CZP2ds_ZgUyJBuJyim8P8qLRG9wMANIkWPGzev'
    acdc = 'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ'
    state = 'revoked'
    said = 'EGhjWjnjDTBTQ5uZ-17_nipeMzaCaADNeMBXa8QmmBev'
    blinder = Blinder.blind(acdc=acdc, state=state, salt=salt, sn=sn)  # defaults tier=Tiers.low
    assert blinder.clan == BlindState
    assert blinder.crew == BlindState(d='EGhjWjnjDTBTQ5uZ-17_nipeMzaCaADNeMBXa8QmmBev',
                                      u='aB3RS8CZP2ds_ZgUyJBuJyim8P8qLRG9wMANIkWPGzev',
                                      td='EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
                                      ts='revoked')

    assert blinder.said == said
    assert blinder.blid == said
    assert blinder.ue == uuid
    assert blinder.acdc == acdc
    assert blinder.state == state
    assert blinder.bsn == None
    assert blinder.bnh == None
    assert blinder.bnhb == None
    assert blinder.bd == None
    assert blinder.bdb == None

    # test if unblinded is acdc or placeholder, generate uuid from salt and sn
    unblinder = Blinder.unblind(said=said,
                                acdc=acdc,
                                states=states,
                                salt=salt,
                                sn=sn)
    assert unblinder
    assert unblinder.crew == blinder.crew

    #test unblind fails when wrong nonce
    uuid = 'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPA'
    blinder = Blinder.unblind(said=said, ue=uuid, acdc=acdc, states=states)
    assert blinder is None


    #Test blind classmethod bound=True
    #salt = Salter().qb64
    salt = '0ABdM7EmNFAlGe05ng6s1ljh'
    salter = Salter(qb64=salt)  # default tier is Tiers.low
    assert salter.qb64 == salt
    sn = 1
    path = Number(num=sn).snh
    assert path == '1'
    uuid = Noncer(raw=salter.stretch(path=path), code=NonceDex.Salt_256).qb64
    assert uuid == 'aE3_MHQbvGMppHB9ZiRxhIq6oEoYPm8AGBxMmSrcBCG_'
    acdc = ''
    state = ''
    bsn = 0
    bd = ''

    said = 'EOj0JmuM1wUbifbztCdA6av1EdV7AYb0hRkUeScCm8G4'

    # test default as placeholder
    # defaults acdc='' sn=1, tier=Tiers.low, bsn=0, bsaid=''
    blinder = Blinder.blind(salt=salt, sn=sn, bound=True)
    assert blinder.clan == BoundState
    assert blinder.said == said
    assert blinder.blid == said
    assert blinder.ue == uuid
    assert blinder.acdc == acdc
    assert blinder.state == state
    assert blinder.bsn == bsn
    assert blinder.bnh == '0'
    assert blinder.bnhb == b'0'
    assert blinder.bd == bd
    assert blinder.bdb == bd.encode()
    assert blinder.crew == BoundState(d='EOj0JmuM1wUbifbztCdA6av1EdV7AYb0hRkUeScCm8G4',
                                      u='aE3_MHQbvGMppHB9ZiRxhIq6oEoYPm8AGBxMmSrcBCG_',
                                      td='',
                                      ts='',
                                      bn='0',
                                      bd='')

    states = ['issued', 'revoked']
    bd = 'EJOnAKXGaSyJ_43kit0V806NNeGWS07lfjybB1UcfWsv'
    bounds = [(2, bd)]
    # test if unblinded is acdc or placeholder, generate uuid from salt and sn
    unblinder = Blinder.unblind(said=said,
                                acdc='EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
                                states=states,
                                salt=salt,
                                sn=sn,
                                bound=True,
                                bounds=bounds)
    assert unblinder
    assert unblinder.crew == blinder.crew

    salt = '0ABdM7EmNFAlGe05ng6s1ljh'
    salter = Salter(qb64=salt)  # default tier is Tiers.low
    assert salter.qb64 == salt
    sn = 2
    path = Number(num=sn).snh
    assert path == '2'
    uuid = Noncer(raw=salter.stretch(path=path), code=NonceDex.Salt_256).qb64
    assert uuid == 'aB3RS8CZP2ds_ZgUyJBuJyim8P8qLRG9wMANIkWPGzev'
    acdc = 'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ'
    state = 'revoked'
    bsn = 2
    bd = 'EJOnAKXGaSyJ_43kit0V806NNeGWS07lfjybB1UcfWsv'

    said = 'EEeMsBUnPL6kXTRHZoLqkYCuvIAN8LjV-GpIet2Th2e9'

    # defaults tier=Tiers.low
    blinder = Blinder.blind(acdc=acdc, state=state, salt=salt, sn=sn,
                            bound=True, bsn=bsn, bd=bd)
    assert blinder.clan == BoundState
    assert blinder.crew == BoundState(d='EEeMsBUnPL6kXTRHZoLqkYCuvIAN8LjV-GpIet2Th2e9',
                                      u='aB3RS8CZP2ds_ZgUyJBuJyim8P8qLRG9wMANIkWPGzev',
                                      td='EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
                                      ts='revoked',
                                      bn='2',
                                      bd='EJOnAKXGaSyJ_43kit0V806NNeGWS07lfjybB1UcfWsv')

    assert blinder.said == said
    assert blinder.blid == said
    assert blinder.ue == uuid
    assert blinder.acdc == acdc
    assert blinder.state == state
    assert blinder.bsn == bsn
    assert blinder.bnh == '2'
    assert blinder.bnhb == b'2'
    assert blinder.bd == bd
    assert blinder.bdb == bd.encode()

    # test if unblinded is acdc or placeholder, generate uuid from salt and sn
    unblinder = Blinder.unblind(said=said,
                                acdc=acdc,
                                states=states,
                                salt=salt,
                                sn=sn,
                                bound=True,
                                bounds=bounds)
    assert unblinder
    assert unblinder.crew == blinder.crew

    #test unblind fails when wrong nonce
    uuid = 'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPA'
    blinder = Blinder.unblind(said=said, ue=uuid, acdc=acdc, states=states,
                              bound=True, bounds=bounds)
    assert blinder is None

    """Done Test"""


def test_blinder_unblind_leaves_caller_lists_alone():
    """test Blinder.unblind does not mutate the states or bounds it is given"""

    salt = '0ABdM7EmNFAlGe05ng6s1ljh'
    acdc = 'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ'

    # unblind adds the empty placeholder state to the states it tries. That addition
    # must not reach the caller's list, which may be a shared constant reused across
    # calls and iterated over elsewhere as "the states this issuer uses".
    states = ['issued', 'revoked']
    blinder = Blinder.blind(acdc=acdc, state='issued', salt=salt, sn=1)
    unblinder = Blinder.unblind(said=blinder.said, acdc=acdc, states=states,
                                salt=salt, sn=1)
    assert unblinder.crew == blinder.crew
    assert states == ['issued', 'revoked']          # not ['issued', 'revoked', '']

    # the placeholder trial still works, and still leaves the list alone
    placeholder = Blinder.blind(salt=salt, sn=1)
    unblinder = Blinder.unblind(said=placeholder.said, acdc=acdc, states=states,
                                salt=salt, sn=1)
    assert unblinder.crew.td == '' and unblinder.crew.ts == ''
    assert states == ['issued', 'revoked']

    # same for the bound state's (bsn, bd) pairs
    bounds = [(3, 'EFI7RD_-DnUD7WQFmU9wOgxNIufMICypEIhEsjuq6Ce4')]
    bound = Blinder.blind(acdc=acdc, state='issued', salt=salt, sn=1, bound=True,
                          bsn=bounds[0][0], bd=bounds[0][1])
    unblinder = Blinder.unblind(said=bound.said, acdc=acdc, states=states, salt=salt,
                                sn=1, bound=True, bounds=bounds)
    assert unblinder.crew == bound.crew
    assert bounds == [(3, 'EFI7RD_-DnUD7WQFmU9wOgxNIufMICypEIhEsjuq6Ce4')]
    assert states == ['issued', 'revoked']

    """Done Test"""


def test_blinder():
    """test blinder instance"""

    with pytest.raises(InvalidValueError):
        blinder = Blinder()  # test default

    nonceq = 'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd'
    noncer = Noncer(nonce=nonceq)
    anonceq = 'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ'
    anoncer = Noncer(nonce=anonceq)
    labeler = Labeler(text="issued")
    text = labeler.text
    textq = labeler.qb64

    # manually compute said
    tail = ''.join([nonceq, anonceq, textq])
    code = DigDex.Blake3_256
    size = Noncer._fullSize(code=code)
    ser = '#' * size + tail  # prepend dummy to tail end
    assert ser == '############################################aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPdEBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ0Missued'
    snoncer = Noncer(ser=ser.encode(), code=code)  # said nonce
    snonceq = snoncer.qb64
    assert snonceq == 'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769'
    name = BlindState.__name__
    assert name == 'BlindState'

    clan = BlindState
    cast = BSCastDom.BlindState  # defined dom cast with non-None ipns
    ncast = BlindState(d=Castage(snoncer.__class__),
                       u=Castage(noncer.__class__),
                       td=Castage(anoncer.__class__),
                       ts=Castage(labeler.__class__))  # naive cast
    crew = BlindState(d=snonceq, u=nonceq, td=anonceq, ts=text)
    ncrew = BlindState(d=snonceq, u=nonceq, td=anonceq, ts=textq)

    # create said using makify  said nonce
    mnoncer = Noncer(nonce='')
    data = BlindState(d=mnoncer, u=noncer, td=anoncer, ts=labeler)
    blinder = Blinder(data=data, cast=cast, makify=True)
    assert blinder.crew == BlindState(d='EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769',
                                      u='aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd',
                                      td='EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
                                      ts='issued')
    assert blinder.said == snonceq

    data = BlindState(d=snoncer, u=noncer, td=anoncer, ts=labeler)

    dncast = ncast._asdict()
    dcrew = crew._asdict()
    dncrew = ncrew._asdict()

    assert data._fields == BlindState._fields
    klas = data.__class__
    assert klas == clan

    qb64 = snoncer.qb64 + noncer.qb64 + anoncer.qb64 + labeler.qb64
    qb64b = qb64.encode()
    qb2 = snoncer.qb2 + noncer.qb2 + anoncer.qb2 + labeler.qb2
    enclqb64 = bytearray(b'-aAjEBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769aJte0a_x8dBbGQrB'
                        b'kdYRgkzvFlQss3ovVOkUz1L1YGPdEBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbY'
                        b'GGCUQgqQ0Missued')

    enclqb2 = bytearray(b'\xf9\xa0#\x10\x14\xc0)r\xf9\xb2-\xf5\xac"\x82\x8ac\xb0G\xf8'
          b'\tM\x19\x8bj\xa8\xb1\xbe\xb2D\x8f\x93\xb3+\xbe\xbdh\x9b^\xd1'
          b'\xaf\xf1\xf1\xd0[\x19\n\xc1\x91\xd6\x11\x82L\xef\x16T,\xb3z/'
          b'T\xe9\x14\xcfR\xf5`c\xdd\x10\x18\xee\xd6\x8e1\xd5G~\xcfk'
          b'\x0b\xfa\xecK\x0b\x92\xf7\x88\x15C\xef\xb7\x7f1\x86\xd8\x18`\x94B'
          b'\n\x90\xd0\xc8\xac\xb2\xe7\x9d')


    # Test data not naive
    blinder = Blinder(data=data)
    assert blinder.data == data
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast
    assert blinder.crew == crew
    assert blinder.asdict == dcrew == \
    {
        'd': 'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769',
        'u': 'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd',
        'td': 'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
        'ts': 'issued'
    }
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64b
    assert blinder.qb2 == qb2
    assert blinder.said == snonceq
    assert blinder.saidb == snonceq.encode()
    assert blinder.blid == blinder.said
    assert blinder.blidb == blinder.saidb
    assert blinder.ue == nonceq
    assert blinder.ueb == nonceq.encode()
    assert blinder.acdc == anonceq
    assert blinder.acdcb == anonceq.encode()
    assert blinder.state == text
    assert blinder.stateb == text.encode()

    # Test data force naive
    blinder = Blinder(data=data, naive=True)
    assert blinder.data == data
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == ncast != cast  # since naive data
    assert blinder.crew == ncrew != crew  # since naive data
    assert blinder.asdict == dncrew == \
    {
        'd': 'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769',
        'u': 'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd',
        'td': 'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
        'ts': '0Missued'
    }
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64b
    assert blinder.qb2 == qb2
    assert blinder.said == snonceq
    assert blinder.saidb == snonceq.encode()
    assert blinder.blid == blinder.said
    assert blinder.blidb == blinder.saidb
    assert blinder.ue == nonceq
    assert blinder.ueb == nonceq.encode()
    assert blinder.acdc == anonceq
    assert blinder.acdcb == anonceq.encode()
    assert blinder.state == text
    assert blinder.stateb == text.encode()

    # test round trip with enclose and extract qb64
    assert blinder.enclose([blinder]) == enclqb64  # ctr from clan
    assert blinder.enclose([blinder], cold=Colds.bny) == enclqb2  # ctr from clan
    ims = bytearray(enclqb64)
    eblinder = Blinder.extract(qb64=ims)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.asdict == dcrew
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert eblinder.enclose([eblinder]) == enclqb64
    assert eblinder.enclose([eblinder], cold=Colds.bny) == enclqb2
    assert eblinder.said == snonceq
    assert eblinder.saidb == snonceq.encode()
    assert ims  # not stripped
    eblinder = Blinder.extract(qb64=ims, strip=True)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.asdict == dcrew
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert not ims  # stripped
    # test round trip with extract qb2
    ims = bytearray(enclqb2)
    eblinder = Blinder.extract(qb2=ims)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.asdict == dcrew
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert eblinder.enclose([eblinder]) == enclqb64
    assert eblinder.enclose([eblinder], cold=Colds.bny) == enclqb2
    assert eblinder.said == snonceq
    assert eblinder.saidb == snonceq.encode()
    assert ims  # not stripped
    eblinder = Blinder.extract(qb2=ims, strip=True)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.asdict == dcrew
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert eblinder.said == snonceq
    assert eblinder.saidb == snonceq.encode()
    assert not ims  # stripped

    # test round trip using naive cast
    blinder = Blinder(cast=ncast, qb64=qb64)
    assert isinstance(blinder.data, BlindState)
    assert blinder.data.ts.qb64 == labeler.qb64 # not same instance but same serialization
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == ncast != cast  # since naive ipn
    assert blinder.crew == ncrew != crew  # since naive ipn
    assert blinder.asdict == dncrew == \
    {
        'd': 'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769',
        'u': 'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd',
        'td': 'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
        'ts': '0Missued'
    }
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64b
    assert blinder.qb2 == qb2
    assert blinder.enclose([blinder]) == enclqb64
    assert blinder.enclose([blinder], cold=Colds.bny) == enclqb2

    # Test data with cast
    blinder = Blinder(data=data, cast=cast)
    assert blinder.data == data
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast != ncast
    assert blinder.crew == crew != ncrew
    assert blinder.asdict == dcrew == \
    {
        'd': 'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769',
        'u': 'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd',
        'td': 'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
        'ts': 'issued'
    }
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64b
    assert blinder.qb2 == qb2

    # test round trip with enclose  extract
    assert blinder.enclose([blinder]) == enclqb64
    assert blinder.enclose([blinder], cold=Colds.bny) == enclqb2

    ims = bytearray(enclqb64)
    eblinder = Blinder.extract(qb64=ims)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.asdict == dcrew
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert eblinder.enclose([eblinder]) == enclqb64
    assert eblinder.enclose([eblinder], cold=Colds.bny) == enclqb2
    assert ims  # not stripped
    eblinder = Blinder.extract(qb64=ims, strip=True)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.asdict == dcrew
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert not ims  # stripped
    # test round trip with extract qb2
    ims = bytearray(enclqb2)
    eblinder = Blinder.extract(qb2=ims)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.asdict == dcrew
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert eblinder.enclose([eblinder]) == enclqb64
    assert eblinder.enclose([eblinder], cold=Colds.bny) == enclqb2
    assert ims  # not stripped
    eblinder = Blinder.extract(qb2=ims, strip=True)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.asdict == dcrew
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert not ims  # stripped

    # test round trip using known cast (not naive)
    blinder = Blinder(cast=cast, qb64=qb64)
    assert isinstance(blinder.data, BlindState)
    assert blinder.data.d.qb64 == snoncer.qb64 # not same instance but same serialization
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast != ncast  # since ipn for s is not None
    assert blinder.crew == crew != ncrew
    assert blinder.asdict == dcrew == \
    {
        'd': 'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769',
        'u': 'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd',
        'td': 'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
        'ts': 'issued'
    }
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64b
    assert blinder.qb2 == qb2

    # test round trip with enclose  extract
    assert blinder.enclose([blinder]) == enclqb64
    assert blinder.enclose([blinder], cold=Colds.bny) == enclqb2

    ims = bytearray(enclqb64)
    eblinder = Blinder.extract(qb64=ims)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.asdict == dcrew
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert eblinder.enclose([eblinder]) == enclqb64
    assert eblinder.enclose([eblinder], cold=Colds.bny) == enclqb2
    assert ims  # not stripped
    eblinder = Blinder.extract(qb64=ims, strip=True)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.asdict == dcrew
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert not ims  # stripped
    # test round trip with extract qb2
    ims = bytearray(enclqb2)
    eblinder = Blinder.extract(qb2=ims)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.asdict == dcrew
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert eblinder.enclose([eblinder]) == enclqb64
    assert eblinder.enclose([eblinder], cold=Colds.bny) == enclqb2
    assert ims  # not stripped
    eblinder = Blinder.extract(qb2=ims, strip=True)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.asdict == dcrew
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert not ims  # stripped

    # test round trip using known cast (not naive)
    blinder = Blinder(cast=cast, qb2=qb2)
    assert isinstance(blinder.data, BlindState)
    assert blinder.data.d.qb64 == snoncer.qb64 # not same instance but same serialization
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast != ncast  # since ipn for s is not None
    assert blinder.crew == crew != ncrew
    assert blinder.asdict == dcrew == \
    {
        'd': 'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769',
        'u': 'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd',
        'td': 'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
        'ts': 'issued'
    }
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64b
    assert blinder.qb2 == qb2
    assert blinder.enclose([eblinder]) == enclqb64
    assert blinder.enclose([eblinder], cold=Colds.bny) == enclqb2

    # Test no clan but with one or the other of cast and crew as dict or namedtuple
    blinder = Blinder(crew=crew)  # uses known cast i.e not naive
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast != ncast
    assert blinder.crew == crew != ncrew
    assert blinder.asdict == dcrew
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64.encode()
    assert blinder.qb2 == qb2

    blinder = Blinder(crew=dcrew)  # uses known cast i.e. not naive
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast
    assert blinder.crew == crew
    assert blinder.asdict == dcrew
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64.encode()
    assert blinder.qb2 == qb2

    # uses naive cast as dict so looks up known cast == not-naive cast
    blinder = Blinder(cast=dncast, crew=dcrew)
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast  # tuple compare is by field value not type
    assert blinder.crew == crew
    assert blinder.asdict == dcrew
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64.encode()
    assert blinder.qb2 == qb2

    # Test Verify fails
    badcrew = BlindState(d='EBTRmLaqixvrJEj5OzK769TAKXL5si31rCKCimOwR_gJ', u=nonceq, td=anonceq, ts=text)
    with pytest.raises(ValidationError):
        blinder = Blinder(crew=badcrew)  # uses known cast i.e not naive


    # Test makify using data and cast to init
    # Test data with cast so not naive cast
    said = 'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769'

    dmcrew = dict(dcrew)
    dmcrew['d'] = said
    mqb64 = ('EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769'
             'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd'
             'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ'
             '0Missued')
    mqb64b = (b'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769'
              b'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd'
              b'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ'
              b'0Missued')
    mqb2 = (b'\x10\x14\xc0)r\xf9\xb2-\xf5\xac"\x82\x8ac\xb0G\xf8\tM\x19\x8bj\xa8\xb1'
        b'\xbe\xb2D\x8f\x93\xb3+\xbe\xbdh\x9b^\xd1\xaf\xf1\xf1\xd0[\x19\n'
        b'\xc1\x91\xd6\x11\x82L\xef\x16T,\xb3z/T\xe9\x14\xcfR\xf5`c\xdd\x10\x18'
        b'\xee\xd6\x8e1\xd5G~\xcfk\x0b\xfa\xecK\x0b\x92\xf7\x88\x15C\xef\xb7\x7f1\x86'
        b'\xd8\x18`\x94B\n\x90\xd0\xc8\xac\xb2\xe7\x9d')

    blinder = Blinder(data=data, cast=cast, makify=True)
    assert blinder.data.d.qb64 == said
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast
    assert blinder.crew == crew._replace(d=said)
    assert blinder.asdict == dmcrew
    assert blinder.qb64 == mqb64
    assert blinder.qb64b == mqb64b
    assert blinder.qb2 == mqb2

    # Test makify with empty said 'd' field using crew to init
    # Test data with cast so not naive cast
    said = 'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769'

    mcrew = crew._replace(d='')  # crew with empty value for said 'd' field
    assert mcrew == BlindState(d='',
                               u='aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd',
                               td='EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
                               ts='issued')
    dmcrew = dict(dcrew)
    dmcrew['d'] = said
    mqb64 = ('EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769'
             'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd'
             'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ0Missued')
    mqb64b = (b'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769'
              b'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd'
              b'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ0Missued')
    mqb2 = (b'\x10\x14\xc0)r\xf9\xb2-\xf5\xac"\x82\x8ac\xb0G\xf8\tM\x19\x8bj\xa8\xb1'
            b'\xbe\xb2D\x8f\x93\xb3+\xbe\xbdh\x9b^\xd1\xaf\xf1\xf1\xd0[\x19\n'
            b'\xc1\x91\xd6\x11\x82L\xef\x16T,\xb3z/T\xe9\x14\xcfR\xf5`c\xdd\x10\x18'
            b'\xee\xd6\x8e1\xd5G~\xcfk\x0b\xfa\xecK\x0b\x92\xf7\x88\x15C\xef\xb7\x7f1\x86'
            b'\xd8\x18`\x94B\n\x90\xd0\xc8\xac\xb2\xe7\x9d')


    blinder = Blinder(crew=mcrew, makify=True)
    assert blinder.data.d.qb64 == said
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast
    assert blinder.crew == crew._replace(d=said)
    assert blinder.asdict == dmcrew
    assert blinder.qb64 == mqb64
    assert blinder.qb64b == mqb64b
    assert blinder.qb2 == mqb2

    # Test makify with empty said 'd' field using data and cast to init
    # Test data with cast so not naive cast
    said = 'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769'
    mdata = data._replace(d=Noncer(nonce=''))
    assert mdata.d.qb64 == '1AAP'
    mcrew = crew._replace(d='')  # crew with empty value for said 'd' field
    assert mcrew == BlindState(d='',
                               u='aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd',
                               td='EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
                               ts='issued')
    dmcrew = dict(dcrew)
    dmcrew['d'] = said
    mqb64 = ('EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769'
             'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd'
             'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ0Missued')
    mqb64b = (b'EBTAKXL5si31rCKCimOwR_gJTRmLaqixvrJEj5OzK769'
              b'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd'
              b'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ0Missued')
    mqb2 = (b'\x10\x14\xc0)r\xf9\xb2-\xf5\xac"\x82\x8ac\xb0G\xf8\tM\x19\x8bj\xa8\xb1'
            b'\xbe\xb2D\x8f\x93\xb3+\xbe\xbdh\x9b^\xd1\xaf\xf1\xf1\xd0[\x19\n'
            b'\xc1\x91\xd6\x11\x82L\xef\x16T,\xb3z/T\xe9\x14\xcfR\xf5`c\xdd\x10\x18'
            b'\xee\xd6\x8e1\xd5G~\xcfk\x0b\xfa\xecK\x0b\x92\xf7\x88\x15C\xef\xb7\x7f1\x86'
            b'\xd8\x18`\x94B\n\x90\xd0\xc8\xac\xb2\xe7\x9d')


    blinder = Blinder(data=mdata, cast=cast, makify=True)
    assert blinder.data.d.qb64 == said
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast
    assert blinder.crew == crew._replace(d=said)
    assert blinder.asdict == dmcrew
    assert blinder.qb64 == mqb64
    assert blinder.qb64b == mqb64b
    assert blinder.qb2 == mqb2

    # repeat tests with empty nonce and empty 'td' trans said and empty state

    nonce = ''
    noncer = Noncer(nonce=nonce)
    nonceq = noncer.qb64

    anonce = ''
    anoncer = Noncer(nonce=anonce)
    anonceq = anoncer.qb64

    text = ''
    labeler = Labeler(text=text)
    textq = labeler.qb64

    name = BlindState.__name__

    # manually compute said
    tail = ''.join([nonceq, anonceq, textq])
    code = DigDex.Blake3_256
    size = Noncer._fullSize(code=code)
    ser = '#' * size + tail  # prepend dummy to tail end
    assert ser == '############################################1AAP1AAP1AAP'
    snoncer = Noncer(ser=ser.encode(), code=code)  # said nonce
    snonceq = snoncer.qb64
    assert snonceq == 'ENDgQYks3cty6eIo0g30pH8ScChzT-KisNRxrf6eNrcD'

    clan = BlindState
    cast = BSCastDom.BlindState  # defined dom cast with non-None ipns
    ncast = BlindState(d=Castage(snoncer.__class__),
                       u=Castage(noncer.__class__),
                       td=Castage(anoncer.__class__),
                       ts=Castage(labeler.__class__))  # naive cast
    crew = BlindState(d=snonceq, u=nonce, td=anonce, ts=text)
    ncrew = BlindState(d=snonceq, u=nonceq, td=anonceq, ts=textq)

    # create said using makify  said nonce
    mnoncer = Noncer(nonce='')
    data = BlindState(d=mnoncer, u=noncer, td=anoncer, ts=labeler)
    blinder = Blinder(data=data, cast=cast, makify=True)
    assert blinder.crew == BlindState(d='ENDgQYks3cty6eIo0g30pH8ScChzT-KisNRxrf6eNrcD',
                                      u='', td='', ts='')
    assert blinder.said == snonceq

    data = BlindState(d=snoncer, u=noncer, td=anoncer, ts=labeler)

    dncast = ncast._asdict()
    dcrew = crew._asdict()
    dncrew = ncrew._asdict()

    assert data._fields == BlindState._fields
    klas = data.__class__
    assert klas == clan

    qb64 = snoncer.qb64 + noncer.qb64 + anoncer.qb64 + labeler.qb64
    qb64b = qb64.encode()
    qb2 = snoncer.qb2 + noncer.qb2 + anoncer.qb2 + labeler.qb2

    # Test data
    blinder = Blinder(data=data)
    assert blinder.data == data
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast
    assert blinder.crew == crew
    assert blinder.asdict == dcrew == \
    {
        'd': 'ENDgQYks3cty6eIo0g30pH8ScChzT-KisNRxrf6eNrcD',
        'u': '',
        'td': '',
        'ts': ''
    }
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64b
    assert blinder.qb2 == qb2
    assert blinder.said == snonceq
    assert blinder.saidb == snonceq.encode()
    assert blinder.ue == nonce
    assert blinder.ueb == nonce.encode()
    assert blinder.acdc == anonce
    assert blinder.acdcb == anonce.encode()
    assert blinder.state == text
    assert blinder.stateb == text.encode()

    # Test data naive
    blinder = Blinder(data=data, naive=True)
    assert blinder.data == data
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == ncast != cast  # since naive data
    assert blinder.crew == ncrew != crew  # since naive data
    assert blinder.asdict == dncrew == \
    {
        'd': 'ENDgQYks3cty6eIo0g30pH8ScChzT-KisNRxrf6eNrcD',
        'u': '1AAP',
        'td': '1AAP',
        'ts': '1AAP'
    }
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64b
    assert blinder.qb2 == qb2
    assert blinder.said == snonceq
    assert blinder.saidb == snonceq.encode()
    assert blinder.ue == nonce
    assert blinder.ueb == nonce.encode()
    assert blinder.acdc == anonce
    assert blinder.acdcb == anonce.encode()
    assert blinder.state == text
    assert blinder.stateb == text.encode()

    # test round trip using naive cast
    blinder = Blinder(cast=ncast, qb64=qb64)
    assert isinstance(blinder.data, BlindState)
    assert blinder.data.ts.qb64 == labeler.qb64 # not same instance but same serialization
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == ncast != cast  # since naive ipn
    assert blinder.crew == ncrew != crew  # since naive ipn
    assert blinder.asdict == dncrew == \
    {
        'd': 'ENDgQYks3cty6eIo0g30pH8ScChzT-KisNRxrf6eNrcD',
        'u': '1AAP',
        'td': '1AAP',
        'ts': '1AAP'
    }
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64b
    assert blinder.qb2 == qb2

    # Test data with cast so non-naive
    blinder = Blinder(data=data, cast=cast)  # data with cast
    assert blinder.data == data
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast != ncast
    assert blinder.crew == crew != ncrew
    assert blinder.asdict == dcrew == \
    {
        'd': 'ENDgQYks3cty6eIo0g30pH8ScChzT-KisNRxrf6eNrcD',
        'u': '',
        'td': '',
        'ts': ''
    }
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64b
    assert blinder.qb2 == qb2

    # test round trip using known cast (not naive)
    blinder = Blinder(cast=cast, qb64=qb64)
    assert isinstance(blinder.data, BlindState)
    assert blinder.data.d.qb64 == snoncer.qb64 # not same instance but same serialization
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast != ncast  # since ipn for s is not None
    assert blinder.crew == crew != ncrew
    assert blinder.asdict == dcrew == \
    {
        'd': 'ENDgQYks3cty6eIo0g30pH8ScChzT-KisNRxrf6eNrcD',
        'u': '',
        'td': '',
        'ts': ''
    }
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64b
    assert blinder.qb2 == qb2

    # test round trip using known cast (not naive)
    blinder = Blinder(cast=cast, qb2=qb2)
    assert isinstance(blinder.data, BlindState)
    assert blinder.data.d.qb64 == snoncer.qb64 # not same instance but same serialization
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast != ncast  # since ipn for s is not None
    assert blinder.crew == crew != ncrew
    assert blinder.asdict == dcrew == \
    {
        'd': 'ENDgQYks3cty6eIo0g30pH8ScChzT-KisNRxrf6eNrcD',
        'u': '',
        'td': '',
        'ts': ''
    }
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64b
    assert blinder.qb2 == qb2

    # Test no clan but with one or the other of cast and crew as dict or namedtuple
    blinder = Blinder(crew=crew)  # uses known cast i.e not naive
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast != ncast
    assert blinder.crew == crew != ncrew
    assert blinder.asdict == dcrew
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64.encode()
    assert blinder.qb2 == qb2

    blinder = Blinder(crew=dcrew)  # uses known cast i.e. not naive
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast
    assert blinder.crew == crew
    assert blinder.asdict == dcrew
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64.encode()
    assert blinder.qb2 == qb2

    # uses naive cast as dict so looks up known cast == not-naive cast
    blinder = Blinder(cast=dncast, crew=dcrew)
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast  # tuple compare is by field value not type
    assert blinder.crew == crew
    assert blinder.asdict == dcrew
    assert blinder.qb64 == qb64
    assert blinder.qb64b == qb64.encode()
    assert blinder.qb2 == qb2

    # Test Verify fails
    badcrew = BlindState(d='EBTRmLaqixvrJEj5OzK769TAKXL5si31rCKCimOwR_gJ', u=nonce, td=anonce, ts=text)
    with pytest.raises(ValidationError):
        blinder = Blinder(crew=badcrew)  # uses known cast i.e not naive

    # Test makify
    # Test data with cast so not naive cast
    said = 'ENDgQYks3cty6eIo0g30pH8ScChzT-KisNRxrf6eNrcD'

    dmcrew = dict(dcrew)
    dmcrew['d'] = said
    mqb64 = 'ENDgQYks3cty6eIo0g30pH8ScChzT-KisNRxrf6eNrcD1AAP1AAP1AAP'
    mqb64b = b'ENDgQYks3cty6eIo0g30pH8ScChzT-KisNRxrf6eNrcD1AAP1AAP1AAP'
    mqb2 = (b'\x10\xd0\xe0A\x89,\xdd\xcbr\xe9\xe2(\xd2\r\xf4\xa4\x7f\x12p(sO\xe2\xa2'
            b'\xb0\xd4q\xad\xfe\x9e6\xb7\x03\xd4\x00\x0f\xd4\x00\x0f\xd4\x00\x0f')

    blinder = Blinder(data=data, cast=cast, makify=True)
    assert blinder.data.d.qb64 == said
    assert blinder.clan == clan
    assert blinder.name == name
    assert blinder.cast == cast
    assert blinder.crew == crew._replace(d=said)
    assert blinder.asdict == dmcrew
    assert blinder.qb64 == mqb64
    assert blinder.qb64b == mqb64b
    assert blinder.qb2 == mqb2
    assert blinder.said == snonceq
    assert blinder.saidb == snonceq.encode()
    assert blinder.ue == nonce
    assert blinder.ueb == nonce.encode()
    assert blinder.acdc == anonce
    assert blinder.acdcb == anonce.encode()
    assert blinder.state == text
    assert blinder.stateb == text.encode()

    # Test Blinder with BoundState
    uuid = 'aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd'
    uuider = Noncer(nonce=uuid)
    td = 'EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ'
    tder = Noncer(nonce=td)
    ts = "issued"
    tser = Labeler(text=ts)
    tsq = labeler.qb64
    bsn = 2
    bner = Number(numh=bsn)
    bn = bner.snh
    bd = 'EJOnAKXGaSyJ_43kit0V806NNeGWS07lfjybB1UcfWsv'
    bder = Noncer(nonce=bd)

    # manually compute said
    tail = ''.join([uuider.qb64, tder.qb64, tser.qb64, bner.qb64, bder.qb64])
    code = DigDex.Blake3_256
    size = Noncer._fullSize(code=code)
    ser = '#' * size + tail  # prepend dummy to tail end
    assert ser == '############################################aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPdEBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ0MissuedMAACEJOnAKXGaSyJ_43kit0V806NNeGWS07lfjybB1UcfWsv'
    saider = Noncer(ser=ser.encode(), code=code)  # said nonce
    said = saider.qb64
    assert said == 'EKmyRBn1mDRwPOB4TPimWJG_vqr-Kz1U2HyukGXzV7-1'
    name = BoundState.__name__
    assert name == 'BoundState'

    clan = BoundState
    cast = BSCastDom.BoundState  # defined dom cast with non-None ipns
    crew = BoundState(d=said, u=uuid, td=td, ts=ts, bn=bn, bd=bd)

    # create said using makify  said nonce
    msaider = Noncer(nonce='')
    data = BoundState(d=msaider, u=uuider, td=tder, ts=tser, bn=bner, bd=bder)
    blinder = Blinder(data=data, cast=cast, makify=True)
    assert blinder.crew == BoundState(d='EKmyRBn1mDRwPOB4TPimWJG_vqr-Kz1U2HyukGXzV7-1',
                                      u='aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd',
                                      td='EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
                                      ts='issued',
                                      bn='2',
                                      bd='EJOnAKXGaSyJ_43kit0V806NNeGWS07lfjybB1UcfWsv')

    assert blinder.said == said
    # not empty said this time
    data = BoundState(d=saider, u=uuider, td=tder, ts=tser, bn=bner, bd=bder)
    assert data._fields == BoundState._fields
    klas = data.__class__
    assert klas == clan

    qb64 = saider.qb64 + uuider.qb64 + tder.qb64 + tser.qb64 + bner.qb64 + bder.qb64
    qb64b = qb64.encode()
    qb2 = saider.qb2 + uuider.qb2 + tder.qb2 + tser.qb2 + bner.qb2 + bder.qb2
    enclqb64 = bytearray(b'-bAvEKmyRBn1mDRwPOB4TPimWJG_vqr-Kz1U2HyukGXzV7-1aJte0a_x8dBbGQrB'
          b'kdYRgkzvFlQss3ovVOkUz1L1YGPdEBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbY'
          b'GGCUQgqQ0MissuedMAACEJOnAKXGaSyJ_43kit0V806NNeGWS07lfjybB1UcfWsv')

    enclqb2 = bytearray(b'\xf9\xb0/\x10\xa9\xb2D\x19\xf5\x984p<\xe0xL\xf8\xa6X\x91'
          b'\xbf\xbe\xaa\xfe+=T\xd8|\xae\x90e\xf3W\xbf\xb5h\x9b^\xd1'
          b'\xaf\xf1\xf1\xd0[\x19\n\xc1\x91\xd6\x11\x82L\xef\x16T,\xb3z/'
          b'T\xe9\x14\xcfR\xf5`c\xdd\x10\x18\xee\xd6\x8e1\xd5G~\xcfk'
          b'\x0b\xfa\xecK\x0b\x92\xf7\x88\x15C\xef\xb7\x7f1\x86\xd8\x18`\x94B'
          b'\n\x90\xd0\xc8\xac\xb2\xe7\x9d0\x00\x02\x10\x93\xa7\x00\xa5'
          b'\xc6i,\x89\xff\x8d\xe4\x8a\xdd\x15\xf3N\x8d5\xe1\x96KN\xe5~'
          b'<\x9b\x07U\x1c}k/')

    blinder = Blinder(data=data, cast=cast)  # no makify default verify
    assert blinder.crew == BoundState(d='EKmyRBn1mDRwPOB4TPimWJG_vqr-Kz1U2HyukGXzV7-1',
                                      u='aJte0a_x8dBbGQrBkdYRgkzvFlQss3ovVOkUz1L1YGPd',
                                      td='EBju1o4x1Ud-z2sL-uxLC5L3iBVD77d_MYbYGGCUQgqQ',
                                      ts='issued',
                                      bn='2',
                                      bd='EJOnAKXGaSyJ_43kit0V806NNeGWS07lfjybB1UcfWsv')

    # test round trip with enclose and extract qb64
    assert blinder.enclose([blinder]) == enclqb64  # ctr from clan
    assert blinder.enclose([blinder], cold=Colds.bny) == enclqb2  # ctr from clan
    ims = bytearray(enclqb64)
    eblinder = Blinder.extract(qb64=ims)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert eblinder.enclose([eblinder]) == enclqb64
    assert eblinder.enclose([eblinder], cold=Colds.bny) == enclqb2
    assert eblinder.said == said
    assert ims  # not stripped

    eblinder = Blinder.extract(qb64=ims, strip=True)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert eblinder.said == said
    assert not ims  # stripped

    # test round trip with extract qb2
    ims = bytearray(enclqb2)
    eblinder = Blinder.extract(qb2=ims)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert eblinder.enclose([eblinder]) == enclqb64
    assert eblinder.enclose([eblinder], cold=Colds.bny) == enclqb2
    assert eblinder.said == said
    assert ims  # not stripped

    eblinder = Blinder.extract(qb2=ims, strip=True)[0]
    assert isinstance(eblinder, Blinder)
    assert eblinder.clan == clan
    assert eblinder.name == name
    assert eblinder.cast == cast  # since look up cast from clan from ctr
    assert eblinder.crew == crew  # since look up crew cast from clan from ctr
    assert eblinder.qb64 == qb64
    assert eblinder.qb64b == qb64b
    assert eblinder.qb2 == qb2
    assert eblinder.said == said
    assert not ims  # stripped

    """Done Test"""


def test_mediar_class():
    """test Mediar class variables etc"""
    assert Mediar.Clans == TMClanDom
    assert Mediar.Casts == TMCastDom
    assert Mediar.Names == {('d', 'u', 'mt', 'mv'): 'TypeMedia'}
    assert Mediar.ClanCodens == {'TypeMedia': 'TypedMediaQuadruples'}
    assert Mediar.CodenClans == {'TypedMediaQuadruples': 'TypeMedia'}
    assert Mediar.Saidive == True
    assert Mediar.Saids == dict(d=DigDex.Blake3_256)

    """End Test"""

def test_mediar():
    """test mediar instance"""

    raws = [b'mediarrawnonce_' + b'%0x'%(i, ) for i in range(4)]
    uuids = [Noncer(raw=raw).qb64 for raw in raws]
    assert uuids == \
    [
        '0ABtZWRpYXJyYXdub25jZV8w',
        '0ABtZWRpYXJyYXdub25jZV8x',
        '0ABtZWRpYXJyYXdub25jZV8y',
        '0ABtZWRpYXJyYXdub25jZV8z'
    ]

    with pytest.raises(InvalidValueError):
        mediar = Mediar()  # test default

    code = DigDex.Blake3_256

    uuid = uuids[0]
    assert uuid == '0ABtZWRpYXJyYXdub25jZV8w'
    uuider = Noncer(nonce=uuid)
    mt = 'application/json'
    mter = Labeler(text=mt)
    mtq = mter.qb64
    mvdict = dict(name='Sue', food='Pizza')
    mv = json.dumps(mvdict, separators=(",", ":"), ensure_ascii=False)
    assert mv == '{"name":"Sue","food":"Pizza"}'
    mver = Texter(text=mv)
    mvq = mver.qb64

    name = TypeMedia.__name__
    assert name == 'TypeMedia'

    # manually compute said
    tail = ''.join([uuider.qb64, mter.qb64, mver.qb64])
    assert tail == '0ABtZWRpYXJyYXdub25jZV8w6BAGAABhcHBsaWNhdGlvbi9qc29u5BAKAHsibmFtZSI6IlN1ZSIsImZvb2QiOiJQaXp6YSJ9'
    code = DigDex.Blake3_256
    size = Noncer._fullSize(code=code)
    ser = '#' * size + tail  # prepend dummy to tail end
    assert ser == '############################################0ABtZWRpYXJyYXdub25jZV8w6BAGAABhcHBsaWNhdGlvbi9qc29u5BAKAHsibmFtZSI6IlN1ZSIsImZvb2QiOiJQaXp6YSJ9'
    saider = Noncer(ser=ser.encode(), code=code)  # said nonce
    said = saider.qb64
    assert said == 'EHYFmR_QWCLz8gZyhc4BQ8xJ-ftZ6OA4fNmuu1ZAvyTE'

    clan = TypeMedia
    cast = TMCastDom.TypeMedia  # defined dom cast with non-None ipns
    ncast = TypeMedia(d=Castage(saider.__class__),
                       u=Castage(uuider.__class__),
                       mt=Castage(mter.__class__),
                       mv=Castage(mver.__class__))  # naive cast
    crew = TypeMedia(d=said, u=uuid, mt=mt, mv=mv)
    ncrew = TypeMedia(d=said, u=uuid, mt=mtq, mv=mvq)
    dncast = ncast._asdict()
    dcrew = crew._asdict()
    dncrew = ncrew._asdict()

    # create said using makify  said nonce
    msaider = Noncer(nonce='')
    data = TypeMedia(d=msaider, u=uuider, mt=mter, mv=mver)  # empty said

    mediar = Mediar(data=data, cast=cast, makify=True)
    assert mediar.crew == TypeMedia(d='EHYFmR_QWCLz8gZyhc4BQ8xJ-ftZ6OA4fNmuu1ZAvyTE',
                                    u='0ABtZWRpYXJyYXdub25jZV8w',
                                    mt='application/json',
                                    mv='{"name":"Sue","food":"Pizza"}')
    assert mediar.said == said
    assert mediar.ue == uuid
    assert mediar.mt == mt
    assert mediar.mv == mv

    assert data._fields == TypeMedia._fields
    klas = data.__class__
    assert klas == clan

    qb64 = saider.qb64 + uuider.qb64 + mter.qb64 + mver.qb64
    assert qb64 == 'EHYFmR_QWCLz8gZyhc4BQ8xJ-ftZ6OA4fNmuu1ZAvyTE0ABtZWRpYXJyYXdub25jZV8w6BAGAABhcHBsaWNhdGlvbi9qc29u5BAKAHsibmFtZSI6IlN1ZSIsImZvb2QiOiJQaXp6YSJ9'

    qb64b = qb64.encode()
    qb2 = saider.qb2 + uuider.qb2 + mter.qb2 + mver.qb2
    assert qb2 == (b'\x10v\x05\x99\x1f\xd0X"\xf3\xf2\x06r\x85\xce\x01C\xccI\xf9\xfbY\xe8\xe08'
                    b'|\xd9\xae\xbbV@\xbf$\xc4\xd0\x00mediarrawnonce_0\xe8\x10\x06\x00\x00applicat'
                    b'ion/json\xe4\x10\n\x00{"name":"Sue","food":"Pizza"}')


    enclqb64 = bytearray(b'-cAjEHYFmR_QWCLz8gZyhc4BQ8xJ-ftZ6OA4fNmuu1ZAvyTE0ABtZWRpYXJyYXdu'
                         b'b25jZV8w6BAGAABhcHBsaWNhdGlvbi9qc29u5BAKAHsibmFtZSI6IlN1ZSIsImZv'
                         b'b2QiOiJQaXp6YSJ9')

    enclqb2 = bytearray(b'\xf9\xc0#\x10v\x05\x99\x1f\xd0X"\xf3\xf2\x06r\x85\xce\x01C\xcc'
          b'I\xf9\xfbY\xe8\xe08|\xd9\xae\xbbV@\xbf$\xc4\xd0\x00mediarrawnonce'
          b'_0\xe8\x10\x06\x00\x00application/json\xe4\x10\n\x00{"name":"Sue"'
          b',"food":"Pizza"}')

    # Test data not empty said
    data = TypeMedia(d=saider, u=uuider, mt=mter, mv=mver)
    mediar = Mediar(data=data)
    assert mediar.data == data
    assert mediar.clan == clan
    assert mediar.name == name
    assert mediar.cast == cast
    assert mediar.crew == crew
    assert mediar.asdict == dcrew == \
    {
        'd': 'EHYFmR_QWCLz8gZyhc4BQ8xJ-ftZ6OA4fNmuu1ZAvyTE',
        'u': '0ABtZWRpYXJyYXdub25jZV8w',
        'mt': 'application/json',
        'mv': '{"name":"Sue","food":"Pizza"}'
    }
    assert mediar.qb64 == qb64
    assert mediar.qb64b == qb64b
    assert mediar.qb2 == qb2
    assert mediar.said == said
    assert mediar.saidb == said.encode()
    assert mediar.ue == uuid
    assert mediar.ueb == uuid.encode()
    assert mediar.mt == mt
    assert mediar.mtb == mt.encode()
    assert mediar.mv == mv
    assert mediar.mvb == mv.encode()

    # Test data naive not empty said
    data = TypeMedia(d=saider, u=uuider, mt=mter, mv=mver)
    mediar = Mediar(data=data, naive=True)
    assert mediar.data == data
    assert mediar.clan == clan
    assert mediar.name == name
    assert mediar.cast == ncast != cast  # since naive data
    assert mediar.crew == ncrew != crew  # since naive data
    assert mediar.asdict == dncrew == \
    {
        'd': 'EHYFmR_QWCLz8gZyhc4BQ8xJ-ftZ6OA4fNmuu1ZAvyTE',
        'u': '0ABtZWRpYXJyYXdub25jZV8w',
        'mt': '6BAGAABhcHBsaWNhdGlvbi9qc29u',
        'mv': '5BAKAHsibmFtZSI6IlN1ZSIsImZvb2QiOiJQaXp6YSJ9'
    }
    assert mediar.qb64 == qb64
    assert mediar.qb64b == qb64b
    assert mediar.qb2 == qb2
    assert mediar.said == said
    assert mediar.saidb == said.encode()
    assert mediar.ue == uuid
    assert mediar.ueb == uuid.encode()
    assert mediar.mt == mt
    assert mediar.mtb == mt.encode()
    assert mediar.mv == mv
    assert mediar.mvb == mv.encode()

    # test round trip with enclose and extract qb64 not naive since clan from ct
    assert mediar.enclose([mediar]) == enclqb64  # ctr from clan
    assert mediar.enclose([mediar], cold=Colds.bny) == enclqb2  # ctr from clan

    # round trip from enclosure
    ims = bytearray(enclqb64)
    emediar = Mediar.extract(qb64=ims)[0]
    assert isinstance(emediar, Mediar)
    assert emediar.clan == clan
    assert emediar.name == name
    assert emediar.cast == cast  # since look up cast from clan from ctr
    assert emediar.crew == crew  # since look up crew cast from clan from ctr
    assert emediar.asdict == dcrew
    assert emediar.qb64 == qb64
    assert emediar.qb64b == qb64b
    assert emediar.qb2 == qb2
    assert emediar.enclose([emediar]) == enclqb64
    assert emediar.enclose([emediar], cold=Colds.bny) == enclqb2
    assert emediar.said == said
    assert emediar.saidb == said.encode()

    # test strip qb64
    assert ims  # not stripped
    emediar = Mediar.extract(qb64=ims, strip=True)[0]
    assert isinstance(emediar, Mediar)
    assert emediar.clan == clan
    assert emediar.name == name
    assert emediar.cast == cast  # since look up cast from clan from ctr
    assert emediar.crew == crew  # since look up crew cast from clan from ctr
    assert emediar.asdict == dcrew
    assert emediar.qb64 == qb64
    assert emediar.qb64b == qb64b
    assert emediar.qb2 == qb2
    assert emediar.enclose([emediar]) == enclqb64
    assert emediar.enclose([emediar], cold=Colds.bny) == enclqb2
    assert emediar.said == said
    assert emediar.saidb == said.encode()
    assert not ims  # stripped

    # test round trip with extract qb2
    ims = bytearray(enclqb2)
    emediar = Mediar.extract(qb2=ims)[0]
    assert isinstance(emediar, Mediar)
    assert emediar.clan == clan
    assert emediar.name == name
    assert emediar.cast == cast  # since look up cast from clan from ctr
    assert emediar.crew == crew  # since look up crew cast from clan from ctr
    assert emediar.asdict == dcrew
    assert emediar.qb64 == qb64
    assert emediar.qb64b == qb64b
    assert emediar.qb2 == qb2
    assert emediar.enclose([emediar]) == enclqb64
    assert emediar.enclose([emediar], cold=Colds.bny) == enclqb2
    assert emediar.said == said
    assert emediar.saidb == said.encode()

    # test strip qb2
    assert ims  # not stripped
    emediar = Mediar.extract(qb2=ims, strip=True)[0]
    assert isinstance(emediar, Mediar)
    assert emediar.clan == clan
    assert emediar.name == name
    assert emediar.cast == cast  # since look up cast from clan from ctr
    assert emediar.crew == crew  # since look up crew cast from clan from ctr
    assert emediar.asdict == dcrew
    assert emediar.qb64 == qb64
    assert emediar.qb64b == qb64b
    assert emediar.qb2 == qb2
    assert emediar.enclose([emediar]) == enclqb64
    assert emediar.enclose([emediar], cold=Colds.bny) == enclqb2
    assert emediar.said == said
    assert emediar.saidb == said.encode()
    assert not ims  # stripped

    """Done Test"""

def test_blager():
    """test blager instance"""

    raw = b'agersharedsecret'
    salt = Noncer(raw=raw).qb64
    assert salt == '0ABhZ2Vyc2hhcmVkc2VjcmV0'

    with pytest.raises(InvalidValueError):
        ager = Blager()  # test default without data, crew, or gang so raises error

    clan = BlindAge
    tabber = Tagger(tag=Tabs.age)
    dater = Dater(ld="2026-12-01")
    ager = Number(num=13)
    metter =Labeler(text=BTStates.yea)

    # create Blager the hard way manually creating each step

    ue = Blager.makeUE(salt=salt, date=dater.ld, age=ager.numh)
    assert ue == 'aCHPYV9aTSX8L0S0AVpuPHLP50Jyb1_Mt1yuVU5NUPNh'

    data = BlindAge(tab=tabber,
                   blid=Noncer(nonce=""),  # empty blid
                   ue=Noncer(qb64=ue),
                   date=dater,
                   age=ager,
                   met=metter)

    blager0 = Blager(data=data, makify=True)  # compute blid said
    assert blager0.clan == clan
    assert blager0.saids == {'blid': 'E'}
    assert blager0.said == blager0.blid == 'EMNmUfxtxVSlVXaFfHDLcFFxzN0Gy39f5AbDBWGlC45t'
    assert blager0.tab == Tabs.age
    assert blager0.tabb == Tabs.age.encode()
    assert blager0.ue == ue
    assert blager0.ueb == ue.encode()
    assert blager0.date == dater.ld == '2026-12-01'
    assert blager0.dateb == dater.ld.encode()
    assert blager0.age == ager.num == 13
    assert blager0.ageh == ager.numh == "d"
    assert blager0.agehb == ager.numh.encode()
    assert blager0.met == metter.text == 'yea'
    assert blager0.metb == metter.text.encode()

    assert blager0.crew == BlindAge(tab='age',
                                    blid='EMNmUfxtxVSlVXaFfHDLcFFxzN0Gy39f5AbDBWGlC45t',
                                    ue='aCHPYV9aTSX8L0S0AVpuPHLP50Jyb1_Mt1yuVU5NUPNh',
                                    date='2026-12-01',
                                    age='d',
                                    met='yea')


    assert blager0.gang == BlindAge(tab='Xage',
                                    blid='EMNmUfxtxVSlVXaFfHDLcFFxzN0Gy39f5AbDBWGlC45t',
                                    ue='aCHPYV9aTSX8L0S0AVpuPHLP50Jyb1_Mt1yuVU5NUPNh',
                                    date='0T2026-12-01',
                                    age='MAAN',
                                    met='Xyea')

    # Create same Blager but using class factory method .blind
    blager1 = Blager.blind(salt=salt,
                           date=dater.ld,
                           age=ager.numh,
                           met=metter.text,
                           tier=None,
                           slow=False)
    assert blager1.clan == clan
    assert blager1.saids == {'blid': 'E'}
    assert blager1.said == blager1.blid == 'EMNmUfxtxVSlVXaFfHDLcFFxzN0Gy39f5AbDBWGlC45t'
    assert blager1.blid == blager0.blid  # equivalent to hard way
    assert blager1.tab == Tabs.age


    # now test .unblind
    blager2 = Blager.unblind(said=blager1.said, ue=ue, date=dater.ld, age=ager.numh,
                             mets=[BTStates.yea], slow=False)
    assert blager2 is not None
    assert blager2.said == blager1.said

    blager2 = Blager.unblind(said=blager1.said, salt=salt, date=dater.ld, age=ager.numh,
                             mets=[BTStates.yea], slow=False)
    assert blager2 is not None
    assert blager2.said == blager1.said

    blager2 = Blager.unblind(said=blager1.said, salt=salt, date=dater.ld, age=ager.numh,
                             mets=[BTStates.nay], slow=False)
    assert blager2 is None

    # add full set of properties and test


    """Done Test"""


if __name__ == "__main__":
    test_tabs()
    test_btstates()
    test_sealkinds()
    test_structor_doms()
    test_structor_class()
    test_structor()
    test_structor_firstseen()
    test_structor_saidive()
    test_structor_enclose_extract_tabbed()
    test_sealer_class()
    test_sealer()
    test_blinder_class()
    test_blinder()
    test_mediar_class()
    test_mediar()
    test_blager()



