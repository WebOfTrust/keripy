# -*- encoding: utf-8 -*-
"""
tests delegation primaily from keri.core.eventing

"""
import os

from hio.help import ogler

from keri.kering import Vrsn_1_0, Vrsn_2_0, Kinds
from keri.core import (Number, Seqner, Diger, Kevery,
                       SealEvent, Salter, Counter, parsing,
                       NumDex, MtrDex, Codens,
                       incept, delcept, interact, rotate, deltate, messagize)

from keri.app import Manager, openKS, openHby, openHab
from keri.db import snKey, openDB

logger = ogler.getLogger()


def test_is_delegated():
    """Resolve anchored delegation at any depth without trusting declarations."""
    with (openHby(name="delegation-query", base="test",
                  version=Vrsn_2_0) as hby,
          openHby(name="delegation-query-other", base="test",
                  version=Vrsn_2_0) as otherHby):
        for kind in (Kinds.json, Kinds.cesr):
            root = hby.makeHab(name=f"root-{kind}", kind=kind)
            unrelated = hby.makeHab(name=f"unrelated-{kind}", kind=kind)

            # Create delegate Hab with delegator root
            delegate = hby.makeHab(name=f"delegate-{kind}",
                                   delpre=root.pre, kind=kind)
            missing = otherHby.makeHab(name=f"missing-{kind}", kind=kind)

            # Assert that delegation is not established before the anchor event is created
            assert hby.kvy.isDelegated(delegate.pre, root.pre) is None
            assert hby.kvy.isDelegated(missing.pre, root.pre) is None

            # Assert that isDelegated checks for a "delegated descendant"
            # not "equal" to the delegator which returns False
            assert hby.kvy.isDelegated(root.pre, root.pre) is False

            # Create the SealEvent anchor in the root's KEL
            root.interact(data=[SealEvent(i=delegate.pre, s="0", d=delegate.pre)._asdict()], kind=kind)
            
            # Assert that delegation is established
            assert hby.kvy.isDelegated(delegate.pre, root.pre) is True
            assert hby.kvy.isDelegated(delegate.pre, unrelated.pre) is False

            # Rotate the delegator's keys and assert that delegation is still established
            root.rotate(kind=kind)
            assert hby.kvy.isDelegated(delegate.pre, root.pre) is True

            # Create a grandchild Hab with delegate as delegator
            grandchild = hby.makeHab(name=f"grandchild-{kind}", delpre=delegate.pre, kind=kind)
            
            # Create the SealEvent in the delegate's KEL to anchor the grandchild
            delegate.interact(data=[SealEvent(i=grandchild.pre, s="0", d=grandchild.pre)._asdict()], kind=kind)
            
            # Assert that isDelegated returns True for the grandchild in relation to the root delegator
            assert hby.kvy.isDelegated(grandchild.pre, root.pre) is True
            
            # Rotate the delegate's keys and assert that delegation is still established 
            # between the grandchild and the root delegator
            delegate.rotate(kind=kind)
            assert hby.kvy.isDelegated(grandchild.pre, root.pre) is True


def test_is_delegated_requires_every_anchor():
    """Require the delegator's anchored approval at every ancestry hop."""
    with openHby(name="delegation-anchor-query", base="test",
                 version=Vrsn_2_0) as hby:
        def makeChain(case):
            root = hby.makeHab(name=f"root-{case}", kind=Kinds.cesr)
            child = hby.makeHab(name=f"child-{case}", delpre=root.pre,
                                kind=Kinds.cesr)
            grandchild = hby.makeHab(name=f"grandchild-{case}",
                                     delpre=child.pre, kind=Kinds.cesr)
            issuer = hby.makeHab(name=f"issuer-{case}",
                                 delpre=grandchild.pre, kind=Kinds.cesr)
            return root, child, grandchild, issuer

        def approve(delegator, delegate):
            delegator.interact(
                data=[SealEvent(i=delegate.pre, s="0",
                                d=delegate.pre)._asdict()],
                kind=Kinds.cesr)

        # Root to child delegation is missing.
        root, child, grandchild, issuer = makeChain("missing-root-anchor")
        approve(child, grandchild)
        approve(grandchild, issuer)
        assert hby.kvy.isDelegated(issuer.pre, root.pre) is None

        # Add the missing delegation
        approve(root, child)
        assert hby.kvy.isDelegated(issuer.pre, root.pre) is True

        # Child to grandchild delegation is missing
        root, child, grandchild, issuer = makeChain("missing-middle-anchor")
        approve(root, child)
        approve(grandchild, issuer)
        assert hby.kvy.isDelegated(issuer.pre, root.pre) is None

        # Add the missing delegation
        approve(child, grandchild)
        assert hby.kvy.isDelegated(issuer.pre, root.pre) is True

        # Grandchild to issuer delegation is missing
        root, child, grandchild, issuer = makeChain("missing-issuer-anchor")
        approve(root, child)
        approve(child, grandchild)
        assert hby.kvy.isDelegated(issuer.pre, root.pre) is None

        # Add the missing delegation
        approve(grandchild, issuer)
        assert hby.kvy.isDelegated(issuer.pre, root.pre) is True


def test_is_delegated_ignores_unaccepted_anchor():
    """Do not treat a disputed KEL candidate as delegation approval."""
    with openHby(name="delegation-unaccepted-anchor", base="test",
                 version=Vrsn_2_0) as hby:
        root = hby.makeHab(name="root", kind=Kinds.json)
        delegate = hby.makeHab(name="delegate", delpre=root.pre, kind=Kinds.json)

        rootInception = root.kever.serder
        delegateInception = delegate.kever.serder
        seal = SealEvent(i=delegate.pre, s=delegateInception.snh,
                         d=delegateInception.said)._asdict()

        disputed = interact(pre=root.pre, dig=rootInception.said, sn=1,
                             data=[seal, dict(note="unaccepted candidate")],
                             version=Vrsn_2_0, kind=Kinds.json)

        # Put the delegation seal event into db                     
        hby.db.evts.put(keys=(root.pre, disputed.said), val=disputed)
        hby.db.kels.add(keys=root.pre.encode("utf-8"), on=1,
                        val=disputed.saidb)

        # Since the event was never processed and accepted, it has no
        # first-seen records. It prevents a validator from treating
        # any manually stored or disputed event as a valid delegation approval
        assert hby.db.fons.get(keys=(root.pre, disputed.said)) is None
        assert hby.db.fullyWitnessed(disputed)

        #  isDelegated returns None, a valid anchor may arrive later
        assert hby.kvy.isDelegated(delegate.pre, root.pre) is None


def test_is_delegated_honors_dnd():
    """Let an inception DND trait terminate delegation authority."""
    with openHby(name="delegation-dnd-query", base="test",
                 version=Vrsn_2_0) as hby:
        root = hby.makeHab(name="root", kind=Kinds.cesr)

        # Delegate has a DND (Do Not Delegate) trait which prevents any delegation
        delegate = hby.makeHab(name="delegate", delpre=root.pre, DnD=True,
                               kind=Kinds.cesr)
        grandchild = hby.makeHab(name="grandchild", delpre=delegate.pre,
                                 kind=Kinds.cesr)
        greatGrandchild = hby.makeHab(name="great-grandchild",
                                      delpre=grandchild.pre, kind=Kinds.cesr)
        
        # Create the Chain of authority Root -> Delegate -> Granchild -> Greatgrandchild
        root.interact(data=[SealEvent(i=delegate.pre, s="0", d=delegate.pre)._asdict()], kind=Kinds.cesr)
        delegate.interact(data=[SealEvent(i=grandchild.pre, s="0", d=grandchild.pre)._asdict()], kind=Kinds.cesr)
        grandchild.interact(data=[SealEvent(i=greatGrandchild.pre, s="0", d=greatGrandchild.pre)._asdict()], kind=Kinds.cesr)

        # Assert that the delegate's DND trait stops the chain of delegation authority
        assert delegate.kever.doNotDelegate is True
        assert hby.kvy.isDelegated(delegate.pre, root.pre) is True
        assert hby.kvy.isDelegated(grandchild.pre, root.pre) is False
        assert hby.kvy.isDelegated(greatGrandchild.pre, root.pre) is False

        # Assert that it also works as a root delegator 
        blockedRoot = hby.makeHab(name="blocked-root", DnD=True, kind=Kinds.cesr)
        blockedChild = hby.makeHab(name="blocked-child", delpre=blockedRoot.pre, kind=Kinds.cesr)
        blockedRoot.interact(
            data=[SealEvent(i=blockedChild.pre,
                            s="0",
                            d=blockedChild.pre)._asdict()],
            kind=Kinds.cesr)
        assert hby.kvy.isDelegated(blockedChild.pre, blockedRoot.pre) is False


def test_is_delegated_requires_anchor_for_local_verifier():
    """Do not treat a verifier's locally accepted dip as delegated authority."""
    with (openHby(name="delegation-controller", base="test",
                  version=Vrsn_2_0) as controllerHby,
          openHby(name="delegation-verifier", base="test",
                  version=Vrsn_2_0) as witnessHby):
        verifier = witnessHby.makeHab(name="verifier", transferable=False,
                                     kind=Kinds.cesr)
        root = controllerHby.makeHab(name="root", wits=[verifier.pre], toad=1,
                                     kind=Kinds.cesr)
        delegate = controllerHby.makeHab(name="delegate", delpre=root.pre,
                                         wits=[verifier.pre], toad=1,
                                         kind=Kinds.cesr)

        parsing.Parser(version=Vrsn_2_0).parse(
            ims=bytearray(delegate.msgOwnEvent(sn=0, framed=True)),
            kvy=witnessHby.kvy, local=True)
        verifier.processCues(witnessHby.kvy.cues)

        assert delegate.pre in witnessHby.kvy.kevers
        assert root.pre not in witnessHby.kvy.kevers
        assert witnessHby.kvy.kevers[delegate.pre].delpre == root.pre

        # isDelegated returns None because the root's anchor event is missing
        # Only the delegate's inception event is ingested
        assert witnessHby.kvy.isDelegated(delegate.pre, root.pre) is None

        parsing.Parser(version=Vrsn_2_0).parse(
            ims=bytearray(root.msgOwnEvent(sn=0, framed=True)),
            kvy=witnessHby.kvy, local=True)
        verifier.processCues(witnessHby.kvy.cues)

        # verifier has the root's icp and the delegate's icp but not the anchor event
        assert witnessHby.kvy.isDelegated(delegate.pre, root.pre) is None

        anchor = root.interact(
            data=[SealEvent(i=delegate.pre,
                            s="0",
                            d=delegate.pre)._asdict()],
            kind=Kinds.cesr, framed=True)
        parsing.Parser(version=Vrsn_2_0).parse(
            ims=bytearray(anchor), kvy=witnessHby.kvy, local=True)
        verifier.processCues(witnessHby.kvy.cues)

        # verifier has the root's icp, the delegate's icp
        # and the anchor event so delegation is established
        assert witnessHby.kvy.isDelegated(delegate.pre, root.pre) is True


def test_is_delegated_recovers_superseded_anchor_without_cache():
    """Recover a first-seen superseded anchor without relying on its cache."""
    with openHby(name="delegation-cache-query", base="test",
                 version=Vrsn_2_0) as hby:
        root = hby.makeHab(name="root", kind=Kinds.json)
        delegate = hby.makeHab(name="delegate", delpre=root.pre, kind=Kinds.json)

        rootInception = root.kever.serder
        delegateInception = delegate.kever.serder

        root.interact(
            data=[SealEvent(i=delegate.pre,
                            s=delegateInception.snh,
                            d=delegateInception.said)._asdict()],
            kind=Kinds.json)
        
        # Assert delegation between root and delegate was processed and cached
        assert hby.kvy.isDelegated(delegate.pre, root.pre) is True
        assert hby.db.aess.get(
            keys=(delegate.pre, delegateInception.said)) is not None

        # Create a rotation event for the root delegator
        verfers, digers = root.mgr.rotate(pre=root.pre, temp=True, erase=False)
        alternate = rotate(pre=root.pre,
                           keys=[verfer.qb64 for verfer in verfers],
                           dig=rootInception.said,
                           sn=1,    # Same sn as root's SealEvent
                           isith=root.kever.ntholder.sith,
                           nsith=root.kever.ntholder.sith,
                           ndigs=[diger.qb64 for diger in digers],
                           version=Vrsn_2_0,
                           kind=Kinds.json)
        sigers = root.sign(ser=alternate.raw, verfers=verfers, rotated=True)

        # Process the rotation so it replaces the SealEvent in the KEL
        hby.kvy.processEvent(serder=alternate, sigers=sigers)

        # Delegation is still established 
        assert hby.kvy.isDelegated(delegate.pre, root.pre) is True
        hby.db.aess.rem(keys=(delegate.pre, delegateInception.said))
        assert hby.db.aess.get(keys=(delegate.pre, delegateInception.said)) is None
        assert hby.kvy.isDelegated(delegate.pre, root.pre) is True


def test_is_delegated_recovers_anchor_after_witness_change_without_cache():
    """Use accepted historical evidence after the witness threshold changes."""
    with openHby(name="delegation-witness-change", base="test",
                 version=Vrsn_2_0) as hby:
        witness = hby.makeHab(name="witness", transferable=False,
                              kind=Kinds.json)
        root = hby.makeHab(name="root", kind=Kinds.json)
        delegate = hby.makeHab(name="delegate", delpre=root.pre,
                               kind=Kinds.json)
        inception = delegate.kever.serder

        root.interact(
            data=[SealEvent(i=delegate.pre,
                            s=inception.snh,
                            d=inception.said)._asdict()],
            kind=Kinds.json)
        assert hby.kvy.isDelegated(delegate.pre, root.pre) is True

        root.rotate(adds=[witness.pre], kind=Kinds.json)
        assert root.kever.toader.num == 1
        assert hby.kvy.isDelegated(delegate.pre, root.pre) is True

        hby.db.aess.rem(keys=(delegate.pre, inception.said))
        assert hby.db.aess.get(keys=(delegate.pre, inception.said)) is None
        assert hby.kvy.isDelegated(delegate.pre, root.pre) is True


def test_delegation():
    """
    Test creation and validation of delegated identifier prefixes and events

    """
    # bob is the delegator del is bob's delegate

    bobSalt = Salter(raw=b'0123456789abcdef').qb64
    delSalt = Salter(raw=b'abcdef0123456789').qb64
    version = Vrsn_1_0

    with (openDB(name="bob") as bobDB, \
            openKS(name="bob") as bobKS, \
            openDB(name="del") as delDB, \
            openKS(name="del") as delKS):

        # Init key pair managers
        bobMgr = Manager(ks=bobKS, salt=bobSalt)
        delMgr = Manager(ks=delKS, salt=delSalt)

        # Init Keverys
        bobKvy = Kevery(db=bobDB)
        delKvy = Kevery(db=delDB)

        # Setup Bob by creating inception event
        verfers, digers = bobMgr.incept(stem='bob', temp=True)  # algo default salty and rooted
        bobSrdr = incept(keys=[verfer.qb64 for verfer in verfers],
                                  ndigs=[diger.qb64 for diger in digers],
                                  code=MtrDex.Blake3_256, version=version, kind=Kinds.json)

        bob = bobSrdr.ked["i"]
        assert bob == 'EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRhXH'

        bobMgr.move(old=verfers[0].qb64, new=bob)  # move key pair label to prefix

        sigers = bobMgr.sign(ser=bobSrdr.raw, verfers=verfers)

        msg = bytearray(bobSrdr.raw)
        counter = Counter(Codens.ControllerIdxSigs, count=len(sigers),
                               version=version)
        msg.extend(counter.qb64b)
        for siger in sigers:
            msg.extend(siger.qb64b)

        assert msg == (b'{"v":"KERI10JSON00012b_","t":"icp","d":"EA_SbBUZYwqLVlAAn14d6QUB'
                    b'QCSReJlZ755JqTgmRhXH","i":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755Jq'
                    b'TgmRhXH","s":"0","kt":"1","k":["DKiNnDmdOkcBjcAqL2FFhMZnSlPfNyGr'
                    b'JlCjJmX5b1nU"],"nt":"1","n":["EMP7Lg6BtehOYZt2RwOqXLNfMUiUllejAp'
                    b'8G_5EiANXR"],"bt":"0","b":[],"c":[],"a":[]}-AABAAArkDBeflIAo4kBs'
                    b'Knc754XHJvdLnf04iq-noTFEJkbv2MeIGZtx6lIfJPmRSEmFMUkFW4otRrMeBGQ0'
                    b'-nlhHEE')

        # apply msg to bob's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=bobKvy)
        # bobKvy.process(ims=bytearray(msg))  # process local copy of msg
        bobK = bobKvy.kevers[bob]
        assert bobK.prefixer.qb64 == bob
        assert bobK.serder.said == bobSrdr.said
        assert bobK.serder.said == 'EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRhXH'

        # apply msg to del's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=delKvy)
        # delKvy.process(ims=bytearray(msg))  # process remote copy of msg
        assert bob in delKvy.kevers

        # Setup Del's inception event assuming that Bob's next event will be an ixn delegating event
        verfers, digers = delMgr.incept(stem='del', temp=True)  # algo default salty and rooted

        delSrdr = delcept(keys=[verfer.qb64 for verfer in verfers],
                                   delpre=bobK.prefixer.qb64,
                                   ndigs=[diger.qb64 for diger in digers],
                          version=version, kind=Kinds.json)

        delPre = delSrdr.ked["i"]
        assert delPre == 'EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj'

        delMgr.move(old=verfers[0].qb64, new=delPre)  # move key pair label to prefix
        assert delSrdr.said == 'EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj'

        # Now create delegating event
        seal = SealEvent(i=delPre,
                                  s=delSrdr.ked["s"],
                                  d=delSrdr.said)
        bobSrdr = interact(pre=bobK.prefixer.qb64,
                                    dig=bobK.serder.said,
                                    sn=bobK.sn + 1,
                                    data=[seal._asdict()],
                                    version=version,
                                    kind=Kinds.json)

        assert bobSrdr.said == 'EJtQndkvwnMpVGE5oVVbLWSCm-jLviGw1AOOkzBvNwsS'

        sigers = bobMgr.sign(ser=bobSrdr.raw, verfers=bobK.verfers)
        msg = bytearray(bobSrdr.raw)
        counter = Counter(Codens.ControllerIdxSigs, count=len(sigers),
                               version=version)
        msg.extend(counter.qb64b)
        for siger in sigers:
            msg.extend(siger.qb64b)

        assert msg == (b'{"v":"KERI10JSON00013a_","t":"ixn","d":"EJtQndkvwnMpVGE5oVVbLWSC'
                    b'm-jLviGw1AOOkzBvNwsS","i":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755Jq'
                    b'TgmRhXH","s":"1","p":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRh'
                    b'XH","a":[{"i":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj","s"'
                    b':"0","d":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj"}]}-AABAA'
                    b'DFmoctrQkBbm47vuk7ejMbQ1y5vKD0Nfo8cqzbETZAlEPdbgVRSFta1-Bpv0y1Ri'
                    b'DrCxa_0IOp906gYqDPXIwG')

        # apply msg to bob's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=bobKvy)
        # bobKvy.process(ims=bytearray(msg))  # process local copy of msg
        assert bobK.serder.said == bobSrdr.said  # key state updated so event was validated

        # apply msg to del's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=delKvy)
        # delKvy.process(ims=bytearray(msg))  # process remote copy of msg
        assert delKvy.kevers[bob].serder.said == bobSrdr.said

        # now create msg with Del's delegated inception event
        sigers = delMgr.sign(ser=delSrdr.raw, verfers=verfers)

        msg = bytearray(delSrdr.raw)
        counter = Counter(Codens.ControllerIdxSigs, count=len(sigers),
                               version=version)
        msg.extend(counter.qb64b)
        for siger in sigers:
            msg.extend(siger.qb64b)
        counter = Counter(Codens.SealSourceCouples, count=1,
                               version=version)
        msg.extend(counter.qb64b)
        seqner = Seqner(sn=bobK.sn)
        msg.extend(seqner.qb64b)
        msg.extend(bobSrdr.saidb)

        assert msg == (b'{"v":"KERI10JSON00015f_","t":"dip","d":"EHng2fV42DdKb5TLMIs6bbjF'
                    b'kPNmIdQ5mSFn6BTnySJj","i":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6'
                    b'BTnySJj","s":"0","kt":"1","k":["DLitcfMnabnLt-PNCaXdVwX45wsG93Wd'
                    b'8eW9QiZrlKYQ"],"nt":"1","n":["EDjXvWdaNJx7pAIr72Va6JhHxc7Pf4ScYJ'
                    b'G496ky8lK8"],"bt":"0","b":[],"c":[],"a":[],"di":"EA_SbBUZYwqLVlA'
                    b'An14d6QUBQCSReJlZ755JqTgmRhXH"}-AABAABv6Q3s-1Tif-ksrx7ul9OKyOL_Z'
                    b'PHHp6lB9He4n6kswjm9VvHXzWB3O7RS2OQNWhx8bd3ycg9bWRPRrcKADoYC-GAB0'
                    b'AAAAAAAAAAAAAAAAAAAAAABEJtQndkvwnMpVGE5oVVbLWSCm-jLviGw1AOOkzBvN'
                    b'wsS')


        # apply Del's delegated inception event message to Del's own Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=delKvy)
        # delKvy.process(ims=bytearray(msg))  # process remote copy of msg
        assert delPre in delKvy.kevers
        delK = delKvy.kevers[delPre]
        assert delK.delegated
        assert delK.serder.said == delSrdr.said
        result = delKvy.db.aess.get(keys=(delPre, delSrdr.said))
        assert result is not None
        rnumber, rdiger = result
        assert rnumber.qb64b == seqner.qb64b
        assert rdiger.qb64b == bobSrdr.saidb

        # apply Del's delegated inception event message to bob's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=bobKvy)
        # bobKvy.process(ims=bytearray(msg))  # process local copy of msg
        assert delPre in bobKvy.kevers  # successfully validated
        bobDelK = bobKvy.kevers[delPre]
        assert bobDelK.delegated
        assert bobDelK.serder.said == delSrdr.said  # key state updated so event was validated
        result = bobKvy.db.aess.get(keys=(delPre, delSrdr.said))
        assert result is not None
        rnumber, rdiger = result
        assert rnumber.qb64b == seqner.qb64b
        assert rdiger.qb64b == bobSrdr.saidb

        # Setup Del rotation event assuming that Bob's next event will be an ixn delegating event
        verfers, digers = delMgr.rotate(pre=delPre, temp=True)

        delSrdr = deltate(pre=bobDelK.prefixer.qb64,
                                   keys=[verfer.qb64 for verfer in verfers],
                                   dig=bobDelK.serder.said,
                                   sn=bobDelK.sn + 1,
                                   ndigs=[diger.qb64 for diger in digers],
                                   version=version, kind=Kinds.json)

        assert delSrdr.said == 'EM5fj7YtOQYH3iLyWJr6HZVVxrY5t46LRL2vkNpdnPi0'

        # Now create delegating interaction event
        seal = SealEvent(i=bobDelK.prefixer.qb64,
                                  s=delSrdr.ked["s"],
                                  d=delSrdr.said)
        bobSrdr = interact(pre=bobK.prefixer.qb64,
                                    dig=bobK.serder.said,
                                    sn=bobK.sn + 1,
                                    data=[seal._asdict()],
                                   version=version,
                                   kind=Kinds.json)

        sigers = bobMgr.sign(ser=bobSrdr.raw, verfers=bobK.verfers)

        msg = bytearray(bobSrdr.raw)
        counter = Counter(Codens.ControllerIdxSigs, count=len(sigers),
                               version=version)
        msg.extend(counter.qb64b)
        for siger in sigers:
            msg.extend(siger.qb64b)

        assert msg == (b'{"v":"KERI10JSON00013a_","t":"ixn","d":"EJaPTWDiWvay8voiJkbxkvoa'
                    b'buUf_1a22yk9tVdRiMVs","i":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755Jq'
                    b'TgmRhXH","s":"2","p":"EJtQndkvwnMpVGE5oVVbLWSCm-jLviGw1AOOkzBvNw'
                    b'sS","a":[{"i":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj","s"'
                    b':"1","d":"EM5fj7YtOQYH3iLyWJr6HZVVxrY5t46LRL2vkNpdnPi0"}]}-AABAA'
                    b'C8htl4epY7F5QBjro00VdfisxZMZWRXfe6xX_nVfS5gOsv8HOkzUKYMsvAVG4TJg'
                    b'7n1u44IyfsiKrB2R_UeUIK')

        # apply msg to bob's Kevery
        parsing.Parser(version=Vrsn_1_0).parse(ims=bytearray(msg), kvy=bobKvy)
        # bobKvy.process(ims=bytearray(msg))  # process local copy of msg
        assert bobK.serder.said == bobSrdr.said  # key state updated so event was validated

        # apply msg to del's Kevery
        parsing.Parser(version=Vrsn_1_0).parse(ims=bytearray(msg), kvy=delKvy)
        # delKvy.process(ims=bytearray(msg))  # process remote copy of msg
        assert delKvy.kevers[bob].serder.said == bobSrdr.said

        # now create msg from Del's delegated rotation event
        sigers = delMgr.sign(ser=delSrdr.raw, verfers=verfers)

        msg = bytearray(delSrdr.raw)
        counter = Counter(Codens.ControllerIdxSigs, count=len(sigers),
                               version=Vrsn_1_0)
        msg.extend(counter.qb64b)
        for siger in sigers:
            msg.extend(siger.qb64b)
        counter = Counter(Codens.SealSourceCouples, count=1,
                               version=Vrsn_1_0)
        msg.extend(counter.qb64b)
        seqner = Seqner(sn=bobK.sn)
        msg.extend(seqner.qb64b)
        msg.extend(bobSrdr.saidb)

        assert msg ==(b'{"v":"KERI10JSON000160_","t":"drt","d":"EM5fj7YtOQYH3iLyWJr6HZVV'
                    b'xrY5t46LRL2vkNpdnPi0","i":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6'
                    b'BTnySJj","s":"1","p":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnyS'
                    b'Jj","kt":"1","k":["DE3-kGVqHrdeeKPcL83jLjYS0Ea_CWgFHogusIwf-P9P"'
                    b'],"nt":"1","n":["EMj2mWvNvn6w9BbGUADX1AU3vn7idcUffZIaCvAsibru"],'
                    b'"bt":"0","br":[],"ba":[],"a":[]}-AABAAB_x-9_FTWr-OW_xXBN5pUkFNqL'
                    b'pAqTTQC02sPysnP0WmBFHb8NWvog9F-o279AfpPcLMxktypg1Fz7EQFYCuwC-GAB'
                    b'0AAAAAAAAAAAAAAAAAAAAAACEJaPTWDiWvay8voiJkbxkvoabuUf_1a22yk9tVdR'
                    b'iMVs')

        # apply msg to del's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=delKvy)
        # delKvy.process(ims=bytearray(msg))  # process remote copy of msg
        assert bobDelK.delegated
        assert delK.serder.said == delSrdr.said
        result = delKvy.db.aess.get(keys=(delPre, delSrdr.said))
        assert result is not None
        rnumber, rdiger = result
        assert rnumber.qb64b == seqner.qb64b
        assert rdiger.qb64b == bobSrdr.saidb

        # apply Del's delegated inception event message to bob's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=bobKvy)
        # bobKvy.process(ims=bytearray(msg))  # process local copy of msg
        assert bobDelK.delegated
        assert bobDelK.serder.said == delSrdr.said  # key state updated so event was validated
        result = delKvy.db.aess.get(keys=(delPre, delSrdr.said))
        assert result is not None
        rnumber, rdiger = result
        assert rnumber.qb64b == seqner.qb64b
        assert rdiger.qb64b == bobSrdr.saidb

        # Replaying the accepted delegated rotation is a duplicate, including
        # at the current establishment event. It must not enter recovery/PSE.
        rotation = bytes(msg)
        for kvy in (delKvy, bobKvy):
            parsing.Parser(version=version).parse(ims=bytearray(rotation), kvy=kvy)
            assert kvy.kevers[delPre].serder.said == delSrdr.said
            assert list(kvy.db.pses.getAllItemIter()) == []

        # test replay
        msgs = bytearray()
        for msg in delKvy.db.clonePreIter(pre=delPre, fn=0, version=version):
            msgs.extend(msg)
        assert len(msgs) == 1167 # 1167
        # Reconstruct the couple from the last seqner and bobSrdr.saidb used
        couple = seqner.qb64b + bobSrdr.saidb
        assert couple in msgs

        # The same duplicate must preserve subsequent interaction state.
        interaction = interact(pre=delPre, dig=delSrdr.said, sn=2,
                               version=version, kind=Kinds.json)
        sigers = delMgr.sign(ser=interaction.raw, verfers=verfers)
        interaction_msg = messagize(interaction, sigers=sigers, gvrsn=version)
        for kvy in (delKvy, bobKvy):
            parsing.Parser(version=version).parse(ims=bytearray(interaction_msg), kvy=kvy)
            parsing.Parser(version=version).parse(ims=bytearray(rotation), kvy=kvy)
            assert kvy.kevers[delPre].sn == 2
            assert kvy.kevers[delPre].serder.said == interaction.said
            assert list(kvy.db.pses.getAllItemIter()) == []

    assert not os.path.exists(delKS.path)
    assert not os.path.exists(delDB.path)
    assert not os.path.exists(bobKS.path)
    assert not os.path.exists(bobDB.path)

    """End Test"""

def test_delegation_supersede():
    """
    Test superseding delegation rules

    Three level delegation
    top is at top or root level with witness wop. top is not delegated
    mid is at mid level with witness wid. mid is delegatred from top
    bot is at bottom level with wintess wot. bot is delegated from mid


    def test_load_event(mockHelpingNowUTC):
    with openHby(name="tor", base="test") as torHby, \
         openHby(name="wil", base="test") as wilHby, \
         openHby(name="wan", base="test") as wanHby, \
         openHby(name="tee", base="test") as teeHby:



        # Create Wan the witness
        wanHab = wanHby.makeHab(name="wan", transferable=False)
        assert wanHab.pre == "BAbSj3jfaeJbpuqg0WtvHw31UoRZOnN_RZQYBwbAqteP"
        msg = wanHab.msgOwnEvent(sn=0)
        parsing.Parser(version=Vrsn_1_0).parse(ims=msg, kvy=torKvy)

        # Create Wil the witness, we'll use him later
        wilHab = wilHby.makeHab(name="wil", transferable=False)

        # Create Tor the delegaTOR and pass to witness Wan
        torHab = torHby.makeHab(name="tor", icount=1, isith='1', ncount=1, nsith='1', wits=[wanHab.pre], toad=1)
        assert torHab.pre == "EBOVJXs0trI76PRfvJB2fsZ56PrtyR6HrUT9LOBra8VP"
        torIcp = torHab.msgOwnEvent(sn=0)

        wanKvy = Kevery(db=wanHby.db, lax=False, local=False)  # remote events
        torKvy = Kevery(db=torHby.db, lax=False, local=False)  # remote events


    """
    topSalt = Salter(raw=b'0123456789abcdef').qb64
    wopSalt = Salter(raw=b'0123456789abcdef').qb64
    midSalt = Salter(raw=b'abcdef0123456789').qb64
    widSalt = Salter(raw=b'abcdef0123456789').qb64
    botSalt = Salter(raw=b'zyxwvutsrponmlkj').qb64
    wotSalt = Salter(raw=b'zyxwvutsrponmlkj').qb64

    with (openHby(name="top", base="test", salt=topSalt, version=Vrsn_1_0) as topHby,
            openHby(name="wop", base="test", salt=wopSalt, version=Vrsn_1_0) as wopHby,
            openHby(name="mid", base="test", salt=midSalt, version=Vrsn_1_0) as midHby,
            openHby(name="wid", base="test", salt=widSalt, version=Vrsn_1_0) as widHby,
            openHby(name="bot", base="test", salt=botSalt, version=Vrsn_1_0) as botHby,
            openHby(name="wot", base="test", salt=wotSalt, version=Vrsn_1_0) as wotHby):

        # Create witness wop and controller top
        wopHab = wopHby.makeHab(name="wop", transferable=False, version=Vrsn_1_0, kind=Kinds.json)  # witness nontrans
        # makehab also enters inception event into its own kel.
        # Otherwise failed make raises exception ConfigurationError
        assert wopHab.pre == 'BIDO3FhB5smF6WsTJkRRAao_wEttcbsBnDCmfQ4_f1b_'
        wopRemKvy = Kevery(db=wopHby.db, lax=False, local=False)  # for remote events

        topHab = topHby.makeHab(name="top", icount=1, isith='1',  # single sig
                                ncount=1, nsith='1', # single next
                                wits=[wopHab.pre], toad=1, version=Vrsn_1_0, kind=Kinds.json)   # one witness
        # makehab also enters inception event into its own kel
        # Otherwise failed make raises exception ConfigurationError
        assert topHab.pre == 'EJcCaHg3AtW_gRzpaz6Pw03Yv49is2IJDRwYE7ey91KE'
        topRemKvy = Kevery(db=topHby.db, lax=False, local=False)  # for remote events

        # be witness to controller's inception
        # first make inception
        stream = topHab.msgOwnInception(framed=True, gvrsn=Vrsn_1_0)
        assert stream == (b'{"v":"KERI10JSON000159_","t":"icp","d":"EJcCaHg3AtW_gRzpaz6Pw03Y'
                        b'v49is2IJDRwYE7ey91KE","i":"EJcCaHg3AtW_gRzpaz6Pw03Yv49is2IJDRwYE'
                        b'7ey91KE","s":"0","kt":"1","k":["DPJVPYS9efLUHDOqxwG6pxISZSRACgNf'
                        b'uZm7qK7DzQKD"],"nt":"1","n":["EN8AnwKGnCOAyP2FRXuQMyMjbRsDjRpDd_'
                        b'_ZK2KuL0ID"],"bt":"1","b":["BIDO3FhB5smF6WsTJkRRAao_wEttcbsBnDCm'
                        b'fQ4_f1b_"],"c":[],"a":[]}-AABAADPMCL6P4DYi3qvgR4v1UcrCYMjnmRx-xJ'
                        b'meOfA8b8gdHZxZvVgpgLrAxFYwSEAtdhGT8LOPdGpTqxWSocCmXkH')

        # add test fail process as remote since since witness of controller

        # first process as local since witness
        wopHab.psr.parse(ims=stream)  # now have controller's inception in  db
        assert topHab.pre in wopHab.kevers  # success

        serder = wopHab.kevers[topHab.pre].serder
        # generate witness receipt and process
        receipt = wopHab.witness(serder=serder, framed=False, version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0)  # now has fully witnessd controller icp
        count = wopHab.db.wigs.cnt(keys=(topHab.pre, serder.said))
        assert count >= 1

        assert receipt == (b'{"v":"KERI10JSON000091_","t":"rct","d":"EJcCaHg3AtW_gRzpaz6Pw03Y'
                    b'v49is2IJDRwYE7ey91KE","i":"EJcCaHg3AtW_gRzpaz6Pw03Yv49is2IJDRwYE'
                    b'7ey91KE","s":"0"}-VAX-BABAACf4sllk4USRirj3xNlnFgDcbWHsAi6kOigNHr'
                    b'Ddbde06NhDELtWTeJOcz7T_rru_rpd6Uov4IN_0rthtMbxgcI')

        # add test fail process as remote since own witness

        # process receipt as local since own witness receipt.
        topHab.psr.parse(ims=receipt)  # now top has fully witnessed icp.
        count = topHab.db.wigs.cnt(keys=(topHab.pre, serder.said))
        assert count >= 1

        # Create witness wid and delegated controller mid
        widHab = widHby.makeHab(name="wid", transferable=False, version=Vrsn_1_0, kind=Kinds.json)  # witness nontrans
        # makehab also enters inception event into its own kel.
        # Otherwise failed make raises exception ConfigurationError
        assert widHab.pre == 'BCI95exU-RepxQ0HmGcp7USLMCPxrXKzMc1DXqfRnikP'
        widRemKvy = Kevery(db=widHby.db, lax=False, local=False)  # for remote events

        midHab = midHby.makeHab(name="mid", icount=1, isith='1',  # single sig
                                ncount=1, nsith='1', # single next
                                wits=[widHab.pre], toad=1,   # one witness
                                delpre=topHab.pre, version=Vrsn_1_0, kind=Kinds.json)  # delegated
        # makehab also enters inception event into its own kel
        # Otherwise failed make raises exception ConfigurationError
        assert midHab.pre == 'EEaTQhI7QGM-usOJtpKM9L0yQjGiBYJC3tq905aC8am4'
        assert midHab.delpre == topHab.pre
        midRemKvy = Kevery(db=midHby.db, lax=False, local=False)  # for remote events

        # be witness to controller's inception.
        # first  make inception
        stream = midHab.msgOwnInception(framed=True, gvrsn=Vrsn_1_0)

        # add test fail process as remote since since witness of controller

        #first process as local since witness
        widHab.psr.parse(ims=stream)  # now have controller's inception in db
        assert midHab.pre in widHab.kevers  # success

        serder = widHab.kevers[midHab.pre].serder
        # generate witness receipt and process
        receipt = widHab.witness(serder=serder, framed=True, version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0)  # now has fully witnessed controller icp
        count = widHab.db.wigs.cnt(keys=(midHab.pre, serder.said))
        assert count >= 1

        # add test fail process as remote since own witness

        # top process wop receipt as local since own witness receipt.
        midHab.psr.parse(ims=receipt)  # now top has fully witnessed icp.
        count = midHab.db.wigs.cnt(keys=(midHab.pre, serder.said))
        assert count >= 1

        # Create witness wot and controller bot
        wotHab = widHby.makeHab(name="wot", transferable=False, version=Vrsn_1_0, kind=Kinds.json)  # witness nontrans
        # makehab also enters inception event into its own kel.
        # Otherwise failed make raises exception ConfigurationError
        assert wotHab.pre == 'BDChA_O6twrlHcXKf7xu1xYee__nZxDbBa0W_XznpLQH'
        wotRemKvy = Kevery(db=wotHby.db, lax=False, local=False)  # for remote events

        botHab = botHby.makeHab(name="bot", icount=1, isith='1',  # single sig
                                ncount=1, nsith='1', # single next
                                wits=[wotHab.pre], toad=1,  # one witness
                                delpre=midHab.pre, version=Vrsn_1_0, kind=Kinds.json)  # delegated
        # makehab also enters inception event into its own kel
        # Otherwise failed make raises exception ConfigurationError
        assert botHab.pre == 'EPtHqQJwlEj2sM0e2WslvwSsAsxAflmn7JIabs-LBqJC'
        assert botHab.delpre == midHab.pre
        botRemKvy = Kevery(db=botHby.db, lax=False, local=False)  # for remote events

        # be witness to controller's inception.
        # first  make inception
        stream = botHab.msgOwnInception(framed=True, gvrsn=Vrsn_1_0)

        # add test fail process as remote since since witness of controller

        #first process as local since witness
        wotHab.psr.parse(ims=stream)  # now have controller inception in  db
        assert botHab.pre in wotHab.kevers  # success

        serder = wotHab.kevers[botHab.pre].serder
        # generate witness receipt and process
        receipt = wotHab.witness(serder=serder, framed=True, version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0)  # now has fully witnessed controller icp
        count = wotHab.db.wigs.cnt(keys=(botHab.pre, serder.said))
        assert count >= 1

        # add test fail process as remote since own witness

        # top process wop receipt as local since own witness receipt.
        botHab.psr.parse(ims=receipt)  # now top has fully witnessed icp.
        count = botHab.db.wigs.cnt(keys=(botHab.pre, serder.said))
        assert count >= 1

    # This needs to be fixedup to actually test delegating superseding recovery
    with (openDB(name="bob") as bobDB,
            openKS(name="bob") as bobKS,
            openDB(name="del") as delDB,
            openKS(name="del") as delKS):

        version = Vrsn_1_0

        # Init key pair managers
        bobMgr = Manager(ks=bobKS, salt=topSalt)
        delMgr = Manager(ks=delKS, salt=midSalt)

        # Init Keverys
        bobKvy = Kevery(db=bobDB)
        delKvy = Kevery(db=delDB)

        # Setup Bob by creating inception event
        verfers, digers = bobMgr.incept(stem='bob', temp=True)  # algo default salty and rooted
        bobSrdr = incept(keys=[verfer.qb64 for verfer in verfers],
                                  ndigs=[diger.qb64 for diger in digers],
                                  code=MtrDex.Blake3_256,
                                  version=version, kind=Kinds.json)

        bob = bobSrdr.ked["i"]
        assert bob == 'EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRhXH'

        bobMgr.move(old=verfers[0].qb64, new=bob)  # move key pair label to prefix

        sigers = bobMgr.sign(ser=bobSrdr.raw, verfers=verfers)

        msg = bytearray(bobSrdr.raw)
        counter = Counter(Codens.ControllerIdxSigs, count=len(sigers),
                               version=version)
        msg.extend(counter.qb64b)
        for siger in sigers:
            msg.extend(siger.qb64b)

        assert msg == (b'{"v":"KERI10JSON00012b_","t":"icp","d":"EA_SbBUZYwqLVlAAn14d6QUB'
                    b'QCSReJlZ755JqTgmRhXH","i":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755Jq'
                    b'TgmRhXH","s":"0","kt":"1","k":["DKiNnDmdOkcBjcAqL2FFhMZnSlPfNyGr'
                    b'JlCjJmX5b1nU"],"nt":"1","n":["EMP7Lg6BtehOYZt2RwOqXLNfMUiUllejAp'
                    b'8G_5EiANXR"],"bt":"0","b":[],"c":[],"a":[]}-AABAAArkDBeflIAo4kBs'
                    b'Knc754XHJvdLnf04iq-noTFEJkbv2MeIGZtx6lIfJPmRSEmFMUkFW4otRrMeBGQ0'
                    b'-nlhHEE')

        # apply msg to bob's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=bobKvy)
        # bobKvy.process(ims=bytearray(msg))  # process local copy of msg
        bobK = bobKvy.kevers[bob]
        assert bobK.prefixer.qb64 == bob
        assert bobK.serder.said == bobSrdr.said
        assert bobK.serder.said == 'EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRhXH'

        # apply msg to del's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=delKvy)
        # delKvy.process(ims=bytearray(msg))  # process remote copy of msg
        assert bob in delKvy.kevers

        # Setup Del's inception event assuming that Bob's next event will be an ixn delegating event
        verfers, digers = delMgr.incept(stem='del', temp=True)  # algo default salty and rooted

        delSrdr = delcept(keys=[verfer.qb64 for verfer in verfers],
                                   delpre=bobK.prefixer.qb64,
                                   ndigs=[diger.qb64 for diger in digers],
                                   version=version, kind=Kinds.json)

        delPre = delSrdr.ked["i"]
        assert delPre == 'EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj'

        delMgr.move(old=verfers[0].qb64, new=delPre)  # move key pair label to prefix
        assert delSrdr.said == 'EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj'

        # Now create delegating event
        seal = SealEvent(i=delPre,
                                  s=delSrdr.ked["s"],
                                  d=delSrdr.said)
        bobSrdr = interact(pre=bobK.prefixer.qb64,
                                    dig=bobK.serder.said,
                                    sn=bobK.sn + 1,
                                    data=[seal._asdict()],
                                    version=version,
                                    kind=Kinds.json)

        assert bobSrdr.said == 'EJtQndkvwnMpVGE5oVVbLWSCm-jLviGw1AOOkzBvNwsS'

        sigers = bobMgr.sign(ser=bobSrdr.raw, verfers=bobK.verfers)
        msg = bytearray(bobSrdr.raw)
        counter = Counter(Codens.ControllerIdxSigs, count=len(sigers),
                               version=version)
        msg.extend(counter.qb64b)
        for siger in sigers:
            msg.extend(siger.qb64b)

        assert msg == (b'{"v":"KERI10JSON00013a_","t":"ixn","d":"EJtQndkvwnMpVGE5oVVbLWSC'
                    b'm-jLviGw1AOOkzBvNwsS","i":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755Jq'
                    b'TgmRhXH","s":"1","p":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRh'
                    b'XH","a":[{"i":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj","s"'
                    b':"0","d":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj"}]}-AABAA'
                    b'DFmoctrQkBbm47vuk7ejMbQ1y5vKD0Nfo8cqzbETZAlEPdbgVRSFta1-Bpv0y1Ri'
                    b'DrCxa_0IOp906gYqDPXIwG')

        # apply msg to bob's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=bobKvy)
        # bobKvy.process(ims=bytearray(msg))  # process local copy of msg
        assert bobK.serder.said == bobSrdr.said  # key state updated so event was validated

        # apply msg to del's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=delKvy)
        # delKvy.process(ims=bytearray(msg))  # process remote copy of msg
        assert delKvy.kevers[bob].serder.said == bobSrdr.said

        # now create msg with Del's delegated inception event
        sigers = delMgr.sign(ser=delSrdr.raw, verfers=verfers)

        msg = bytearray(delSrdr.raw)
        counter = Counter(Codens.ControllerIdxSigs, count=len(sigers),
                               version=version)
        msg.extend(counter.qb64b)
        for siger in sigers:
            msg.extend(siger.qb64b)
        counter = Counter(Codens.SealSourceCouples, count=1,
                               version=version)
        msg.extend(counter.qb64b)
        seqner = Seqner(sn=bobK.sn)
        msg.extend(seqner.qb64b)
        msg.extend(bobSrdr.saidb)

        assert msg == (b'{"v":"KERI10JSON00015f_","t":"dip","d":"EHng2fV42DdKb5TLMIs6bbjF'
                    b'kPNmIdQ5mSFn6BTnySJj","i":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6'
                    b'BTnySJj","s":"0","kt":"1","k":["DLitcfMnabnLt-PNCaXdVwX45wsG93Wd'
                    b'8eW9QiZrlKYQ"],"nt":"1","n":["EDjXvWdaNJx7pAIr72Va6JhHxc7Pf4ScYJ'
                    b'G496ky8lK8"],"bt":"0","b":[],"c":[],"a":[],"di":"EA_SbBUZYwqLVlA'
                    b'An14d6QUBQCSReJlZ755JqTgmRhXH"}-AABAABv6Q3s-1Tif-ksrx7ul9OKyOL_Z'
                    b'PHHp6lB9He4n6kswjm9VvHXzWB3O7RS2OQNWhx8bd3ycg9bWRPRrcKADoYC-GAB0'
                    b'AAAAAAAAAAAAAAAAAAAAAABEJtQndkvwnMpVGE5oVVbLWSCm-jLviGw1AOOkzBvN'
                    b'wsS')


        # apply Del's delegated inception event message to Del's own Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=delKvy)
        # delKvy.process(ims=bytearray(msg))  # process remote copy of msg
        assert delPre in delKvy.kevers
        delK = delKvy.kevers[delPre]
        assert delK.delegated
        assert delK.serder.said == delSrdr.said
        result = delKvy.db.aess.get(keys=(delPre, delSrdr.said))
        assert result is not None
        rnumber, rdiger = result
        assert rnumber.qb64b == seqner.qb64b
        assert rdiger.qb64b == bobSrdr.saidb

        # apply Del's delegated inception event message to bob's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=bobKvy)
        # bobKvy.process(ims=bytearray(msg))  # process local copy of msg
        assert delPre in bobKvy.kevers  # successfully validated
        bobDelK = bobKvy.kevers[delPre]
        assert bobDelK.delegated
        assert bobDelK.serder.said == delSrdr.said  # key state updated so event was validated
        result = bobKvy.db.aess.get(keys=(delPre, delSrdr.said))
        assert result is not None
        rnumber, rdiger = result
        assert rnumber.qb64b == seqner.qb64b
        assert rdiger.qb64b == bobSrdr.saidb

        # Setup Del rotation event assuming that Bob's next event will be an ixn delegating event
        verfers, digers = delMgr.rotate(pre=delPre, temp=True)

        delSrdr = deltate(pre=bobDelK.prefixer.qb64,
                                   keys=[verfer.qb64 for verfer in verfers],
                                   dig=bobDelK.serder.said,
                                   sn=bobDelK.sn + 1,
                                   ndigs=[diger.qb64 for diger in digers],
                                   version=version, kind=Kinds.json)

        assert delSrdr.said == 'EM5fj7YtOQYH3iLyWJr6HZVVxrY5t46LRL2vkNpdnPi0'

        # Now create delegating interaction event
        seal = SealEvent(i=bobDelK.prefixer.qb64,
                                  s=delSrdr.ked["s"],
                                  d=delSrdr.said)
        bobSrdr = interact(pre=bobK.prefixer.qb64,
                                    dig=bobK.serder.said,
                                    sn=bobK.sn + 1,
                                    data=[seal._asdict()],
                                    version=version,
                                    kind=Kinds.json)

        sigers = bobMgr.sign(ser=bobSrdr.raw, verfers=bobK.verfers)

        msg = bytearray(bobSrdr.raw)
        counter = Counter(Codens.ControllerIdxSigs, count=len(sigers),
                               version=version)
        msg.extend(counter.qb64b)
        for siger in sigers:
            msg.extend(siger.qb64b)

        assert msg == (b'{"v":"KERI10JSON00013a_","t":"ixn","d":"EJaPTWDiWvay8voiJkbxkvoa'
                    b'buUf_1a22yk9tVdRiMVs","i":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755Jq'
                    b'TgmRhXH","s":"2","p":"EJtQndkvwnMpVGE5oVVbLWSCm-jLviGw1AOOkzBvNw'
                    b'sS","a":[{"i":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj","s"'
                    b':"1","d":"EM5fj7YtOQYH3iLyWJr6HZVVxrY5t46LRL2vkNpdnPi0"}]}-AABAA'
                    b'C8htl4epY7F5QBjro00VdfisxZMZWRXfe6xX_nVfS5gOsv8HOkzUKYMsvAVG4TJg'
                    b'7n1u44IyfsiKrB2R_UeUIK')

        # apply msg to bob's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=bobKvy)
        # bobKvy.process(ims=bytearray(msg))  # process local copy of msg
        assert bobK.serder.said == bobSrdr.said  # key state updated so event was validated

        # apply msg to del's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=delKvy)
        # delKvy.process(ims=bytearray(msg))  # process remote copy of msg
        assert delKvy.kevers[bob].serder.said == bobSrdr.said

        # now create msg from Del's delegated rotation event
        sigers = delMgr.sign(ser=delSrdr.raw, verfers=verfers)

        msg = bytearray(delSrdr.raw)
        counter = Counter(Codens.ControllerIdxSigs, count=len(sigers),
                               version=version)
        msg.extend(counter.qb64b)
        for siger in sigers:
            msg.extend(siger.qb64b)
        counter = Counter(Codens.SealSourceCouples, count=1,
                               version=version)
        msg.extend(counter.qb64b)
        seqner = Seqner(sn=bobK.sn)
        msg.extend(seqner.qb64b)
        msg.extend(bobSrdr.saidb)

        assert msg ==(b'{"v":"KERI10JSON000160_","t":"drt","d":"EM5fj7YtOQYH3iLyWJr6HZVV'
                    b'xrY5t46LRL2vkNpdnPi0","i":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6'
                    b'BTnySJj","s":"1","p":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnyS'
                    b'Jj","kt":"1","k":["DE3-kGVqHrdeeKPcL83jLjYS0Ea_CWgFHogusIwf-P9P"'
                    b'],"nt":"1","n":["EMj2mWvNvn6w9BbGUADX1AU3vn7idcUffZIaCvAsibru"],'
                    b'"bt":"0","br":[],"ba":[],"a":[]}-AABAAB_x-9_FTWr-OW_xXBN5pUkFNqL'
                    b'pAqTTQC02sPysnP0WmBFHb8NWvog9F-o279AfpPcLMxktypg1Fz7EQFYCuwC-GAB'
                    b'0AAAAAAAAAAAAAAAAAAAAAACEJaPTWDiWvay8voiJkbxkvoabuUf_1a22yk9tVdR'
                    b'iMVs')

        # apply msg to del's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=delKvy)
        # delKvy.process(ims=bytearray(msg))  # process remote copy of msg
        assert bobDelK.delegated
        assert delK.serder.said == delSrdr.said
        result = delKvy.db.aess.get(keys=(delPre, delSrdr.said))
        assert result is not None
        rnumber, rdiger = result
        assert rnumber.qb64b == seqner.qb64b
        assert rdiger.qb64b == bobSrdr.saidb

        # apply Del's delegated inception event message to bob's Kevery
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=bobKvy)
        # bobKvy.process(ims=bytearray(msg))  # process local copy of msg
        assert bobDelK.delegated
        assert bobDelK.serder.said == delSrdr.said  # key state updated so event was validated
        result = delKvy.db.aess.get(keys=(delPre, delSrdr.said))
        assert result is not None
        rnumber, rdiger = result
        assert rnumber.qb64b == seqner.qb64b
        assert rdiger.qb64b == bobSrdr.saidb

        # test replay
        msgs = bytearray()
        for msg in delKvy.db.clonePreIter(pre=delPre, fn=0, version=version):
            msgs.extend(msg)
        assert len(msgs) == 1167 # 1167
        # Reconstruct the couple from the last seqner and bobSrdr.saidb used
        couple = seqner.qb64b + bobSrdr.saidb
        assert couple in msgs

    assert not os.path.exists(delKS.path)
    assert not os.path.exists(delDB.path)
    assert not os.path.exists(bobKS.path)
    assert not os.path.exists(bobDB.path)

    """End Test"""


def test_delegables_escrow():
    gateSalt = Salter(raw=b'0123456789abcdef').qb64
    torSalt = Salter(raw=b'0123456789defabc').raw

    with openHby(name="delegate", temp=True, salt=gateSalt, version=Vrsn_1_0) as gateHby, \
            openHab(name="delegator", temp=True, salt=torSalt, version=Vrsn_1_0, kind=Kinds.json) as (torHby, torHab):

        gateHab = gateHby.makeHab(name="repTest", transferable=True, delpre=torHab.pre, version=Vrsn_1_0, kind=Kinds.json)
        assert gateHab.pre == "EFqw1EgGdd2B6MgNLJaNO13_JoQpxAtasIjySDzGm9pd"

        gateIcp = gateHab.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_1_0)
        torKvy = Kevery(db=torHab.db, lax=False, local=False)
        parsing.Parser(version=Vrsn_1_0).parse(ims=bytearray(gateIcp), kvy=torKvy, local=True)
        assert gateHab.pre not in torKvy.kevers
        assert len(torHab.db.delegables.get(keys=snKey(gateHab.kever.serder.preb, gateHab.kever.serder.sn))) == 1
        # Exercise the MissingDelegableApprovalError case
        torKvy.processEscrowDelegables()

        # Now create delegating interaction event
        seal = SealEvent(i=gateHab.pre,
                                  s="0",
                                  d=gateHab.pre)
        ixn = torHab.interact(data=[seal._asdict()], framed=True, version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0)
        assert ixn == (b'{"v":"KERI10JSON00013a_","t":"ixn","d":"EPUCIjCibL-VeT3n6PYIkbyP'
                       b'qpioIFT79NRqxboFv0Os","i":"EJTtW40aDl0aKDZ09v-o6uDz_VwLJGplp6WTI'
                       b'BGCoVog","s":"1","p":"EJTtW40aDl0aKDZ09v-o6uDz_VwLJGplp6WTIBGCoV'
                       b'og","a":[{"i":"EFqw1EgGdd2B6MgNLJaNO13_JoQpxAtasIjySDzGm9pd","s"'
                       b':"0","d":"EFqw1EgGdd2B6MgNLJaNO13_JoQpxAtasIjySDzGm9pd"}]}-AABAA'
                       b'BRR9HDRx_7KdWJ7uokLzREP3c1Hg7Grq5fwoGl_EXA-reR05aYPjDdZ4CIZTnqDo'
                       b'EN2hqNbHfq4zMaDlR8Ja4D')

        # Make sure that our anchoring ixn event is in our own KEL
        assert torHab.kever.sn == 1

        # Place the anchor seal in the database... this will be retrieved from the fully committed delegate event
        serder = torHab.kever.serder
        sner = Number(num=serder.sn, code=NumDex.Huge)
        saider = Diger(qb64b=serder.saidb)
        torHab.db.aess.pin(keys=(gateHab.kever.prefixer.qb64b, gateHab.kever.serder.saidb),
                           val=(sner, saider))  # authorizer event seal (delegator/issuer)

        # delegate still not kevers
        assert gateHab.pre not in torKvy.kevers
        assert len(torHab.db.delegables.get(keys=snKey(gateHab.kever.serder.preb, gateHab.kever.serder.sn))) == 1

        # run the delegables escrow processor to make get delegate in our Kevers
        torKvy.processEscrowDelegables()
        assert len(torHab.db.delegables.get(keys=snKey(gateHab.kever.serder.preb, gateHab.kever.serder.sn))) == 0
        assert gateHab.pre in torKvy.kevers


def test_fetch_delegating_event():
    """
    Test Kever.fetchDelegatingEvent: fetch delegating event from .aess or via eager KEL walk.
    """
    bobSalt = Salter(raw=b'0123456789abcdef').qb64
    delSalt = Salter(raw=b'abcdef0123456789').qb64
    version = Vrsn_1_0

    with (openDB(name="bob") as bobDB,
          openKS(name="bob") as bobKS,
          openDB(name="del") as delDB,
          openKS(name="del") as delKS):

        bobMgr = Manager(ks=bobKS, salt=bobSalt)
        delMgr = Manager(ks=delKS, salt=delSalt)

        bobKvy = Kevery(db=bobDB)
        delKvy = Kevery(db=delDB)

        # Bob inception
        verfers, digers = bobMgr.incept(stem='bob', temp=True)
        bobSrdr = incept(keys=[verfer.qb64 for verfer in verfers],
                                  ndigs=[diger.qb64 for diger in digers],
                                  code=MtrDex.Blake3_256,
                                  version=version, kind=Kinds.json)
        bob = bobSrdr.ked["i"]
        bobMgr.move(old=verfers[0].qb64, new=bob)
        sigers = bobMgr.sign(ser=bobSrdr.raw, verfers=verfers)
        msg = bytearray(bobSrdr.raw)
        msg.extend(Counter(Codens.ControllerIdxSigs, count=len(sigers),
                                version=version).qb64b)
        for siger in sigers:
            msg.extend(siger.qb64b)
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=bobKvy)
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=delKvy)
        bobK = bobKvy.kevers[bob]

        # Del delegated inception: first create delegating ixn on Bob
        verfers, digers = delMgr.incept(stem='del', temp=True)
        delSrdr = delcept(keys=[verfer.qb64 for verfer in verfers],
                                   delpre=bobK.prefixer.qb64,
                                   ndigs=[diger.qb64 for diger in digers],
                                   version=version, kind=Kinds.json)
        delPre = delSrdr.ked["i"]
        delMgr.move(old=verfers[0].qb64, new=delPre)

        seal = SealEvent(i=delPre, s=delSrdr.ked["s"], d=delSrdr.said)
        bobIxnSrdr = interact(pre=bobK.prefixer.qb64,
                                      dig=bobK.serder.said,
                                      sn=bobK.sn + 1,
                                      data=[seal._asdict()],
                                      version=version, kind=Kinds.json)
        sigers = bobMgr.sign(ser=bobIxnSrdr.raw, verfers=bobK.verfers)
        msg = bytearray(bobIxnSrdr.raw)
        msg.extend(Counter(Codens.ControllerIdxSigs, count=len(sigers),
                                version=version).qb64b)
        for siger in sigers:
            msg.extend(siger.qb64b)
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=bobKvy)
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=delKvy)

        # Del's dip with seal source couple
        sigers = delMgr.sign(ser=delSrdr.raw, verfers=verfers)
        msg = bytearray(delSrdr.raw)
        msg.extend(Counter(Codens.ControllerIdxSigs, count=len(sigers),
                                version=version).qb64b)
        for siger in sigers:
            msg.extend(siger.qb64b)
        msg.extend(Counter(Codens.SealSourceCouples, count=1,
                                version=version).qb64b)
        seqner = Seqner(sn=bobK.sn)
        msg.extend(seqner.qb64b)
        msg.extend(bobIxnSrdr.saidb)

        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=delKvy)
        parsing.Parser(version=version).parse(ims=bytearray(msg), kvy=bobKvy)

        assert delPre in delKvy.kevers
        delK = delKvy.kevers[delPre]
        assert delKvy.db.aess.get(keys=(delPre, delSrdr.said)) is not None

        # 1) Fetch via .aess (eager=False): should return delegating event
        dserder = delK.fetchDelegatingEvent(bob, delSrdr, original=True, eager=False)
        assert dserder is not None
        assert dserder.said == bobIxnSrdr.said
        assert dserder.ked["t"] == "ixn"

        # 2) Eager path with repair: remove .aess, then fetch with eager=True
        delKvy.db.aess.rem(keys=(delPre, delSrdr.said))
        assert delKvy.db.aess.get(keys=(delPre, delSrdr.said)) is None

        dserder2 = delK.fetchDelegatingEvent(bob, delSrdr, original=True, eager=True)
        assert dserder2 is not None
        assert dserder2.said == bobIxnSrdr.said
        # Repair should have repopulated .aess
        couple = delKvy.db.aess.get(keys=(delPre, delSrdr.said))
        assert couple is not None
        sner, diger = couple
        assert diger.qb64 == bobIxnSrdr.said

        # 3) Not found when missing and non-eager: returns None
        delKvy.db.aess.rem(keys=(delPre, delSrdr.said))
        dserder3 = delK.fetchDelegatingEvent(bob, delSrdr, original=True, eager=False)
        assert dserder3 is None

    """End Test"""


if __name__ == "__main__":
    test_delegation()
    test_fetch_delegating_event()
    test_delegation_supersede()
