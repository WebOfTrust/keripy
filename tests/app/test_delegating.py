# -*- encoding: utf-8 -*-
"""
tests.app.delegating module

"""
import time
from types import SimpleNamespace

from hio.base import doing, tyming

import pytest

from keri.kering import Schemes, Version, Vrsn_1_0, Vrsn_2_0, Kinds
from keri.core import Salter, Kevery, Parser, Seqner, Diger, delcept

from keri.app import (Anchorer, DelegateRequestHandler, Receiptor,
                      Notifier, setupWitness, openHby,
                      openHab, delegateRequestExn)
from keri.peer import Exchanger


def test_anchorer_explicit_version_propagates_to_postman():
    with openHby(name="del", salt=Salter(raw=b'0123456789ghijkl').qb64) as delHby:
        bts = Anchorer(hby=delHby, version=Version)

        assert bts.postman.version == Version
        assert bts.postman.kind == Kinds.json


def test_anchorer_does_not_complete_skipped_witness_publication():
    with openHby(name="delegation-publication", temp=True) as hby:
        hab = hby.makeHab(name="delegated")
        serder = hab.kever.serder
        anchorer = Anchorer(hby=hby)
        anchorer.publishers[hab.pre] = SimpleNamespace(idle=True, cues=[])
        hby.db.dpub.pin(keys=(hab.pre, serder.said), val=serder)

        anchorer.processWitnessPublication()

        assert hby.db.dpub.get(keys=(hab.pre, serder.said)) is not None
        assert hby.db.cdel.get(keys=hab.pre, on=serder.sn) is None


def test_anchorer(seeder, witnessPorter):
    with openHby(name="wes", salt=Salter(raw=b'wess-the-witness').qb64) as wesHby, \
            openHby(name="pal", salt=Salter(raw=b'0123456789abcdef').qb64) as palHby, \
            openHby(name="del", salt=Salter(raw=b'0123456789ghijkl').qb64) as delHby:

        witnessPorts, witnessUrls = witnessPorter("wes")
        wesDoers = setupWitness(alias="wes", hby=wesHby,
                                tcpPort=witnessPorts["wes"]["tcp"],
                                httpPort=witnessPorts["wes"]["http"])
        witDoer = Receiptor(hby=palHby)

        bts = Anchorer(hby=delHby, version=Version)

        wesHab = wesHby.habByName(name="wes")
        seeder.seedWitEnds(palHby.db, witHabs=[wesHab],
                           protocols=[Schemes.http], witnessUrls=witnessUrls)
        seeder.seedWitEnds(delHby.db, witHabs=[wesHab],
                           protocols=[Schemes.http], witnessUrls=witnessUrls)

        opts = dict(
            wesHab=wesHab,
            palHby=palHby,
            delHby=delHby,
            witDoer=witDoer,
            bts=bts,
        )

        doers = wesDoers + [witDoer, bts, doing.doify(anchorer_test_do, **opts)]

        limit = 1.0
        tock = 0.03125
        doist = doing.Doist(tock=tock, limit=limit, doers=doers)
        doist.enter()

        tymer = tyming.Tymer(tymth=doist.tymen(), duration=doist.limit)

        while not tymer.expired:
            doist.recur()
            time.sleep(doist.tock)
        # doist.do(doers=doers)

        assert doist.limit == limit

        doist.exit()

        palHab = palHby.habByName("pal")
        delHab = delHby.habByName("del")
        # Get the value of the seal created when delegation is anchored
        seqner = Seqner(sn=palHab.kever.sn)
        diger = Diger(qb64b=palHab.kever.serder.saidb)
        couple = seqner.qb64b + diger.qb64b
        result = delHby.db.aess.get(keys=(delHab.kever.prefixer.qb64b, delHab.kever.serder.saidb))
        assert result is not None
        rnumber, rdiger = result
        assert rnumber.qb64b + rdiger.qb64b == couple


def anchorer_test_do(tymth=None, tock=0.0, **opts):
    yield tock  # enter context

    wesHab = opts["wesHab"]
    palHby = opts["palHby"]
    delHby = opts["delHby"]
    witDoer = opts["witDoer"]
    bts = opts["bts"]

    palHab = palHby.makeHab(name="pal", wits=[wesHab.pre], transferable=True)

    assert palHab.pre == "ECF_sIdpuhOhnEw9zV6cq6ZWLKGJbjH052_xiJT7Uh6z"

    witDoer.msgs.append(dict(pre=palHab.pre))
    while not witDoer.cues:
        yield tock

    witDoer.cues.popleft()
    msg = next(wesHab.db.clonePreIter(pre=palHab.pre, version=palHab.kever.serder.pvrsn))
    kvy = Kevery(db=delHby.db, local=True)
    Parser().parseOne(ims=bytearray(msg), kvy=kvy, local=True)

    while palHab.pre not in delHby.kevers:
        yield tock

    proxyHab = delHby.makeHab(name="proxy", icount=1, isith='1', ncount=1, nsith='1',
                              wits=[wesHab.pre])
    assert proxyHab.pre == "EGZAaQojJNOisD7281bjtBIitqVZe_pcQicrCg67ydZk"

    delHab = delHby.makeHab(name="del", icount=1, isith='1', ncount=1, nsith='1',
                            wits=[wesHab.pre],
                            delpre=palHab.pre)
    assert delHab.pre == "EMpwOy9MNXUPMBBTSYr6_qsdPsloIVlZJx_LbdLi4fwQ"

    bts.delegation(pre=delHab.pre, proxy=proxyHab)
    palHab.rotate(data=[dict(i=delHab.pre, s="0", d=delHab.kever.serder.said)],
                  framed=True)
    witDoer.msgs.append(dict(pre=palHab.pre))
    while not witDoer.cues:
        yield tock
    witDoer.cues.popleft()

    # Get the value of the seal created when delegation is anchored
    couple = Seqner(sn=palHab.kever.sn).qb64b + palHab.kever.serder.saidb

    msg = next(wesHab.db.clonePreIter(pre=palHab.pre, fn=1, version=palHab.kever.serder.pvrsn))
    kvy = Kevery(db=delHby.db, local=True)
    Parser().parseOne(ims=bytearray(msg), kvy=kvy, local=True)

    # Wait for the anchor.  If we timeout before that happens, assertion in test will fail
    seqner = Seqner(sn=palHab.kever.sn)
    diger = Diger(qb64b=palHab.kever.serder.saidb)
    couple = seqner.qb64b + diger.qb64b

    while result := delHby.db.aess.get(keys=(delHab.kever.prefixer.qb64b, delHab.kever.serder.saidb)):
        rnumber, rdiger = result
        if rnumber.qb64b + rdiger.qb64b == couple:
            break
        yield tock


def test_delegation_request(mockHelpingNowUTC):
    # V1 /delegate/request embeds the event via specialExchange.
    with openHab(name="test", temp=True, salt=b'0123456789abcdef', version=Vrsn_1_0, kind=Kinds.json) as (hby, hab):

        delpre = "EArzbTSWjccrTdNRsFUUfwaJ2dpYxu9_5jI2PJ-TRri0"
        serder = delcept(keys=["DUEFuPeaDH2TySI-wX7CY_uW5FF41LRu3a59jxg1_pMs"], delpre=delpre,
                                  ndigs=["DLONLed3zFEWa0p21fvi1Jf5-x-EoyEPqFvOki3YhP1k"],
                                  version=Vrsn_1_0, kind=Kinds.json)
        evt = hab.endorse(serder=serder, framed=False, gvrsn=Vrsn_1_0)
        exn, atc = delegateRequestExn(hab=hab, delpre=delpre, evt=evt,
                                      version=Vrsn_1_0, kind=Kinds.json)

        assert atc == (b'-FABEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI30AAAAAAAAAAA'
                       b'AAAAAAAAAAAAEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3-AAB'
                       b'AACzeUyP6__0oDca-Oiv2iGXKghBw_8sI4ZHyyeMedvz0iZIIQYqJd2Zt7cD'
                       b'HRh7xBGWI85J_oOixLET3mFZUu0A')

        assert exn.ked["r"] == '/delegate/request'
        assert exn.saidb == b'EHPkcmdLGql9_1WD0wl0OalYk8PcF4HMMd7gGi-iqfSe'
        assert atc == (b'-FABEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI30AAAAAAAAAAA'
                       b'AAAAAAAAAAAAEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3-AAB'
                       b'AACzeUyP6__0oDca-Oiv2iGXKghBw_8sI4ZHyyeMedvz0iZIIQYqJd2Zt7cD'
                       b'HRh7xBGWI85J_oOixLET3mFZUu0A')
        data = exn.ked["a"]
        assert data["delpre"] == delpre
        embeds = exn.ked['e']
        assert embeds["evt"] == serder.ked


def test_delegation_request_handler(mockHelpingNowUTC):
    # V1 handler path reads the event from the `e` embeds.
    with openHab(name="test", temp=True, version=Vrsn_1_0, kind=Kinds.json) as (hby, hab):

        serder = delcept(keys=["DUEFuPeaDH2TySI-wX7CY_uW5FF41LRu3a59jxg1_pMs"], delpre=hab.pre,
                                  ndigs=["DLONLed3zFEWa0p21fvi1Jf5-x-EoyEPqFvOki3YhP1k"],
                                  version=Vrsn_1_0, kind=Kinds.json)

        evt = hab.endorse(serder=serder, framed=False, gvrsn=Vrsn_1_0)
        notifier = Notifier(hby=hby)
        handler = DelegateRequestHandler(hby=hby, notifier=notifier)
        exn, _ = delegateRequestExn(hab, hab.pre, evt=evt,
                                    version=Vrsn_1_0, kind=Kinds.json)

        handler.handle(serder=exn)

        assert len(notifier.getNotes()) == 1


@pytest.mark.parametrize("version", [None, Vrsn_2_0])
@pytest.mark.parametrize("childVersion", [Vrsn_1_0, Vrsn_2_0])
def test_delegation_request_v2(mockHelpingNowUTC, version, childVersion):
    # V2 (the default) binds the event SAID in `a` and nests the signed event.
    with openHab(name="test", temp=True, salt=b'0123456789abcdef', version=childVersion,
                 kind=Kinds.json) as (hby, hab):
        serder = delcept(keys=["DUEFuPeaDH2TySI-wX7CY_uW5FF41LRu3a59jxg1_pMs"], delpre=hab.pre,
                         ndigs=["DLONLed3zFEWa0p21fvi1Jf5-x-EoyEPqFvOki3YhP1k"],
                         version=childVersion, kind=Kinds.json)
        evt = hab.endorse(serder=serder, framed=False, gvrsn=childVersion)
        original = Parser(version=childVersion).parse(ims=bytearray(evt), processive=False)[0]

        kwa = dict(version=version) if version is not None else {}
        exn, atc = delegateRequestExn(hab=hab, delpre=hab.pre, evt=evt, aids=[hab.pre], **kwa)

        assert exn.pvrsn == Vrsn_2_0
        assert exn.gvrsn == Vrsn_2_0
        assert exn.ked["r"] == "/delegate/request"
        assert "e" not in exn.ked
        assert exn.ked["a"] == dict(delpre=hab.pre, evt=serder.said, aids=[hab.pre])

        parsed = Parser(version=Vrsn_2_0).parse(ims=bytearray(exn.raw + atc), processive=False)
        assert len(parsed) == 1
        assert len(parsed[0].nests) == 1
        child = parsed[0].nests[0]
        assert child.serder.raw == serder.raw
        assert [siger.qb64b for siger in child.tsgs[0][3]] == [
            siger.qb64b for siger in original.tsgs[0][3]]

        # Round trip through the Exchanger to the handler
        notifier = Notifier(hby=hby)
        exc = Exchanger(hby=hby, handlers=[DelegateRequestHandler(hby=hby, notifier=notifier)])
        Parser(exc=exc, version=Vrsn_2_0).parse(ims=bytearray(exn.raw + atc), local=True)

        notes = notifier.getNotes()
        assert len(notes) == 1
        attrs = notes[0].attrs
        assert attrs["r"] == "/delegate/request"
        assert attrs["delpre"] == hab.pre
        assert attrs["aids"] == [hab.pre]
        assert attrs["ked"] == serder.ked


def test_delegation_request_handler_v2_rejects_mismatched_nest(mockHelpingNowUTC):
    with openHab(name="test", temp=True, version=Vrsn_2_0, kind=Kinds.json) as (hby, hab):
        serder = delcept(keys=["DUEFuPeaDH2TySI-wX7CY_uW5FF41LRu3a59jxg1_pMs"], delpre=hab.pre,
                         ndigs=["DLONLed3zFEWa0p21fvi1Jf5-x-EoyEPqFvOki3YhP1k"],
                         version=Vrsn_2_0, kind=Kinds.json)
        evt = hab.endorse(serder=serder, framed=False, gvrsn=Vrsn_2_0)
        exn, atc = delegateRequestExn(hab=hab, delpre=hab.pre, evt=evt)
        notifier = Notifier(hby=hby)
        handler = DelegateRequestHandler(hby=hby, notifier=notifier)

        handler.handle(serder=exn)  # no nests
        other = SimpleNamespace(serder=SimpleNamespace(said="Eother", ked={}))
        handler.handle(serder=exn, nests=[other])  # wrong SAID
        assert len(notifier.getNotes()) == 0

        nest = SimpleNamespace(serder=serder)
        handler.handle(serder=exn, nests=[nest])
        assert len(notifier.getNotes()) == 1
