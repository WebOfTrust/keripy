# -*- encoding: utf-8 -*-
"""
tests.app.agenting module

"""
import time

import falcon
import pytest

from hio.base import doing, tyming
from hio.core import http
from hio.core.tcp import serving

from keri import kering, core
from keri.core import coring, parsing, serdering
from keri.core.coring import Seqner
from keri.help import nowIso8601
from keri.app import habbing, indirecting, agenting, directing
from keri.db import basing, dbing
from keri.vdr import eventing, viring


def test_http_messengers_read_state_after_client_service():
    expected = http.clienting.Response(
        version=(1, 1),
        status=204,
        reason=None,
        headers={},
        body=b"",
        data=None,
        request=None,
        errored=False,
        error=None,
    )

    # Test both types of messenger
    for klas in (agenting.HTTPMessenger, agenting.HTTPStreamMessenger):
        kwa = dict(
            hab=None,
            wit="witness",
            url="http://127.0.0.1:1",
        )
        if klas is agenting.HTTPStreamMessenger:
            kwa["msg"] = b"message"

        messenger = klas(**kwa)
        serviced = False

        def service():  # mock just to verify order of call to messenger
            nonlocal serviced
            if not serviced:
                messenger.client.responses.append(expected._asdict())  # mock HTTP success
                serviced = True

        messenger.client.service = service  # Inject mock into service
        doist = doing.Doist(tock=0.03125, limit=1.0, doers=[messenger])
        doist.enter()

        try:
            doist.recur()  # iterate doers normally exactly once

            assert serviced
            if isinstance(messenger, agenting.HTTPStreamMessenger):
                assert messenger.done  # stream messenger is done after one message
                assert messenger.rep == expected  # should be exactly one response
            else:
                assert list(messenger.sent) == [expected]  # should be exactly one response
        finally:
            doist.exit()


def test_stream_messenger_from_admits_tcp_payload():
    with habbing.openHab(name="tcp-stream-payload", temp=True) as (_, hab):
        msg = hab.makeOwnInception()
        messenger = agenting.streamMessengerFrom(
            hab=hab,
            pre=hab.pre,
            urls={kering.Schemes.tcp: "tcp://127.0.0.1:5631"},
            msg=msg,
        )

        assert list(messenger.msgs) == [bytearray(msg)]


@pytest.mark.parametrize("klas", [agenting.TCPMessenger,
                                  agenting.TCPStreamMessenger])
def test_tcp_messenger_accounts_for_real_delivery(klas):
    with habbing.openHby(name="sender", temp=True) as senderHby, \
            habbing.openHby(name="receiver", temp=True) as receiverHby:
        senderHab = senderHby.makeHab(name="sender")
        receiverHab = receiverHby.makeHab(name="receiver",
                                          transferable=False)

        server = serving.Server(host="127.0.0.1", port=0)
        assert server.reopen()
        server.eha = server.ha
        messenger = klas(hab=senderHab,
                         wit=receiverHab.pre,
                         url=f"tcp://127.0.0.1:{server.ha[1]}")
        msg = bytearray(senderHab.makeOwnEvent(sn=0))

        # Queuing work must make the messenger non-idle before scheduling starts.
        assert messenger.idle
        messenger.msgs.append(msg)
        assert not messenger.idle

        doist = doing.Doist(tock=0.01,
                            limit=1.0,
                            doers=[serving.ServerDoer(server=server),
                                   directing.Directant(hab=receiverHab,
                                                       server=server),
                                   messenger])
        doist.enter()
        try:
            deadline = doist.tyme + doist.limit

            # Advance until the message leaves the queue but is still being sent.
            while (not messenger.messageInProgress and
                   doist.tyme < deadline):
                doist.recur()
                time.sleep(doist.tock)

            assert messenger.messageInProgress
            assert not messenger.idle

            # Continue through local transmission and parsing by the receiver.
            while ((not messenger.idle or
                    senderHab.pre not in receiverHby.kevers) and
                   doist.tyme < deadline):
                doist.recur()
                time.sleep(doist.tock)

            assert senderHab.pre in receiverHby.kevers

            # Consuming the completion cue must not make completed work non-idle.
            assert messenger.sent.popleft() == msg
            assert messenger.idle
        finally:
            doist.exit()


def test_http_messenger_accounts_for_real_delivery():
    with habbing.openHby(name="http-sender", temp=True) as senderHby, \
            habbing.openHby(name="http-receiver", temp=True) as receiverHby:
        senderHab = senderHby.makeHab(name="sender")
        receiverHab = receiverHby.makeHab(name="receiver",
                                          transferable=False)
        endpoint = indirecting.HttpEnd(rxbs=receiverHab.psr.ims)
        app = falcon.App()
        app.add_route("/", endpoint)
        servant = serving.Server(host="127.0.0.1", port=0)
        server = http.Server(app=app, servant=servant)
        assert server.reopen()
        servant.eha = servant.ha

        messenger = agenting.HTTPMessenger(
            hab=senderHab,
            wit=receiverHab.pre,
            url=f"http://127.0.0.1:{servant.ha[1]}",
        )
        msg = bytearray(senderHab.makeOwnEvent(sn=0))

        # The queued inception keeps the messenger active until its response arrives.
        messenger.msgs.append(bytearray(msg))
        assert not messenger.idle

        doist = doing.Doist(tock=0.01,
                            limit=1.0,
                            doers=[http.ServerDoer(server=server), messenger])
        doist.enter()
        try:
            deadline = doist.tyme + doist.limit

            # Drive the real HTTP exchange until the pending response is accounted for.
            while (not messenger.idle and doist.tyme < deadline):
                doist.recur()
                time.sleep(doist.tock)

            # Verify transport success and application-layer delivery to the receiver.
            response = messenger.sent.popleft()
            assert response.status == 204
            receiverHab.psr.parse()
            assert senderHab.pre in receiverHby.kevers

            # Removing the response cue does not erase completed lifecycle state.
            assert messenger.idle
        finally:
            doist.exit()


def test_receiptor_tocks_are_generator_local():
    with habbing.openHby(name="receiptor-generator-tocks", temp=True) as hby:
        receiptor = agenting.Receiptor(hby=hby)
        seen = []

        def receipt(pre, sn=None, auths=None, tock=0.0):
            seen.append(("receipt", tock))
            yield tock

        def get(pre, sn=None, tock=0.0):
            seen.append(("get", tock))
            yield tock

        receiptor.receipt = receipt
        receiptor.get = get
        receiptor.msgs.append({"pre": "witness"})
        receiptor.gets.append({"pre": "query"})

        witness = receiptor.witDo(tymth=lambda: 0.0, tock=0.011)
        query = receiptor.gitDo(tymth=lambda: 0.0, tock=0.013)

        assert next(witness) == 0.011
        assert next(query) == 0.013
        assert next(witness) == 0.011
        assert next(query) == 0.013
        assert seen == [("receipt", 0.011), ("get", 0.013)]

        witness.close()
        query.close()


def test_witness_publisher_idle_tracks_queued_and_active_work(monkeypatch):
    with habbing.openHby(name="publisher-lifecycle", temp=True) as hby:
        wit = hby.makeHab(name="witness", transferable=False)
        hab = hby.makeHab(name="controller", transferable=True,
                          wits=[wit.pre])

        # Replace the HTTP/TCP transport so this test isolates the publisher's
        # child-Doer lifecycle management.
        class FakeMessenger(doing.Doer):
            def __init__(self, wit):
                super().__init__()
                self.wit = wit
                self.msgs = []

            @property
            def idle(self):
                return not self.msgs

        messenger = FakeMessenger(wit.pre)
        monkeypatch.setattr(agenting, "messenger",
                            lambda hab, wit: messenger)

        publisher = agenting.WitnessPublisher(hby=hby)
        evt = dict(pre=hab.pre, said=hab.pre,
                   msg=hab.makeOwnInception())
        publisher.msgs.append(evt)

        # The queued event is pending work before a messenger is scheduled.
        assert not publisher.idle

        doist = doing.Doist(tock=0.03125, limit=1.0,
                            doers=[publisher])
        doist.enter()
        try:
            # The first recurrence transfers the event to an active child.
            doist.recur()
            assert messenger in publisher.witers
            assert not publisher.idle

            # Simulate transport drain so the next recurrence removes the child.
            messenger.msgs.clear()
            doist.recur()

            assert publisher.idle
            assert list(publisher.cues) == [evt]
            assert messenger not in publisher.doers

            # Completion cues are consumable output, not lifecycle state.
            publisher.cues.popleft()
            assert publisher.idle
        finally:
            doist.exit()


def test_receiptor_catchup_sends_full_kel(seeder):
    """Receiptor.catchup must replay the whole KEL to a new witness: every event, not
    only the inception, and for a delegated AID the delegator's KEL first, which the
    witness needs to accept the delegated inception."""
    with habbing.openHby(name="wan", salt=core.Salter(raw=b'wann-the-witness').qb64) as wanHby, \
            habbing.openHby(name="tor", salt=core.Salter(raw=b'0123456789ghijkl').qb64) as torHby, \
            habbing.openHby(name="pal", salt=core.Salter(raw=b'0123456789abcdef').qb64) as palHby:
        # pal is delegated by tor, so pal must know tor's KEL before it incepts
        torHab = torHby.makeHab(name="tor", transferable=True)
        parsing.Parser().parse(ims=bytearray(torHab.replay()), kvy=palHby.kvy)
        palHab = palHby.makeHab(name="pal", transferable=True, delpre=torHab.pre)

        # tor approves pal's inception by anchoring it, and pal receives the anchor
        torHab.interact(data=[dict(i=palHab.pre, s="0", d=palHab.pre)])
        parsing.Parser().parse(ims=bytearray(torHab.makeOwnEvent(sn=1)), kvy=palHby.kvy)

        # pal stores the anchor's location with its inception, as its Anchorer does,
        # so the inception is replayed with it attached
        anchor = coring.Seqner(sn=1).qb64b + torHab.kever.serder.saidb
        palHby.db.setAes(dbing.dgKey(palHab.pre, palHab.pre), anchor)

        # Events after inception: without consuming each response, catchup stops
        # waiting after the first one and the later events are never sent.
        palHab.interact()
        palHab.interact()
        expected = palHab.kever.serder
        assert expected.sn == 2

        # wan has never seen tor or pal
        witnessDoers = indirecting.setupWitness(alias="wan", hby=wanHby, tcpPort=5632, httpPort=5642)
        wanHab = wanHby.habByName(name="wan")
        seeder.seedWitEnds(palHby.db, witHabs=[wanHab], protocols=[kering.Schemes.http])

        receiptor = agenting.Receiptor(hby=palHby)
        caughtUp = False

        def catchupDo(tymth, tock=0.0, **kwa):
            nonlocal caughtUp
            yield from receiptor.catchup(palHab.pre, wanHab.pre)
            caughtUp = True
            return True

        def witnessHasPalKel():
            kever = wanHby.kevers.get(palHab.pre)
            return kever is not None and kever.sn == expected.sn

        doist = doing.Doist(limit=5.0, tock=0.03125,
                            doers=witnessDoers + [receiptor, doing.doify(catchupDo)])
        try:
            doist.enter()
            tymer = tyming.Tymer(tymth=doist.tymen(), duration=doist.limit)
            # Run until catchup has finished and wan holds pal's whole KEL, or time runs out
            while not (caughtUp and witnessHasPalKel()) and not tymer.expired:
                doist.recur()
                time.sleep(doist.tock)
        finally:
            doist.exit()

        assert caughtUp

        # wan got tor's KEL through the approving event...
        assert torHab.pre in wanHby.kevers
        assert wanHby.kevers[torHab.pre].sn == 1

        # ...so it could accept pal's whole KEL
        assert palHab.pre in wanHby.kevers
        actual = wanHby.kevers[palHab.pre].serder
        assert actual.sn == expected.sn
        assert actual.said == expected.said


def test_witness_receiptor_force_sends_delegation_chain(seeder):
    """A forced resubmit must send the delegator's KEL even when every receipt is in.
    A witness can receipt a delegated event without that KEL, and then cannot serve
    the AID, so a complete set of receipts does not show that the witness has it."""
    with habbing.openHby(name="wan", salt=core.Salter(raw=b'wann-the-witness').qb64) as wanHby, \
            habbing.openHby(name="tor", salt=core.Salter(raw=b'0123456789ghijkl').qb64) as torHby, \
            habbing.openHby(name="pal", salt=core.Salter(raw=b'0123456789abcdef').qb64) as palHby:
        witnessDoers = indirecting.setupWitness(alias="wan", hby=wanHby, tcpPort=5632, httpPort=5642)
        wanHab = wanHby.habByName(name="wan")
        seeder.seedWitEnds(palHby.db, witHabs=[wanHab], protocols=[kering.Schemes.http])

        # pal is delegated by tor and witnessed by wan
        torHab = torHby.makeHab(name="tor", transferable=True)
        parsing.Parser().parse(ims=bytearray(torHab.replay()), kvy=palHby.kvy)
        palHab = palHby.makeHab(name="pal", transferable=True, wits=[wanHab.pre], toad=1,
                                delpre=torHab.pre)

        # tor approves pal's inception by anchoring it, and pal receives the anchor
        torHab.interact(data=[dict(i=palHab.pre, s="0", d=palHab.pre)])
        parsing.Parser().parse(ims=bytearray(torHab.makeOwnEvent(sn=1)), kvy=palHby.kvy)

        # wan receipts pal's inception directly, the way a witness gets it from its
        # controller, without ever being sent tor's KEL
        parsing.Parser().parse(ims=bytearray(palHab.makeOwnEvent(sn=0)), kvy=wanHab.kvy, local=True)
        receipt = wanHab.receipt(palHab.kever.serder)
        palHab.psr.parseOne(ims=bytearray(receipt))

        # pal has every receipt, but wan still lacks tor's KEL
        assert len(palHby.db.getWigs(dbing.dgKey(palHab.pre, palHab.pre))) == 1
        assert torHab.pre not in wanHby.kevers

        # Force a resubmit of pal's inception
        receiptor = agenting.WitnessReceiptor(hby=palHby, force=True)
        receiptor.msgs.append(dict(pre=palHab.pre, sn=0))

        def resubmitted():
            return len(receiptor.cues) > 0

        def witnessHasTorKel():
            return torHab.pre in wanHby.kevers

        doist = doing.Doist(limit=5.0, tock=0.03125, doers=witnessDoers + [receiptor])
        try:
            doist.enter()
            tymer = tyming.Tymer(tymth=doist.tymen(), duration=doist.limit)
            # Run until the resubmit has finished and wan holds tor's KEL, or time runs out
            while not (resubmitted() and witnessHasTorKel()) and not tymer.expired:
                doist.recur()
                time.sleep(doist.tock)
        finally:
            doist.exit()

        # The resubmit completed, and wan now has tor's KEL through the approving event
        assert resubmitted()
        assert witnessHasTorKel()
        assert wanHby.kevers[torHab.pre].sn == 1


def test_witness_receiptor(seeder):
    with habbing.openHby(name="wan", salt=core.Salter(raw=b'wann-the-witness').qb64) as wanHby, \
            habbing.openHby(name="wil", salt=core.Salter(raw=b'will-the-witness').qb64) as wilHby, \
            habbing.openHby(name="wes", salt=core.Salter(raw=b'wess-the-witness').qb64) as wesHby, \
            habbing.openHby(name="pal", salt=core.Salter(raw=b'0123456789abcdef').qb64) as palHby:

        wanDoers = indirecting.setupWitness(alias="wan", hby=wanHby, tcpPort=5632, httpPort=5642)
        wilDoers = indirecting.setupWitness(alias="wil", hby=wilHby, tcpPort=5633, httpPort=5643)
        wesDoers = indirecting.setupWitness(alias="wes", hby=wesHby, tcpPort=5634, httpPort=5644)

        wanHab = wanHby.habByName(name="wan")
        wilHab = wilHby.habByName(name="wil")
        wesHab = wesHby.habByName(name="wes")
        seeder.seedWitEnds(palHby.db, witHabs=[wanHab, wilHab, wesHab], protocols=[kering.Schemes.tcp])

        rctDoer = ReceiptDoer(hby=palHby, wanHab=wanHab, wilHab=wilHab, wesHab=wesHab)

        limit = 5.0
        tock = 0.03125
        doers = wanDoers + wilDoers + wesDoers + [rctDoer]
        doist = doing.Doist(limit=limit, tock=tock, doers=doers)
        doist.enter()
        tymer = tyming.Tymer(tymth=doist.tymen(), duration=doist.limit)

        while not (rctDoer.done or tymer.expired):
            doist.recur()
            time.sleep(doist.tock)

        doist.exit()

        assert rctDoer.done is True


class ReceiptDoer(doing.DoDoer):
    """ Test scenario of witness receipts. """

    def __init__(self, hby, wanHab, wilHab, wesHab):
        self.hby = hby
        self.wanHab = wanHab
        self.wilHab = wilHab
        self.wesHab = wesHab

        super(ReceiptDoer, self).__init__(doers=[doing.doify(self.testDo)])

    def testDo(self, tymth, tock=0.0, **kwa):
        """ Execute a series of kli commands for this test scenario """
        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        palHab = self.hby.makeHab(name="pal", wits=[self.wanHab.pre, self.wilHab.pre], transferable=True)

        witDoer = agenting.WitnessReceiptor(hby=self.hby)
        witDoer.msgs.append(dict(pre=palHab.pre))
        self.extend([witDoer])

        kev = palHab.kever
        ser = kev.serder
        dgkey = dbing.dgKey(ser.preb, ser.saidb)

        while True:
            wilWigs = self.wilHab.db.getWigs(dgkey)
            wanWigs = self.wanHab.db.getWigs(dgkey)
            if len(wilWigs) == 2 and len(wanWigs) == 2:
                break
            yield self.tock

        # Controller should send endpoints between witnesses.  Check for Endpoints for each other:
        keys = (self.wanHab.pre, kering.Schemes.tcp)
        said = self.wilHab.db.lans.get(keys=keys)
        assert said is not None
        keys = (self.wilHab.pre, kering.Schemes.tcp)
        said = self.wanHab.db.lans.get(keys=keys)
        assert said is not None

        palHab.rotate(adds=[self.wesHab.pre])

        witDoer.msgs.append(dict(pre=palHab.pre, sn=1))

        kev = palHab.kever
        ser = kev.serder
        dgkey = dbing.dgKey(ser.preb, ser.saidb)

        while True:
            wilWigs = self.wilHab.db.getWigs(dgkey)
            wanWigs = self.wanHab.db.getWigs(dgkey)
            wesWigs = self.wesHab.db.getWigs(dgkey)
            if len(wilWigs) == 3 and len(wanWigs) == 3 and len(wesWigs) == 3:
                break
            yield self.tock

        self.remove([witDoer])
        return True


def test_witness_sender(seeder):
    with habbing.openHby(name="wan", salt=core.Salter(raw=b'wann-the-witness').qb64) as wanHby, \
            habbing.openHby(name="wil", salt=core.Salter(raw=b'will-the-witness').qb64) as wilHby, \
            habbing.openHby(name="wes", salt=core.Salter(raw=b'wess-the-witness').qb64) as wesHby, \
            habbing.openHby(name="pal", salt=core.Salter(raw=b'0123456789abcdef').qb64) as palHby:

        # looks like bad magic value in seeder is causing this to fail
        pdoer = PublishDoer(wanHby, wilHby, wesHby, palHby, seeder)
        directing.runController(doers=[pdoer], expire=10.0)
        assert pdoer.done is True


class PublishDoer(doing.DoDoer):

    def __init__(self, wanHby, wilHby, wesHby, palHby, seeder):
        wanDoers = indirecting.setupWitness(alias="wan", hby=wanHby, tcpPort=5632, httpPort=5642)
        wilDoers = indirecting.setupWitness(alias="wil", hby=wilHby, tcpPort=5633, httpPort=5643)
        wesDoers = indirecting.setupWitness(alias="wes", hby=wesHby, tcpPort=5634, httpPort=5644)
        # Pull the regers out of the Doers so the regers are reused and do not trigger an LMDB error on reuse
        self.regers = dict(
            wan=next(doer.baser for doer in wanDoers if isinstance(doer, basing.BaserDoer)),
            wil=next(doer.baser for doer in wilDoers if isinstance(doer, basing.BaserDoer)),
            wes=next(doer.baser for doer in wesDoers if isinstance(doer, basing.BaserDoer)),
        )

        wanHab = wanHby.habByName(name="wan")
        wilHab = wilHby.habByName(name="wil")
        wesHab = wesHby.habByName(name="wes")
        seeder.seedWitEnds(palHby.db, witHabs=[wanHab, wilHab, wesHab], protocols=[kering.Schemes.tcp])

        self.palHab = palHby.makeHab(name="pal", wits=[wanHab.pre, wilHab.pre, wesHab.pre], transferable=True)

        self.witDoer = agenting.WitnessPublisher(hby=palHby)
        doers = wanDoers + wilDoers + wesDoers + [self.witDoer]
        self.toRemove = list(doers)
        doers.extend([doing.doify(self.testDo)])

        super(PublishDoer, self).__init__(doers=doers)

    def testDo(self, tymth, tock=0.0, **kwa):
        """ Run the test and exit and remove all child doers when done """
        self.wind(tymth)
        self.tock = tock
        yield self.tock

        regser = eventing.incept(pre=self.palHab.pre, baks=[], code=coring.MtrDex.Blake3_256)
        serder = eventing.issue(vcdig=regser.pre,
                                regk="EbA1o_bItVC9i6YB3hr2C3I_Gtqvz02vCmavJNoBA3Jg")
        msg = bytearray(serder.raw)
        msg.extend(core.Counter(core.Codens.SealSourceCouples, count=1,
                                gvrsn=kering.Vrsn_1_0).qb64b)
        msg.extend(Seqner(sn=self.palHab.kever.sn).qb64b)
        msg.extend(self.palHab.kever.serder.saidb)

        self.witDoer.msgs.append(dict(pre=self.palHab.pre, msg=msg))

        while not self.witDoer.cues:
            yield self.tock

        cue = self.witDoer.cues.popleft()
        assert cue["pre"] == self.palHab.pre
        assert cue["msg"] == msg

        for name in ["wes", "wil", "wan"]:
            reger = self.regers[name]
            while True:
                raw = reger.getTvt(dbing.dgKey(serder.preb, serder.saidb))
                if raw:
                    found = serdering.SerderKERI(raw=bytes(raw))
                    if found and serder.pre == found.pre:
                        break
                yield self.tock

        self.remove(self.toRemove)
        return True


def test_witness_inquisitor(mockHelpingNowUTC, seeder):
    with habbing.openHby(name="wan", salt=core.Salter(raw=b'wann-the-witness').qb64) as wanHby, \
            habbing.openHby(name="wil", salt=core.Salter(raw=b'will-the-witness').qb64) as wilHby, \
            habbing.openHby(name="wes", salt=core.Salter(raw=b'wess-the-witness').qb64) as wesHby, \
            habbing.openHby(name="pal", salt=core.Salter(raw=b'0123456789abcdef').qb64) as palHby, \
            habbing.openHby(name="qin", salt=core.Salter(raw=b'abcdef0123456789').qb64) as qinHby:
        wanDoers = indirecting.setupWitness(alias="wan", hby=wanHby, tcpPort=5632, httpPort=5642)
        wilDoers = indirecting.setupWitness(alias="wil", hby=wilHby, tcpPort=5633, httpPort=5643)
        wesDoers = indirecting.setupWitness(alias="wes", hby=wesHby, tcpPort=5634, httpPort=5644)

        wanHab = wanHby.habByName(name="wan")
        wilHab = wilHby.habByName(name="wil")
        wesHab = wesHby.habByName(name="wes")
        seeder.seedWitEnds(palHby.db, witHabs=[wanHab, wilHab, wesHab], protocols=[kering.Schemes.tcp])
        seeder.seedWitEnds(qinHby.db, witHabs=[wanHab, wilHab, wesHab], protocols=[kering.Schemes.tcp])

        palHab = palHby.makeHab(name="pal", wits=[wanHab.pre, wilHab.pre, wesHab.pre], transferable=True)
        qinHab = qinHby.makeHab(name="qin", wits=[wanHab.pre, wilHab.pre, wesHab.pre], transferable=True)

        palWitDoer = agenting.WitnessReceiptor(hby=palHby)
        palWitDoer.msgs.append(dict(pre=palHab.pre))
        qinWitDoer = agenting.WitnessReceiptor(hby=qinHby)
        qinWitDoer.msgs.append(dict(pre=qinHab.pre))

        qinWitq = agenting.WitnessInquisitor(hby=qinHby)
        # query up a few to make sure it still works
        stamp = nowIso8601()  # need same time stamp or not duplicate
        qinWitq.query(src=qinHab.pre, pre=palHab.pre, stamp=stamp, wits=palHab.kever.wits)
        qinWitq.query(src=qinHab.pre, pre=palHab.pre, stamp=stamp, wits=palHab.kever.wits)
        qinWitq.query(src=qinHab.pre, pre=palHab.pre, stamp=stamp, wits=palHab.kever.wits)
        palWitq = agenting.WitnessInquisitor(hby=palHby)
        palWitq.query(src=palHab.pre, pre=qinHab.pre, stamp=stamp, wits=qinHab.kever.wits)

        limit = 5.0
        tock = 0.03125
        doist = doing.Doist(limit=limit, tock=tock)
        doers = wanDoers + wilDoers + wesDoers + [palWitDoer, qinWitDoer]
        doist.do(doers=doers)

        for hab in [palHab, qinHab]:
            kev = hab.kever
            ser = kev.serder
            dgkey = dbing.dgKey(ser.preb, ser.saidb)

            wigs = wanHab.db.getWigs(dgkey)
            assert len(wigs) == 3
            wigs = wilHab.db.getWigs(dgkey)
            assert len(wigs) == 3
            wigs = wesHab.db.getWigs(dgkey)
            assert len(wigs) == 3

        doist = doing.Doist(limit=limit, tock=tock)
        doers = wanDoers + wilDoers + wesDoers + [qinWitq, palWitq]
        doist.do(doers=doers)

        assert palHab.pre in qinHab.kevers
        assert qinHab.pre in palHab.kevers
