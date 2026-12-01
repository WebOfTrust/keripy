# -*- encoding: utf-8 -*-
"""
tests.app.test_multisig module

"""

import datetime
from collections import deque
from urllib.parse import urlparse

import falcon
from falcon import testing
from hio.base import doing
from hio.core import http

from keri.kering import Vrsn_1_0, Vrsn_2_0, Roles, Schemes, Version, Kinds
from keri.app import (Notifier, Oobiery, Authenticator,
                      Result, openHab, openHby,
                      oobiRequestExn)
from keri.end import OOBI_RE, DOOBI_RE, OOBI_AID_HEADER
from keri.app.oobiing import (loadHandlers as loadOobiingHandlers,
                              loadEnds as loadOobiingEnds)

from keri.core import (SerderKERI, Kevery, Parser,
                       Salter, Router, Revery)

from keri.end.ending import loadEnds as loadEndingEnds
from keri.help import helping
from keri.peer import Exchanger
from keri.recording import OobiRecord

V2 = Vrsn_2_0



def test_oobi_share_v1(mockHelpingNowUTC):
    oobi = "http://127.0.0.1:5642/oobi/Egw3N07Ajdkjvv4LB2Mhx2qxl6TOCFdWNJU6cYR_ImFg/witness" \
           "/BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo?name=Phil"
    with openHab(name="test", temp=True, salt=b'0123456789abcdef', version=Vrsn_1_0, kind=Kinds.json) as (hby, hab):
        exc = Exchanger(hby=hby, handlers=[])
        notifier = Notifier(hby=hby)

        loadOobiingHandlers(hby=hby, exc=exc, notifier=notifier)

        assert "/oobis" in exc.routes
        handler = exc.routes["/oobis"]

        exn, _ = oobiRequestExn(hab, hab.pre, oobi, version=Vrsn_1_0, gvrsn=Vrsn_1_0)

        handler.handle(serder=exn)

        obr = hby.db.oobis.get(keys=(oobi,))
        assert obr is not None

        assert len(notifier.signaler.signals) == 1
        signal = notifier.signaler.signals.popleft()
        assert signal.pad['r'] == '/notification'
        rid = signal.attrs['note']['i']

        note, _ = notifier.noter.get(rid)
        assert note.attrs == {'oobi': 'http://127.0.0.1:5642/oobi/Egw3N07Ajdkjvv4LB2Mhx2qxl6TOCFdWNJU6cYR_ImFg/witness/'
                                      'BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo?name=Phil',
                              'oobialias': 'Phil',
                              'r': '/oobi',
                              'src': 'EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3'}

        exn, atc = oobiRequestExn(hab=hab, dest="EO2kxXW0jifQmuPevqg6Zpi3vE-WYoj65i_XhpruWtOg",
                                          oobi="http://127.0.0.1/oobi",
                                          version=Vrsn_1_0,
                                          gvrsn=Vrsn_1_0)
        assert exn.ked == {'a': {'dest': 'EO2kxXW0jifQmuPevqg6Zpi3vE-WYoj65i_XhpruWtOg',
                                 'oobi': 'http://127.0.0.1/oobi'},
                           'd': 'EII7EvdWFqv0jkjRv10t01zAUcRYbjVhZ_yo3VPZEbpS',
                           'dt': '2021-01-01T00:00:00.000000+00:00',
                           'e': {},
                           'i': 'EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3',
                           'p': '',
                           'q': {},
                           'r': '/oobis',
                           'rp': '',
                           't': 'exn',
                           'v': 'KERI10JSON000136_'}
        assert atc == (b'-FABEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI30AAAAAAAAAAA'
                       b'AAAAAAAAAAAAEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3-AAB'
                       b'AABdw3eSw_7BW2o3z1ufxxs1CPgX1TgtJzn-MxvMjLYTidUd8KSxNKbPU9M3'
                       b'A4orYJDMGMIzhabHJmKA4ZIGbcgK')

def test_oobi_share_v2(mockHelpingNowUTC):
    oobi = "http://127.0.0.1:5642/oobi/Egw3N07Ajdkjvv4LB2Mhx2qxl6TOCFdWNJU6cYR_ImFg/witness" \
           "/BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo?name=Phil"

    with openHab(name="test", temp=True, salt=b'0123456789abcdef', version=Vrsn_1_0, kind=Kinds.json) as (hby, hab):
        exc = Exchanger(hby=hby, handlers=[])
        notifier = Notifier(hby=hby)

        loadOobiingHandlers(hby=hby, exc=exc, notifier=notifier)

        assert "/oobis" in exc.routes
        handler = exc.routes["/oobis"]

        exn, _ = oobiRequestExn(hab, hab.pre, oobi, version=V2, gvrsn=V2)

        handler.handle(serder=exn)

        obr = hby.db.oobis.get(keys=(oobi,))
        assert obr is not None

        assert len(notifier.signaler.signals) == 1
        signal = notifier.signaler.signals.popleft()
        assert signal.pad['r'] == '/notification'
        rid = signal.attrs['note']['i']

        note, _ = notifier.noter.get(rid)
        assert note.attrs == {'oobi': 'http://127.0.0.1:5642/oobi/Egw3N07Ajdkjvv4LB2Mhx2qxl6TOCFdWNJU6cYR_ImFg/witness/'
                                      'BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo?name=Phil',
                              'oobialias': 'Phil',
                              'r': '/oobi',
                              'src': 'EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3'}

        exn, atc = oobiRequestExn(hab=hab, dest="EO2kxXW0jifQmuPevqg6Zpi3vE-WYoj65i_XhpruWtOg",
                                          oobi="http://127.0.0.1/oobi",
                                          version=V2,
                                          gvrsn=V2)
        assert exn.ked == \
        {
            'v': 'KERICAACAACESRAAEA.',
            't': 'exn',
            'd': 'EJBJ3kmqXkcjr5BC_gKjXKG1GBhdutwa2RZLK_YX1z7p',
            'i': 'EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3',
            'ri': '',
            'x': '',
            'p': '',
            'dt': '2021-01-01T00:00:00.000000+00:00',
            'r': '/oobis',
            'q': {},
            'a': {'dest': 'EO2kxXW0jifQmuPevqg6Zpi3vE-WYoj65i_XhpruWtOg',
                  'oobi': 'http://127.0.0.1/oobi'}
        }
        assert atc == (b'-XAuEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3MAAAEIaGMMWJFPmt'
          b'XznY1IIiKDIrg-vIyge6mBl2QV8dDjI3-KAWAADFS4WFNRm4dR4xm-dpmAn617mwHEbyof199'
          b'bPsKX1uF_zANa_6QBnjDl6L6k_VcMBPzNGDIGBU6N8xLbkYZNsH')


def test_oobiery(unused_tcp_port_factory):
    with openHby(name="oobi", version=Vrsn_1_0) as hby:
        locPort = unused_tcp_port_factory()
        oobiPort = unused_tcp_port_factory()
        hab = hby.makeHab(name="oobi", version=Vrsn_1_0, kind=Kinds.json)
        msgs = bytearray()
        msgs.extend(hab.makeEndRole(eid=hab.pre,
                                    role=Roles.controller,
                                    stamp=helping.nowIso8601(), version=Vrsn_1_0,
                                    kind=Kinds.json, gvrsn=Vrsn_1_0))

        msgs.extend(hab.makeLocScheme(url=f'http://127.0.0.1:{locPort}',
                                      scheme=Schemes.http,
                                      stamp=helping.nowIso8601(), version=Vrsn_1_0,
                                      kind=Kinds.json, gvrsn=Vrsn_1_0))
        hab.psr.parse(ims=msgs)

        oobiery = Oobiery(hby=hby)

        # Insert some that will fail
        url = f'http://127.0.0.1:{oobiPort}/oobi/EADqo6tHmYTuQ3Lope4mZF_4hBoGJl93cBHRekr_iD_A/witness' \
              f'/BAyRFMideczFZoapylLIyCjSdhtqVb31wZkRKvPfNqkw?name=jim'
        obr = OobiRecord(date=helping.nowIso8601())
        hby.db.oobis.pin(keys=(url,), val=obr)
        url = f'http://127.0.0.1:{oobiPort}/oobi/EBRzmSCFmG2a5U2OqZF-yUobeSYkW-a3FsN82eZXMxY0'
        obr = OobiRecord(date=helping.nowIso8601())
        hby.db.oobis.pin(keys=(url,), val=obr)
        url = f'http://127.0.0.1:{oobiPort}/oobi?name=Blind'
        obr = OobiRecord(date=helping.nowIso8601())
        hby.db.oobis.pin(keys=(url,), val=obr)

        # Configure the MOOBI rpy URL and the controller URL
        curl = f'http://127.0.0.1:{oobiPort}/oobi/{hab.pre}/controller'
        murl = f'http://127.0.0.1:{oobiPort}/.well-known/keri/oobi/{hab.pre}?name=Root'
        obr = OobiRecord(date=helping.nowIso8601())
        hby.db.oobis.pin(keys=(murl,), val=obr)

        app = falcon.App()  # falcon.App instances are callable WSGI apps
        loadEndingEnds(app, hby=hby)
        moobi = MOOBIEnd(hab=hab, url=curl)
        app.add_route(f"/.well-known/keri/oobi/{hab.pre}", moobi)

        server = http.Server(port=oobiPort, app=app)
        httpServerDoer = http.ServerDoer(server=server)

        limit = 2.0
        tock = 0.03125
        doers = oobiery.doers + [httpServerDoer]
        doist = doing.Doist(limit=limit, tock=tock)
        doist.do(doers=doers)

        assert doist.limit == limit

        obr = hby.db.roobi.get(keys=(curl,))
        assert obr is not None
        assert obr.state == Result.resolved
        obr = hby.db.roobi.get(keys=(murl,))
        assert obr is not None
        assert obr.state == Result.resolved

        doist.exit()

    """Done Test"""


def test_oobiery_parser_version_uses_explicit_or_habery_default():
    with openHby(name="oobi-default") as hby:
        oobiery = Oobiery(hby=hby)
        assert oobiery.version == Version
        assert oobiery.parser.version == Version

    with openHby(name="oobi-hby-v1", version=Vrsn_1_0) as hby:
        oobiery = Oobiery(hby=hby)
        assert oobiery.version == Vrsn_1_0
        assert oobiery.parser.version == Vrsn_1_0

    with openHby(name="oobi-v1") as hby:
        oobiery = Oobiery(hby=hby, version=Vrsn_1_0)
        assert oobiery.version == Vrsn_1_0
        assert oobiery.parser.version == Vrsn_1_0


def test_loaded_v1_endpoint_replies_use_stored_reply_framing():
    with openHby(name="oobi-src", version=Vrsn_1_0) as src, \
            openHby(name="oobi-dst", version=Vrsn_1_0) as dst, \
            openHby(name="oobi-dst-v2", version=Vrsn_2_0) as dst2:
        hab = src.makeHab(name="wit", isith="1", icount=1,
                          transferable=False, version=Vrsn_1_0, kind=Kinds.json)
        msgs = bytearray()
        msgs.extend(hab.makeEndRole(eid=hab.pre,
                                    role=Roles.controller,
                                    stamp=helping.nowIso8601(),
                                    version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0))
        msgs.extend(hab.makeLocScheme(url="http://127.0.0.1:5555",
                                      scheme=Schemes.http,
                                      stamp=helping.nowIso8601(),
                                      version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0))
        hab.psr.parse(ims=msgs)

        oobi = bytearray()
        oobi.extend(hab.replay(version=Vrsn_1_0))
        oobi.extend(hab.loadEndRole(cid=hab.pre,
                                    eid=hab.pre,
                                    role=Roles.controller,
                                    gvrsn=Vrsn_1_0))
        oobi.extend(hab.loadLocScheme(eid=hab.pre,
                                      scheme=Schemes.http,
                                      gvrsn=Vrsn_1_0))

        dst.psr.parse(ims=oobi)

        locer = dst.db.locs.get(keys=(hab.pre, Schemes.http))
        assert locer is not None
        assert locer.url == "http://127.0.0.1:5555"

        oobi = hab.replyToOobi(aid=hab.pre,
                               role=Roles.controller,
                               eids=[hab.pre],
                               pvrsn=Vrsn_2_0,
                               kind=Kinds.json,
                               gvrsn=Vrsn_2_0)
        dst2.psr.parse(ims=oobi)

        assert not oobi
        locer = dst2.db.locs.get(keys=(hab.pre, Schemes.http))
        assert locer is not None
        assert locer.url == "http://127.0.0.1:5555"


def test_v2_reply_to_oobi_replay_without_explicit_gvrsn():
    """replyToOobi with omitted gvrsn keeps library default (``Version``) attachments."""
    v2kwa = dict(kind=Kinds.cesr)
    with openHby(name="oobi-src-v2-replay") as src, \
            openHby(name="oobi-dst-v2-replay") as dst:
        hab = src.makeHab(name="wit", isith="1", icount=1,
                          transferable=False, kind=Kinds.cesr)
        msgs = bytearray()
        msgs.extend(hab.makeEndRole(eid=hab.pre,
                                    role=Roles.controller,
                                    stamp=helping.nowIso8601(),
                                    **v2kwa))
        msgs.extend(hab.makeLocScheme(url="http://127.0.0.1:5555",
                                      scheme=Schemes.http,
                                      stamp=helping.nowIso8601(),
                                      **v2kwa))
        hab.psr.parse(ims=msgs)

        oobi = hab.replyToOobi(aid=hab.pre,
                               role=Roles.controller,
                               eids=[hab.pre])
        assert oobi

        rtr = Router()
        rvy = Revery(db=dst.db, rtr=rtr)
        kvy = Kevery(db=dst.db, lax=False, local=False, rvy=rvy)
        kvy.registerReplyRoutes(router=rtr)
        Parser(kvy=kvy, rvy=rvy).parse(ims=bytearray(oobi))

        assert hab.pre in kvy.kevers
        ender = dst.db.ends.get(keys=(hab.pre, Roles.controller, hab.pre))
        assert ender is not None
        assert ender.allowed is True
        locer = dst.db.locs.get(keys=(hab.pre, Schemes.http))
        assert locer is not None
        assert locer.url == "http://127.0.0.1:5555"


def test_v1_kel_replay_defaults_to_v2_attachments():
    """v1 key-event bodies keep pvrsn; omitted gvrsn uses ``Version`` attachment framing."""
    with openHby(name="v1-kel-v2-atc", version=Vrsn_1_0) as hby:
        hab = hby.makeHab(name="probe", version=Vrsn_1_0, kind=Kinds.json)
        msg = hab.replay()
        serder = SerderKERI(raw=msg)
        assert serder.pvrsn == Vrsn_1_0
        assert serder.ked["v"].startswith("KERI10")

        atc = bytes(msg[serder.size:])
        assert atc.startswith(b"-CAi-KAW")  # Version AttachmentGroup + ControllerIdxSigs
        assert not atc.startswith(b"-VAi-AAB")  # not Vrsn_1_0 AttachmentGroup + ControllerIdxSigs

        oobi = hab.replyToOobi(aid=hab.pre, role=Roles.controller, eids=[hab.pre])
        assert oobi
        oserder = SerderKERI(raw=oobi)
        assert oserder.pvrsn == Vrsn_1_0
        oatc = bytes(oobi[oserder.size:])
        assert oatc.startswith(b"-CAi-KAW")

        rtr = Router()
        rvy = Revery(db=hby.db, rtr=rtr)
        kvy = Kevery(db=hby.db, lax=False, local=False, rvy=rvy)
        kvy.registerReplyRoutes(router=rtr)
        # Version parser accepts v1 bodies with Version-framed attachments
        Parser(version=Vrsn_2_0, kvy=kvy, rvy=rvy).parse(ims=bytearray(msg))


def test_loaded_v2_oobi_endpoint_replies_bypass_kram(mockHelpingNowUTC):
    config = {
        "kram": {
            "enabled": True,
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        }
    }

    with openHby(name="oobi-src-v2") as src, \
            openHby(name="oobi-dst-v2") as dst:
        hab = src.makeHab(name="wit", isith="1", icount=1,
                          transferable=False, kind=Kinds.cesr)
        msgs = bytearray()
        msgs.extend(hab.makeEndRole(eid=hab.pre,
                                    role=Roles.controller,
                                    stamp=helping.nowIso8601(),
                                    kind=Kinds.cesr))
        msgs.extend(hab.makeLocScheme(url="http://127.0.0.1:5555",
                                      scheme=Schemes.http,
                                      stamp=helping.nowIso8601(),
                                      kind=Kinds.cesr))
        hab.psr.parse(ims=msgs)

        dst.cf.put(config)
        rtr = Router()
        rvy = Revery(db=dst.db, rtr=rtr)
        kvy = Kevery(db=dst.db, cf=dst.cf, enableKram=True,
                     lax=False, local=False, rvy=rvy)
        kvy.registerReplyRoutes(router=rtr)
        prs = Parser(framed=True, kvy=kvy, rvy=rvy)

        # Assert Kramer is enabled
        assert kvy.kramer is not None
        assert kvy.kramer.enabled is True

        # Create record calls and seen lists to track functions
        calls = []
        seen = []

        # Retrieve kramit and processReply functions to wrap and track calls
        original_kramit = kvy.kramer.kramit
        original_processReply = rvy.processReply

        def kramit(msg, kwa=None):
            calls.append((msg.ilk, msg.route))
            return original_kramit(msg, kwa)

        def processReply(serder, *args, **kwa):
            seen.append((serder.route, serder.pvrsn))
            return original_processReply(serder, *args, **kwa)

        kvy.kramer.kramit = kramit
        rvy.processReply = processReply

        oobi = bytearray()
        oobi.extend(hab.loadEndRole(cid=hab.pre,
                                    eid=hab.pre,
                                    role=Roles.controller))
        oobi.extend(hab.loadLocScheme(eid=hab.pre,
                                      scheme=Schemes.http))

        prs.parse(ims=oobi)

        ender = dst.db.ends.get(keys=(hab.pre, Roles.controller, hab.pre))
        assert ender is not None
        assert ender.allowed is True

        locer = dst.db.locs.get(keys=(hab.pre, Schemes.http))
        assert locer is not None
        assert locer.url == "http://127.0.0.1:5555"


        # Assert seen and calls lists
        assert seen == [
            ("/end/role/add", Vrsn_2_0),
            ("/loc/scheme", Vrsn_2_0),
        ]
        assert calls == []
        assert list(dst.db.kramMSGC.getTopItemIter()) == []


def test_v2_oobi_get_controller_stream_bypasses_kram(mockHelpingNowUTC):
    config = {
        "kram": {
            "enabled": True,
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        }
    }

    with openHby(name="oobi-src-v2-http") as src, \
            openHby(name="oobi-dst-v2-http") as dst:
        hab = src.makeHab(name="oobi", isith="1", icount=1,
                          transferable=False, kind=Kinds.cesr)
        msgs = bytearray()
        msgs.extend(hab.makeEndRole(eid=hab.pre,
                                    role=Roles.controller,
                                    stamp=helping.nowIso8601(),
                                    kind=Kinds.cesr))
        msgs.extend(hab.makeLocScheme(url="http://127.0.0.1:5555",
                                      scheme=Schemes.http,
                                      stamp=helping.nowIso8601(),
                                      kind=Kinds.cesr))
        hab.psr.parse(ims=msgs)

        app = falcon.App()
        loadEndingEnds(app, hby=src, default=hab.pre)
        client = testing.TestClient(app)
        rep = client.simulate_get(f"/oobi/{hab.pre}/controller")

        assert rep.status == falcon.HTTP_OK
        assert rep.content

        dst.cf.put(config)
        rtr = Router()
        rvy = Revery(db=dst.db, rtr=rtr)
        kvy = Kevery(db=dst.db, cf=dst.cf, enableKram=True,
                     lax=False, local=False, rvy=rvy)
        kvy.registerReplyRoutes(router=rtr)
        prs = Parser(framed=True, kvy=kvy, rvy=rvy)

        calls = []
        seen = []
        original_kramit = kvy.kramer.kramit
        original_processReply = rvy.processReply

        def kramit(msg, kwa=None):
            calls.append((msg.ilk, msg.route))
            return original_kramit(msg, kwa)

        def processReply(serder, *args, **kwa):
            seen.append((serder.route, serder.pvrsn))
            return original_processReply(serder, *args, **kwa)

        kvy.kramer.kramit = kramit
        rvy.processReply = processReply

        prs.parse(ims=bytearray(rep.content))

        ender = dst.db.ends.get(keys=(hab.pre, Roles.controller, hab.pre))
        assert ender is not None
        assert ender.allowed is True

        locer = dst.db.locs.get(keys=(hab.pre, Schemes.http))
        assert locer is not None
        assert locer.url == "http://127.0.0.1:5555"

        assert seen == [
            ("/loc/scheme", Vrsn_2_0),
            ("/end/role/add", Vrsn_2_0),
        ]
        assert calls == []
        assert list(dst.db.kramMSGC.getTopItemIter()) == []


def test_introduce(mockHelpingNowUTC):
    raw = b'\x05\xaa\x8f-S\x9a\xe9\xfaU\x9c\x02\x9c\x9b\x08Hu'
    salt = Salter(raw=raw).qb64
    assert salt == '0AAFqo8tU5rp-lWcApybCEh1'
    # makHab uses stem=name to make different names have differnt AID pre
    with (openHby(name="wat", base="test", salt=salt, version=Vrsn_1_0) as watHby,
          openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as witHby):
        # setup Wes's habitat nontrans
        watHab = watHby.makeHab(name='wes', isith="1", icount=1, transferable=False, version=Vrsn_1_0, kind=Kinds.json)
        assert not watHab.kever.prefixer.transferable
        assert watHab.pre == "BBVDlgWic_rAf-m_v7vz_VvIYAUPErvZgLTfXGNrFRom"
        watKvy = Kevery(db=watHab.db, lax=False, local=False)
        watPsr = Parser(kvy=watKvy, version=Vrsn_1_0)

        # setup Wok's habitat nontrans
        witHab = witHby.makeHab(name='wok', isith="1", icount=1, transferable=False, version=Vrsn_1_0, kind=Kinds.json)
        assert not witHab.kever.prefixer.transferable
        assert witHab.pre == "BKVb58uITf48YoMPz8SBOTVwLgTO9BY4oEXRPoYIOErX"
        witKvy = Kevery(db=witHab.db, lax=False, local=False)

        rtr = Router()
        rvy = Revery(db=witHby.db, rtr=rtr)
        Oobiery(hby=witHby, rvy=rvy)
        witPsr = Parser(kvy=witKvy, rvy=rvy, version=Vrsn_1_0)
        assert witHby.db.oobis.cnt() == 0

        oobi = f"https://localhost:8989/oobi/{watHab.pre}/controller"
        data = dict(
            cid=watHab.pre,
            oobi=oobi
        )

        msg = watHab.reply(route="/introduce", data=data, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        assert msg == (b'{"v":"KERI10JSON000127_","t":"rpy","d":"EPEU3V7e2d2mhMWVFDS-oC9z'
                       b'Q8DX8t6ELkhINIaYGFNZ","dt":"2021-01-01T00:00:00.000000+00:00","r'
                       b'":"/introduce","a":{"cid":"BBVDlgWic_rAf-m_v7vz_VvIYAUPErvZgLTfX'
                       b'GNrFRom","oobi":"https://localhost:8989/oobi/BBVDlgWic_rAf-m_v7v'
                       b'z_VvIYAUPErvZgLTfXGNrFRom/controller"}}-VAi-CABBBVDlgWic_rAf-m_v'
                       b'7vz_VvIYAUPErvZgLTfXGNrFRom0BBqF8yHDeXpzDUNIOsDBGezNBdgHafmOYbQ7'
                       b'qw0R5t89FbLA26RwaA3NF9-dU0JpbNuJs7jiEBYbSGeDkbBDDEM')

        witPsr.parseOne(ims=msg)
        assert witHby.db.oobis.cnt() == 1
        obr = witHby.db.oobis.get(keys=(oobi,))
        assert obr.cid == watHab.pre

        # Send one missing fields
        data = dict(cid=watHab.pre)
        msg = watHab.reply(route="/introduce", data=data, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        witPsr.parseOne(ims=msg)
        assert witHby.db.oobis.cnt() == 1  # Still one because of the missing 'oobi' field

        # Send one bad scheme
        data = dict(cid=watHab.pre, oobi="ftp://localhost")
        msg = watHab.reply(route="/introduce", data=data, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        witPsr.parseOne(ims=msg)
        assert witHby.db.oobis.cnt() == 1  # Still one because of the missing 'oobi' field





class MOOBIEnd:
    """ Test endpoint returning a static MOOBI """
    def __init__(self, hab, url):
        self.hab = hab
        self.url = url

    def on_get(self, req, rep):
        """ Return controller rpy message with embedded controller OOBI

        Args:
            req (Request): Falcon request object
            rep (Response): Falcon response object

        """
        a = {
            "urls": [
                self.url
            ],
            "aid": self.hab.pre
        }

        rpy = self.hab.reply(route="/oobi/controller", data=a, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        ser = SerderKERI(raw=rpy)
        rep.status = falcon.HTTP_200
        rep.content_type = "application/json"
        rep.data = ser.raw


def test_authenticator(mockHelpingNowUTC):
    with openHby(name="oobi") as hby:
        authn = Authenticator(hby=hby)

        url = 'http://127.0.0.1:5644/.well-known/keri/oobi/EN9CoGmdCd8fNaYK3FrYUJhmJHL7aZ3OhFZzEutJ5xZZ?name=Root'
        obr = OobiRecord(date=helping.nowIso8601())
        hby.db.woobi.pin(keys=(url,), val=obr)
        url = 'http://127.0.0.1:5644/oobi/EBRzmSCFmG2a5U2OqZF-yUobeSYkW-a3FsN82eZXMxY0'
        obr = OobiRecord(date=helping.nowIso8601())
        hby.db.woobi.pin(keys=(url,), val=obr)

        app = falcon.App()  # falcon.App instances are callable WSGI apps
        loadOobiingEnds(app, hby=hby)

        limit = 2.0
        tock = 0.03125
        doers = authn.doers
        doist = doing.Doist(limit=limit, tock=tock)
        doist.do(doers=doers)

        assert doist.limit == limit

        doist.exit()


class _AnsweredClient:
    """A client whose OOBI response has already arrived."""

    def __init__(self, response):
        self.responses = deque([response])
        self.connector = None


def _cesr(body, **headers):
    return dict(status=200, body=bytes(body),
                headers={"Content-Type": "application/cesr", **headers})


def _answerOobi(oobiery, hby, url, response, alias=None):
    """Hand oobiery one already-fetched response for url and return its roobi record."""
    # a retried OOBI comes back through the retry escrow with its record, as processRetries
    # hands it back to processOobis
    prior = hby.db.eoobi.get(keys=(url,))
    if prior is not None:  # processRetries hands it back only after RetryDelay
        elapsed = datetime.timedelta(seconds=oobiery.RetryDelay + 1)
        oobiery.passed = {aid: when - elapsed for aid, when in oobiery.passed.items()}
    hby.db.eoobi.rem(keys=(url,))
    hby.db.coobi.pin(keys=(url,), val=prior if prior is not None else
                     OobiRecord(date=helping.nowIso8601(), oobialias=alias))
    purl = urlparse(url)
    obr = hby.db.coobi.get(keys=(url,))
    if (match := OOBI_RE.match(purl.path)) is not None:
        obr.cid, obr.eid, obr.role = match.group("cid"), match.group("eid"), match.group("role")
        hby.db.coobi.pin(keys=(url,), val=obr)
    elif (match := DOOBI_RE.match(purl.path)) is not None:
        obr.said = match.group("said")
        hby.db.coobi.pin(keys=(url,), val=obr)
    oobiery.clients[url] = _AnsweredClient(response)
    oobiery.processClients()
    return hby.db.roobi.get(keys=(url,))


def _witnessOobi(hby, name, gvrsn=Vrsn_2_0, pvrsn=Vrsn_2_0, kind=Kinds.json,
                 url="http://127.0.0.1:5555"):
    """Return (pre, stream) of a non-transferable witness's own controller OOBI answer."""
    hab = hby.makeHab(name=name, isith="1", icount=1, transferable=False,
                      version=pvrsn, kind=kind)
    msgs = bytearray()
    msgs.extend(hab.makeEndRole(eid=hab.pre, role=Roles.controller,
                                stamp=helping.nowIso8601(), version=pvrsn,
                                kind=kind, gvrsn=gvrsn))
    msgs.extend(hab.makeLocScheme(url=url, scheme=Schemes.http,
                                  stamp=helping.nowIso8601(), version=pvrsn,
                                  kind=kind, gvrsn=gvrsn))
    hab.psr.parse(ims=msgs)
    stream = hab.replyToOobi(aid=hab.pre, role=Roles.controller, eids=[hab.pre],
                             pvrsn=pvrsn, kind=kind, gvrsn=gvrsn)
    return hab.pre, bytes(stream)


def test_oobi_answer_that_stores_the_oobi_kel_is_resolved():
    """A CESR answer whose stream gives the Oobiery the AID the OOBI names resolves."""
    with openHby(name="oobi-src-ok") as src, openHby(name="oobi-dst-ok") as dst:
        pre, stream = _witnessOobi(src, "wit")
        oobiery = Oobiery(hby=dst)
        url = f"http://127.0.0.1:5555/oobi/{pre}/controller"

        robr = _answerOobi(oobiery, dst, url, _cesr(stream))

        assert robr.state == Result.resolved
        assert dst.db.locs.get(keys=(pre, Schemes.http)).url == "http://127.0.0.1:5555"


def test_oobi_answer_that_fails_extraction_is_marked_failed():
    """A KERI 1.0 stream with version 1 attachment groups and no genus/version code, read by
    a default (2.0) Oobiery, fails extraction and stores nothing. The OOBI must be recorded
    as failed, not resolved, and no alias is attached to the AID it names."""
    with openHby(name="oobi-src-v1", version=Vrsn_1_0) as src, \
            openHby(name="oobi-dst-v1") as dst:
        pre, stream = _witnessOobi(src, "wit", gvrsn=Vrsn_1_0, pvrsn=Vrsn_1_0)
        assert stream.startswith(b'{"v":"KERI10')
        oobiery = Oobiery(hby=dst)
        url = f"http://127.0.0.1:5555/oobi/{pre}/controller?name=wit"

        robr = _answerOobi(oobiery, dst, url, _cesr(stream))

        assert pre not in dst.kevers
        assert robr.state == Result.failed
        assert oobiery.org.get(pre) is None


def test_oobi_answer_with_empty_body_is_marked_failed():
    with openHby(name="oobi-dst-empty") as dst:
        oobiery = Oobiery(hby=dst)
        url = "http://127.0.0.1:5555/oobi/BL7Lizsh2-O5W3PL6LujFAzyBNUlwbuFJoDG05UD4it1/controller"

        robr = _answerOobi(oobiery, dst, url, _cesr(b""))

        assert robr.state == Result.failed


def test_witness_oobi_answer_without_the_witness_location_is_marked_failed():
    """A witness OOBI exists to tell the resolver where the witness is. An answer that carries
    the controller's KEL but no location for the named witness has not done that."""
    with openHby(name="oobi-src-nowit") as src, openHby(name="oobi-dst-nowit") as dst:
        pre, stream = _witnessOobi(src, "wit")
        missing = "BAz6CgLwdbIR8rp-Pz5UsPtzUxtzQrnJkrr6DwoF7SLe"
        oobiery = Oobiery(hby=dst)
        url = f"http://127.0.0.1:5555/oobi/{pre}/witness/{missing}"

        robr = _answerOobi(oobiery, dst, url, _cesr(stream))

        assert pre in dst.kevers
        assert robr.state == Result.failed


def test_genus_code_in_one_oobi_answer_does_not_govern_the_next():
    """The CESR spec scopes a top-level genus/version code to the rest of its stream. Each
    OOBI answer is its own stream, so a 1.00 code at the head of one answer must not make the
    Oobiery read the next, unprefixed answer under version 1."""
    with openHby(name="oobi-src-g1", version=Vrsn_1_0) as src1, \
            openHby(name="oobi-src-g2") as src2, \
            openHby(name="oobi-dst-g") as dst:
        pre1, stream1 = _witnessOobi(src1, "wit1", gvrsn=Vrsn_1_0, pvrsn=Vrsn_1_0,
                                     url="http://127.0.0.1:5551")
        pre2, stream2 = _witnessOobi(src2, "wit2", url="http://127.0.0.1:5552")
        oobiery = Oobiery(hby=dst)

        first = _answerOobi(oobiery, dst, f"http://127.0.0.1:5551/oobi/{pre1}/controller",
                            _cesr(b"-_AAABAA" + stream1))
        assert first.state == Result.resolved
        # the code governs every message of its own answer: the loc reply is the last one
        assert dst.db.locs.get(keys=(pre1, Schemes.http)).url == "http://127.0.0.1:5551"

        second = _answerOobi(oobiery, dst, f"http://127.0.0.1:5552/oobi/{pre2}/controller",
                             _cesr(stream2))
        assert second.state == Result.resolved
        assert dst.db.locs.get(keys=(pre2, Schemes.http)).url == "http://127.0.0.1:5552"


def test_bare_aid_oobi_answer_that_gives_no_key_state_is_marked_failed():
    """/oobi/{aid} matches the data-OOBI pattern, so its AID arrives as obr.said. A CESR answer
    to it is that AID's KEL, so it resolves only when it gives key state for that AID."""
    with openHby(name="oobi-src-bare") as src, openHby(name="oobi-dst-bare") as dst:
        pre, stream = _witnessOobi(src, "wit")
        oobiery = Oobiery(hby=dst)

        empty = _answerOobi(oobiery, dst, f"http://127.0.0.1:5555/oobi/{pre}", _cesr(b""))
        assert empty.state == Result.failed

        full = _answerOobi(oobiery, dst, f"http://127.0.0.1:5556/oobi/{pre}", _cesr(stream))
        assert full.state == Result.resolved
        assert full.cid == pre


def test_unsigned_aid_header_does_not_redirect_an_oobi_whose_url_names_an_aid():
    """The KERI-AID header is unsigned, so anyone on the path can set it. When the URL names
    an AID, the verdict and the alias stay with that AID whatever the header says."""
    with openHby(name="oobi-dst-hdr") as dst:
        held = dst.makeHab(name="held", transferable=False).pre
        named = "BL7Lizsh2-O5W3PL6LujFAzyBNUlwbuFJoDG05UD4it1"
        oobiery = Oobiery(hby=dst)
        url = f"http://127.0.0.1:5555/oobi/{named}/controller"

        robr = _answerOobi(oobiery, dst, url, _cesr(b"", **{OOBI_AID_HEADER: held}),
                           alias="bank")

        assert robr.cid == named
        assert robr.state == Result.failed
        assert oobiery.org.get(held) is None


def test_blind_oobi_with_empty_answer_is_marked_failed():
    with openHby(name="oobi-dst-blind") as dst:
        oobiery = Oobiery(hby=dst)

        robr = _answerOobi(oobiery, dst, "http://127.0.0.1:5555/oobi?name=x", _cesr(b""))

        assert robr.state == Result.failed


def test_agent_oobi_answer_without_the_agent_location_is_marked_failed():
    """Any OOBI that names an endpoint eid exists to locate it, not only a witness OOBI."""
    with openHby(name="oobi-src-agent") as src, openHby(name="oobi-dst-agent") as dst:
        pre, stream = _witnessOobi(src, "ctl")
        missing = "BAz6CgLwdbIR8rp-Pz5UsPtzUxtzQrnJkrr6DwoF7SLe"
        oobiery = Oobiery(hby=dst)
        url = f"http://127.0.0.1:5555/oobi/{pre}/agent/{missing}"

        robr = _answerOobi(oobiery, dst, url, _cesr(stream))

        assert pre in dst.kevers
        assert robr.state == Result.failed


def test_oobi_whose_kel_lands_in_escrow_is_retried_not_failed():
    """An answer whose events escrow (here an inception missing its witness receipt) has not
    failed: the events may yet be accepted. The OOBI goes to the retry escrow instead of
    being recorded, and a later answer that completes the KEL resolves it."""
    with openHby(name="oobi-src-esc") as src, openHby(name="oobi-dst-esc") as dst:
        wit = src.makeHab(name="wit", transferable=False)
        ctl = src.makeHab(name="ctl", wits=[wit.pre], toad=1)
        icp = bytearray(ctl.msgOwnEvent(sn=0))
        oobiery = Oobiery(hby=dst)
        url = f"http://127.0.0.1:5555/oobi/{ctl.pre}/controller"

        robr = _answerOobi(oobiery, dst, url, _cesr(icp))

        assert ctl.pre not in dst.kevers
        assert robr is None
        assert dst.db.eoobi.get(keys=(url,)) is not None

        rct = bytearray(wit.receipt(serder=ctl.kever.serder))
        robr = _answerOobi(oobiery, dst, url, _cesr(icp + rct))

        assert ctl.pre in dst.kevers
        assert robr.state == Result.resolved


def test_failed_oobi_verdict_is_replaced_when_a_later_answer_resolves():
    with openHby(name="oobi-src-redo") as src, openHby(name="oobi-dst-redo") as dst:
        pre, stream = _witnessOobi(src, "wit")
        oobiery = Oobiery(hby=dst)
        url = f"http://127.0.0.1:5555/oobi/{pre}/controller"

        assert _answerOobi(oobiery, dst, url, _cesr(b"")).state == Result.failed
        assert _answerOobi(oobiery, dst, url, _cesr(stream)).state == Result.resolved


def test_escrowed_oobi_is_retried_once_then_fails():
    """An escrowed answer earns one retry. If the same events are still escrowed after it,
    the OOBI fails rather than polling until the escrow times out."""
    with openHby(name="oobi-src-esc1") as src, openHby(name="oobi-dst-esc1") as dst:
        wit = src.makeHab(name="wit", transferable=False)
        ctl = src.makeHab(name="ctl", wits=[wit.pre], toad=1)
        icp = bytearray(ctl.msgOwnEvent(sn=0))
        oobiery = Oobiery(hby=dst)
        url = f"http://127.0.0.1:5555/oobi/{ctl.pre}/controller"

        assert _answerOobi(oobiery, dst, url, _cesr(icp)) is None
        assert dst.db.eoobi.get(keys=(url,)) is not None

        robr = _answerOobi(oobiery, dst, url, _cesr(icp))
        assert robr.state == Result.failed
        assert dst.db.eoobi.get(keys=(url,)) is None


def test_escrow_left_by_something_else_does_not_excuse_a_bad_answer():
    """Events of the AID already escrowed from elsewhere don't make an answer that
    delivered nothing new a pending one."""
    with openHby(name="oobi-src-esc2") as src, openHby(name="oobi-dst-esc2") as dst:
        wit = src.makeHab(name="wit", transferable=False)
        ctl = src.makeHab(name="ctl", wits=[wit.pre], toad=1)
        oobiery = Oobiery(hby=dst)
        oobiery.parser.parse(ims=bytearray(ctl.msgOwnEvent(sn=0)))  # escrowed earlier
        assert ctl.pre not in dst.kevers

        url = f"http://127.0.0.1:5555/oobi/{ctl.pre}/controller"
        robr = _answerOobi(oobiery, dst, url, _cesr(b"-_AAABAA"))

        assert robr.state == Result.failed


def test_cesr_answer_to_a_data_oobi_that_names_no_aid_is_not_evaluated_as_a_kel():
    """/oobi/{said} can name an artifact other than an AID. Its CESR answer is evaluated as a KEL
    only when the SAID turns out to be an AID the answer gave key state for."""
    with openHby(name="oobi-src-data") as src, openHby(name="oobi-dst-data") as dst:
        _, stream = _witnessOobi(src, "other")
        said = "EBRzmSCFmG2a5U2OqZF-yUobeSYkW-a3FsN82eZXMxY0"
        oobiery = Oobiery(hby=dst)

        robr = _answerOobi(oobiery, dst, f"http://127.0.0.1:5555/oobi/{said}", _cesr(stream))

        assert robr.state == Result.resolved
        assert robr.cid is None


def test_unsigned_header_cannot_bind_a_blind_oobi_alias_to_an_aid_already_held():
    with openHby(name="oobi-src-blindhdr") as src, openHby(name="oobi-dst-blindhdr") as dst:
        held = dst.makeHab(name="held", transferable=False).pre
        _, stream = _witnessOobi(src, "other")
        oobiery = Oobiery(hby=dst)

        _answerOobi(oobiery, dst, "http://127.0.0.1:5555/oobi?name=bank",
                    _cesr(stream, **{OOBI_AID_HEADER: held}), alias="bank")

        assert oobiery.org.get(held) is None


def _agentOobi(hby, authorize, role=Roles.agent, url="http://127.0.0.1:5557"):
    """Return (cid, eid, stream): a controller's KEL and the location an endpoint eid signed
    for itself, with the controller's authorization of eid in role only when authorize."""
    ctl = hby.makeHab(name="ctl", isith="1", icount=1, transferable=False)
    agent = hby.makeHab(name="agent", isith="1", icount=1, transferable=False)
    msgs = bytearray(ctl.replay())
    msgs.extend(agent.makeLocScheme(url=url, scheme=Schemes.http, stamp=helping.nowIso8601()))
    if authorize:
        msgs.extend(ctl.makeEndRole(eid=agent.pre, role=role, stamp=helping.nowIso8601()))
    return ctl.pre, agent.pre, bytes(msgs)


def test_oobi_answer_whose_eid_the_cid_never_authorized_is_marked_failed():
    """A location the eid signed for itself says where the eid is, not that the cid chose it.
    An OOBI naming an eid in a role resolves only when the cid authorized the eid in it."""
    with openHby(name="oobi-src-noauth") as src, openHby(name="oobi-dst-noauth") as dst:
        cid, eid, stream = _agentOobi(src, authorize=False)
        oobiery = Oobiery(hby=dst)

        robr = _answerOobi(oobiery, dst, f"http://127.0.0.1:5557/oobi/{cid}/agent/{eid}",
                           _cesr(stream))

        assert cid in dst.kevers
        assert dst.db.locs.get(keys=(eid, Schemes.http)) is not None
        assert robr.state == Result.failed


def test_oobi_answer_whose_eid_the_cid_authorized_is_resolved():
    with openHby(name="oobi-src-auth") as src, openHby(name="oobi-dst-auth") as dst:
        cid, eid, stream = _agentOobi(src, authorize=True)
        oobiery = Oobiery(hby=dst)

        robr = _answerOobi(oobiery, dst, f"http://127.0.0.1:5557/oobi/{cid}/agent/{eid}",
                           _cesr(stream))

        assert robr.state == Result.resolved


def test_witness_oobi_naming_an_eid_that_is_not_a_witness_is_marked_failed():
    """A witness is authorized by the controller's key state, not by an end-role reply, so an
    eid outside the key state's witness list fails even with a location and an end role."""
    with openHby(name="oobi-src-notwit") as src, openHby(name="oobi-dst-notwit") as dst:
        cid, eid, stream = _agentOobi(src, authorize=True, role=Roles.witness)
        oobiery = Oobiery(hby=dst)

        robr = _answerOobi(oobiery, dst, f"http://127.0.0.1:5557/oobi/{cid}/witness/{eid}",
                           _cesr(stream))

        assert robr.state == Result.failed


def _witnessedKel(src, url=None):
    """Return (ctl, stream): a controller with one witness, its receipted KEL, and the
    witness's location when url is given."""
    wit = src.makeHab(name="wit", transferable=False)
    ctl = src.makeHab(name="ctl", wits=[wit.pre], toad=1)
    msgs = bytearray(ctl.msgOwnEvent(sn=0))
    msgs.extend(wit.receipt(serder=ctl.kever.serder))
    if url:
        msgs.extend(wit.makeLocScheme(url=url, scheme=Schemes.http, stamp=helping.nowIso8601()))
    return ctl, bytes(msgs)


def test_witness_oobi_without_an_eid_needs_a_location_for_a_witness():
    """`kli oobi generate --role witness` prints /oobi/{cid}/witness with no eid. Its answer
    has to locate at least one of the controller's witnesses."""
    with openHby(name="oobi-src-wnone") as src1, openHby(name="oobi-src-wsome") as src2, \
            openHby(name="oobi-dst-wnone") as dst:
        oobiery = Oobiery(hby=dst)

        bare, stream = _witnessedKel(src1)
        robr = _answerOobi(oobiery, dst, f"http://127.0.0.1:5558/oobi/{bare.pre}/witness",
                           _cesr(stream))
        assert bare.pre in dst.kevers
        assert robr.state == Result.failed

        located, stream = _witnessedKel(src2, url="http://127.0.0.1:5559")
        robr = _answerOobi(oobiery, dst, f"http://127.0.0.1:5559/oobi/{located.pre}/witness",
                           _cesr(stream))
        assert robr.state == Result.resolved


def test_blind_oobi_whose_answer_names_no_aid_is_marked_failed():
    """A blind OOBI answered without a KERI-AID header leaves nothing to evaluate the answer by,
    so it fails rather than resolving by default."""
    with openHby(name="oobi-src-blindnone") as src, openHby(name="oobi-dst-blindnone") as dst:
        _, stream = _witnessOobi(src, "other")
        oobiery = Oobiery(hby=dst)

        robr = _answerOobi(oobiery, dst, "http://127.0.0.1:5555/oobi", _cesr(stream))

        assert robr.state == Result.failed


def test_url_name_hint_does_not_rename_a_contact_for_an_aid_already_held():
    """An answer to an OOBI for an AID already held proves nothing new, so it can't rename
    that AID's contact or repoint the contact's OOBI."""
    with openHby(name="oobi-src-rename") as src, openHby(name="oobi-dst-rename") as dst:
        pre, stream = _witnessOobi(src, "bob")
        oobiery = Oobiery(hby=dst)
        first = f"http://127.0.0.1:5555/oobi/{pre}/controller"
        assert _answerOobi(oobiery, dst, first, _cesr(stream), alias="Bob").state \
            == Result.resolved

        bait = f"http://attacker.example/oobi/{pre}/controller?name=Trusted-Bank"
        _answerOobi(oobiery, dst, bait, _cesr(b"-_AAABAA"))

        contact = oobiery.org.get(pre)
        assert contact["alias"] == "Bob"
        assert contact["oobi"] == first


def test_failed_answer_does_not_downgrade_a_resolved_oobi():
    """A resolved OOBI is fetched again to refresh key state (KERIA re-resolves this way, and
    config OOBIs are re-queued at boot). A failed refresh leaves the resolved verdict."""
    with openHby(name="oobi-src-down") as src, openHby(name="oobi-dst-down") as dst:
        pre, stream = _witnessOobi(src, "wit")
        oobiery = Oobiery(hby=dst)
        url = f"http://127.0.0.1:5555/oobi/{pre}/controller"

        assert _answerOobi(oobiery, dst, url, _cesr(stream)).state == Result.resolved
        assert _answerOobi(oobiery, dst, url, _cesr(b"")).state == Result.resolved


def test_answer_that_escrowed_nothing_does_not_process_escrows():
    """Escrow processing is global, so an answer only triggers it when it escrowed events of
    the AID its OOBI names."""
    with openHby(name="oobi-src-noesc") as src, openHby(name="oobi-dst-noesc") as dst:
        _, stream = _witnessOobi(src, "other")
        oobiery = Oobiery(hby=dst)
        calls = []
        oobiery.parser.kvy.processEscrows = lambda: calls.append(1)
        unknown = "EBRzmSCFmG2a5U2OqZF-yUobeSYkW-a3FsN82eZXMxY0"

        robr = _answerOobi(oobiery, dst, f"http://127.0.0.1:5555/oobi/{unknown}/controller",
                           _cesr(stream))

        assert robr.state == Result.failed
        assert calls == []


def test_oobi_resolves_when_its_replies_precede_the_signers_kel():
    """Replies signed by a transferable AID escrow when they arrive before its KEL. Once the
    KEL is parsed, the escrowed replies are retried before the answer is evaluated."""
    with openHby(name="oobi-src-rpyfirst") as src, openHby(name="oobi-dst-rpyfirst") as dst:
        ctl = src.makeHab(name="ctl")
        msgs = bytearray(ctl.makeEndRole(eid=ctl.pre, role=Roles.controller,
                                         stamp=helping.nowIso8601()))
        msgs.extend(ctl.makeLocScheme(url="http://127.0.0.1:5560", scheme=Schemes.http,
                                      stamp=helping.nowIso8601()))
        msgs.extend(ctl.replay())
        oobiery = Oobiery(hby=dst)

        robr = _answerOobi(oobiery, dst,
                           f"http://127.0.0.1:5560/oobi/{ctl.pre}/controller/{ctl.pre}",
                           _cesr(msgs))

        assert ctl.pre in dst.kevers
        assert robr.state == Result.resolved


def test_error_status_does_not_downgrade_a_resolved_oobi():
    with openHby(name="oobi-src-down500") as src, openHby(name="oobi-dst-down500") as dst:
        pre, stream = _witnessOobi(src, "wit")
        oobiery = Oobiery(hby=dst)
        url = f"http://127.0.0.1:5555/oobi/{pre}/controller"

        assert _answerOobi(oobiery, dst, url, _cesr(stream)).state == Result.resolved
        robr = _answerOobi(oobiery, dst, url, dict(status=500, body=b"", headers={}))
        assert robr.state == Result.resolved


def _countPasses(oobiery):
    """Count the Kevery and Revery escrow passes oobiery triggers, without running them."""
    passes = dict(kvy=0, rvy=0)
    kvy, rvy = oobiery.parser.kvy.processEscrows, oobiery.parser.rvy.processEscrowReply

    def kvyPass():
        passes["kvy"] += 1
        kvy()

    def rvyPass():
        passes["rvy"] += 1
        rvy()

    oobiery.parser.kvy.processEscrows = kvyPass
    oobiery.parser.rvy.processEscrowReply = rvyPass
    return passes


def test_an_escrowing_oobi_triggers_one_escrow_pass_per_answer_and_one_retry():
    """An OOBI whose events escrow costs one Kevery pass on its answer and one on its single
    retry, and then leaves the retry escrow, however long its events stay escrowed."""
    with openHby(name="oobi-src-bound") as src, openHby(name="oobi-dst-bound") as dst:
        wit = src.makeHab(name="wit", transferable=False)
        ctl = src.makeHab(name="ctl", wits=[wit.pre], toad=1)
        icp = bytearray(ctl.msgOwnEvent(sn=0))
        oobiery = Oobiery(hby=dst)
        passes = _countPasses(oobiery)
        url = f"http://127.0.0.1:5555/oobi/{ctl.pre}/controller"

        assert _answerOobi(oobiery, dst, url, _cesr(icp)) is None
        assert passes == dict(kvy=1, rvy=0)

        robr = _answerOobi(oobiery, dst, url, _cesr(icp))
        assert robr.state == Result.failed
        assert passes == dict(kvy=2, rvy=0)
        assert dst.db.eoobi.get(keys=(url,)) is None

        oobiery.processRetries()
        assert dst.db.oobis.get(keys=(url,)) is None


def test_reply_escrowed_for_an_unrelated_signer_does_not_process_reply_escrows():
    """An answer that gives no new key state can't complete an escrowed reply, so escrowing
    one, here signed by an AID nobody knows, doesn't buy a Revery pass. New key state for an
    AID happens once per node, which bounds the Revery passes OOBIs for it can trigger."""
    with openHby(name="oobi-src-rpyother") as src, openHby(name="oobi-dst-rpyother") as dst:
        ctl = src.makeHab(name="ctl")
        stranger = src.makeHab(name="stranger")
        oobiery = Oobiery(hby=dst)
        oobiery.parser.parse(ims=bytearray(ctl.replay()))  # ctl already held
        assert ctl.pre in dst.kevers
        msgs = bytearray(stranger.makeLocScheme(url="http://127.0.0.1:5561",
                                                scheme=Schemes.http,
                                                stamp=helping.nowIso8601()))
        msgs.extend(ctl.replay())
        passes = _countPasses(oobiery)

        robr = _answerOobi(oobiery, dst,
                           f"http://127.0.0.1:5561/oobi/{ctl.pre}/controller/{ctl.pre}",
                           _cesr(msgs))

        assert robr.state == Result.failed
        assert passes["rvy"] == 0


def test_url_name_hint_names_a_new_contact():
    with openHby(name="oobi-src-hint") as src, openHby(name="oobi-dst-hint") as dst:
        pre, stream = _witnessOobi(src, "bob")
        oobiery = Oobiery(hby=dst)
        url = f"http://127.0.0.1:5555/oobi/{pre}/controller?name=Bob"

        assert _answerOobi(oobiery, dst, url, _cesr(stream)).state == Result.resolved

        assert oobiery.org.get(pre)["alias"] == "Bob"


def test_caller_alias_renames_a_contact_for_an_aid_already_held():
    """An alias the caller passes is the caller's own choice, not the URL author's, so
    re-resolving an OOBI with a new alias renames the contact and repoints its OOBI, as it
    always has. KERIA's POST /oobis carries such an alias, and integrations rename this way."""
    with openHby(name="oobi-src-callrename") as src, openHby(name="oobi-dst-callrename") as dst:
        pre, stream = _witnessOobi(src, "bob")
        oobiery = Oobiery(hby=dst)
        first = f"http://127.0.0.1:5555/oobi/{pre}/controller"
        _answerOobi(oobiery, dst, first, _cesr(stream), alias="Bob")

        second = f"http://127.0.0.1:5556/oobi/{pre}/controller"
        robr = _answerOobi(oobiery, dst, second, _cesr(stream), alias="Robert")

        assert robr.state == Result.resolved
        contact = oobiery.org.get(pre)
        assert contact["alias"] == "Robert"
        assert contact["oobi"] == second


def test_oobis_for_one_aid_trigger_at_most_one_escrow_pass_per_retry_delay():
    """Several OOBIs for one AID, such as the URLs a multi-OOBI lists, each escrowing new
    events of it, buy one Kevery pass per RetryDelay between them. An OOBI denied a pass is
    retried rather than failed."""
    with openHby(name="oobi-src-throttle") as src, openHby(name="oobi-dst-throttle") as dst:
        wit = src.makeHab(name="wit", transferable=False)
        ctl = src.makeHab(name="ctl", wits=[wit.pre], toad=1)
        icp = bytearray(ctl.msgOwnEvent(sn=0))
        ixn = bytearray(ctl.interact())
        oobiery = Oobiery(hby=dst)
        passes = _countPasses(oobiery)
        first = f"http://127.0.0.1:5555/oobi/{ctl.pre}/controller"
        second = f"http://127.0.0.1:5556/oobi/{ctl.pre}/controller"

        assert _answerOobi(oobiery, dst, first, _cesr(icp)) is None
        assert _answerOobi(oobiery, dst, second, _cesr(ixn)) is None

        assert passes["kvy"] == 1
        assert dst.db.eoobi.get(keys=(second,)) is not None
