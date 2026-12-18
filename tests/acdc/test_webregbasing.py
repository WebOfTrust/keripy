# -*- encoding: utf-8 -*-
"""
tests.acdc.test_webregbasing module

"""

import asyncio

import pytest

from keri import Vrsn_2_0
from keri.acdc import (Regery, Registrar, messaging,
                       openRegistry, registering, webregbasing)
from keri.app.habbing import Habery
from keri.app.webkeeping import WebKeeper
from keri.core import Salter, coring, serdering
from keri.db import subing
from keri.db.webbasing import WebBaser
from keri.kering import ConfigurationError


class FakeStorageHandle:
    """Storage handle with explicit async persistence."""

    def __init__(self, backend, namespace):
        self.backend = backend
        self.namespace = namespace
        self.local = dict(backend.persisted.get(namespace, {}))

    def get(self, key, default=None):
        return self.local.get(key, default)

    def __setitem__(self, key, value):
        self.local[key] = value

    async def sync(self):
        self.backend.persisted[self.namespace] = dict(self.local)


class FakeStorageBackend:
    """Storage opener that records namespace declaration order."""

    def __init__(self):
        self.persisted = {}
        self.opened = []

    async def open(self, namespace):
        self.opened.append(namespace)
        return FakeStorageHandle(self, namespace)


def test_webregbaser_store_contract_and_persistence():
    """Test browser store parity, namespace isolation, and persistence."""

    async def run():
        backend = FakeStorageBackend()
        baser = webregbasing.WebRegBaser(name="observer")
        await baser.reopen(
            clear=True,
            storageOpener=backend.open,
        )

        expectedSubDbNames = [
            "evts.",
            "ancs.",
            "tels.",
            "heds.",
            "maes.",
            "ooes.",
            "regs.",
        ]
        expected = [
            f"acdc-reg:observer:{name}"
            for name in (*expectedSubDbNames, "__meta__")
        ]
        assert backend.opened == expected
        assert baser.SubDbNames == expectedSubDbNames
        assert isinstance(baser.evts, subing.SerderSuber)
        assert baser.evts.klas is serdering.SerderACDC
        assert isinstance(baser.ancs, subing.CatCesrSuber)
        assert baser.ancs.klas == (coring.Number, coring.Diger)
        assert isinstance(baser.tels, subing.CesrOnSuber)
        assert baser.tels.klas is coring.Saider
        assert isinstance(baser.heads, subing.CesrSuber)
        assert baser.heads.klas is coring.Saider
        assert isinstance(baser.maes, subing.B64OnIoSetSuber)
        assert isinstance(baser.ooes, subing.B64OnIoSetSuber)

        for name in ("evts", "ancs", "tels", "heads", "maes", "ooes"):
            assert getattr(baser, name).sdb.flags()["dupsort"] is False

        issuer = "EA2X8Lfrl9lZbCGz8cfKIvM_cqLyTYVLSFLhnttezlzQ"
        serder = messaging.regcept(
            israid=issuer,
            uuid="0AAxyHwW6htOZ_rANOaZb2N2",
            stamp="2020-08-22T17:50:09.988921+00:00",
        )
        saider = coring.Saider(qb64=serder.said)
        source = (coring.Number(num=3), coring.Diger(qb64=serder.said))

        assert baser.evts.put(keys=serder.said, val=serder)
        assert baser.ancs.put(keys=serder.said, val=source)
        assert baser.tels.put(keys=serder.said, on=0, val=saider)
        assert baser.heads.put(keys=serder.said, val=saider)
        assert baser.maes.add(keys=serder.said, on=1, val=serder.said)
        assert baser.ooes.add(keys=serder.said, on=1, val=serder.said)

        await baser.aclose()
        assert baser.opened is False
        assert baser.db is None
        assert baser.env is None
        for name in ("evts", "ancs", "tels", "heads", "maes", "ooes"):
            assert not hasattr(baser, name)

        temporary = webregbasing.WebRegBaser(name="observer", temp=True)
        await temporary.reopen(storageOpener=backend.open)
        assert temporary.evts.get(keys=serder.said) is None
        await temporary.aclose()

        reopened = webregbasing.WebRegBaser(name="observer")
        await reopened.reopen(storageOpener=backend.open)
        assert reopened.evts.get(keys=serder.said).raw == serder.raw
        assert reopened.ancs.get(keys=serder.said)[0].num == 3
        assert reopened.ancs.get(keys=serder.said)[1].qb64 == serder.said
        assert reopened.tels.get(keys=serder.said, on=0).qb64 == serder.said
        assert reopened.heads.get(keys=serder.said).qb64 == serder.said
        assert reopened.maes.get(keys=serder.said, on=1) == [(serder.said,)]
        assert reopened.ooes.get(keys=serder.said, on=1) == [(serder.said,)]

        pendingSaid = coring.Diger(ser=b"pending close candidate").qb64
        assert reopened.ooes.add(keys=serder.said, on=2, val=pendingSaid)
        with pytest.raises(RuntimeError):
            reopened.close()
        assert reopened.opened is True
        assert reopened.db is not None
        assert reopened.env is not None
        await reopened.aclose()
        assert reopened.opened is False
        assert reopened.db is None
        assert reopened.env is None

        closed = webregbasing.WebRegBaser(name="observer")
        await closed.reopen(storageOpener=backend.open)
        assert closed.ooes.get(keys=serder.said, on=2) == [(pendingSaid,)]
        await closed.aclose()

    asyncio.run(run())


def test_webregbaser_preopened_registry_commits_only_anchored_events_and_reopens(monkeypatch):
    """Run the same registrar and KEL seal checks over browser registry stores."""

    class NullConfiger:
        opened = True
        temp = False

        def get(self, human=None):
            return {}

        def close(self, clear=False):
            self.opened = False
            return True

    async def openHabery(backend):
        keeper = WebKeeper(name="webregery", storageOpener=backend.open)
        baser = WebBaser(name="webregery")
        await keeper.reopen()
        await baser.reopen(storageOpener=backend.open)
        return Habery(name="webregery", ks=keeper, db=baser, cf=NullConfiger(),
                      salt=Salter(raw=b"0123456789abcdef").qb64,
                      version=Vrsn_2_0)

    async def run():
        backend = FakeStorageBackend()
        hby = await openHabery(backend)
        hab = hby.makeHab(name="issuer")

        for badCall in (
            lambda: openRegistry(web=True),
            lambda: Regery(hby=hby, web=True),
            lambda: Regery(hby=hby, baser=webregbasing.WebRegBaser(name="unopened")),
        ):
            with pytest.raises(ConfigurationError, match="pre-opened WebRegBaser"):
                badCall()
        monkeypatch.setattr(registering, "IS_PYODIDE", True)
        with pytest.raises(ConfigurationError, match="pre-opened WebRegBaser"):
            openRegistry()
        monkeypatch.setattr(registering, "IS_PYODIDE", False)

        baser = webregbasing.WebRegBaser(name="webregery")
        with pytest.raises(RuntimeError, match="not open"):
            await baser.flush()

        await baser.reopen(storageOpener=backend.open)
        rgy = Regery(hby=hby, baser=baser)
        registrar = Registrar(rgy=rgy)
        registry = registrar.makeRegistry(name="residency", prefix=hab.pre)
        rip = rgy.store.event(registry.regk)
        assert registry.head is None

        def anchor(serder):
            seal = dict(i=registry.regk, s=serder.sad["n"], d=serder.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
            assert registry.anchorMsg(serder.said) is True

        anchor(rip)
        acdc = messaging.acdcmap(israid=hab.pre, regid=registry.regk,
                                 attribute=dict(d="", residency=True),
                                 iseaid=hab.pre)
        _, bup = registrar.issue(registry, acdc=acdc, state="issued")
        assert registry.head.qb64 == rip.said
        assert rgy.store.seqEvent(registry.regk, 1) is None
        assert baser.maes.get(keys=registry.regk, on=1) == [(bup.said,)]
        anchor(bup)
        bupAnchor = rgy.store.anchor(bup.said)
        assert bupAnchor is not None
        assert baser.maes.get(keys=registry.regk, on=1) == []

        assert await baser.flush() > 0
        await baser.aclose()
        with pytest.raises(ConfigurationError, match="pre-opened WebRegBaser"):
            Regery(hby=hby, baser=baser)

        await hby.ks.aclose()
        await hby.db.aclose()

        reopened = webregbasing.WebRegBaser(name="webregery")
        await reopened.reopen(storageOpener=backend.open)
        reopenedHby = await openHabery(backend)
        reopenedRgy = Regery(hby=reopenedHby, baser=reopened)
        reloaded = reopenedRgy.registryByName("residency")
        assert reloaded.hab.pre == hab.pre
        assert reloaded.regk == registry.regk
        assert reloaded.head.qb64 == bup.said
        assert reopenedRgy.store.cloneTel(reloaded.regk) == rip.raw + bup.raw
        assert tuple(item.qb64 for item in reopenedRgy.store.anchor(bup.said)) == tuple(
            item.qb64 for item in bupAnchor)
        await reopened.aclose()
        await reopenedHby.ks.aclose()
        await reopenedHby.db.aclose()

    asyncio.run(run())
