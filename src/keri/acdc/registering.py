# -*- encoding: utf-8 -*-
"""
keri.acdc.registering module

Register database to store registry events. High level abstraction of
RegBaser(lmdb) and WebRegBaser(IndexedDB)

"""

from dataclasses import dataclass

from ..db import Komer
from ..kering import ConfigurationError
from ..core import BoundState, Diger, Saider
from .regbasing import RegBaser
from .webregbasing import WebRegBaser


@dataclass
class RegistryRecord:
    """Persisted local registry data."""

    registryKey: str


@dataclass
class SitProofRecord:
    """References and disclosure needed to restore one selected child proof."""

    master: str
    updates: list[str]
    blinder: str
    bound: bool


def openRegistry(*, web=False, reopen=True, **kwa):
    """Open the backing store used by the V2 ACDC registry service."""
    if web:
        raise ConfigurationError("web registry backend is not yet supported by V2 Regery")
    return RegBaser(reopen=reopen, **kwa)


class RegistryStore:
    """Registry storage facade, including selected SIT proof references."""

    def __init__(self, baser):
        if isinstance(baser, WebRegBaser):
            raise ConfigurationError("web registry backend is not yet supported by V2 Regery")
        self.baser = baser
        self.records = Komer(db=self.baser, subkey='regs.', klas=RegistryRecord)
        self.proofRecords = Komer(db=self.baser, subkey='sprs.', klas=SitProofRecord)

    @property
    def opened(self):
        return self.baser.opened

    def close(self):
        self.baser.close()

    def event(self, said):
        return self.baser.evts.get(keys=said)

    def putEvent(self, serder):
        return self.baser.evts.pin(keys=serder.said, val=serder)

    def anchor(self, said):
        return self.baser.ancs.get(keys=said)

    def putAnchor(self, said, number, diger):
        # Keep the earliest verified sealing event for this TEL event so later
        # re-seals cannot rewrite sibling arbitration order.
        current = self.anchor(said)
        if current is not None and current[0].sn <= number.sn:
            return False
        return self.baser.ancs.pin(keys=said, val=(number, diger))

    def head(self, regk):
        return self.baser.heads.get(keys=regk)

    def headEvent(self, regk):
        saider = self.head(regk)
        return self.event(saider.qb64) if saider is not None else None

    def seqSaider(self, regk, sn):
        return self.baser.tels.get(keys=regk, on=sn)

    def seqEvent(self, regk, sn):
        saider = self.seqSaider(regk, sn)
        return self.event(saider.qb64) if saider is not None else None

    def accept(self, regk, sn, serder):
        saider = Saider(qb64=serder.said)
        self.putEvent(serder)
        self.baser.tels.put(keys=regk, on=sn, val=saider)
        head = self.headEvent(regk)
        if head is None or head.sn <= sn:
            self.baser.heads.pin(keys=regk, val=saider)

    def acceptBatch(self, events, published=None, proofs=None, sitStore=None):
        """Accept verified child TELs individually and retain their SIT evidence.

        The signed batch marks SIT publication. A failed child leaves earlier
        child writes in place for a later retry.
        """
        events = tuple(events)
        if proofs is not None:
            # A stored proof record must always have its child event body.
            for event in events:
                self.putEvent(event)
            for said, proof in proofs.items():
                self.putEvent(proof.master)
                for update in proof.updates:
                    self.putEvent(update)
                self.baser.spfs.pin(keys=Diger(qb64=said), val=proof.path)
                self.proofRecords.pin(keys=said, val=SitProofRecord(
                    master=proof.master.said,
                    updates=[update.said for update in proof.updates],
                    blinder=proof.blinder.qb64,
                    bound=proof.blinder.clan is BoundState))

        if published is not None:
            # Event bodies may exist before publication; public reads use bstr.
            self.putEvent(published.rip)
            self.putEvent(published.event)
            for event in published.children:
                self.putEvent(event)

        # Save all new parts before making their root publicly visible.
        if sitStore is not None:
            for key, value in sitStore.changed.items():
                sitStore.base.pin(keys=key, val=sitStore.base._des(value))
        if published is not None:
            self.baser.bstr.pin(keys=(published.rip.said, published.event.said),
                                val=bytes(published.stream))
        # Old parts are harmless until publication, so remove them last.
        if sitStore is not None:
            for key in sitStore.removed:
                sitStore.base.rem(keys=key)

        # The verified master remains published if a child TEL write fails.
        for event in events:
            regk = event.sad.get("rd") or event.said
            accepted = self.seqSaider(regk, event.sn)
            if accepted is not None and accepted.qb64 != event.said:
                raise ConfigurationError("published SIT child conflicts with accepted TEL")
            self.accept(regk, event.sn, event)

    def cloneTelIter(self, regk, sn=0):
        """Yield accepted TEL event bodies in sequence from sn inclusive.

        Parameters:
            regk (str): registry SAID (rip.d).
            sn (int): first sequence number to include. Default 0.

        Returns:
            Iterator[bytes]: raw CESR bodies of accepted ``rip``/``bup`` events.
        """
        for _keys, _on, saider in self.baser.tels.getAllItemIter(keys=regk, on=sn):
            serder = self.event(saider.qb64)
            if serder is not None:
                yield bytes(serder.raw)

    def cloneTel(self, regk, sn=0):
        """Concatenate accepted TEL event bodies as a CESR stream from sn.

        Parameters:
            regk (str): registry SAID (rip.d).
            sn (int): first sequence number to include. Default 0.

        Returns:
            bytes: concatenated event bodies. Empty when the registry has no
                accepted events at or after ``sn``.
        """
        stream = bytearray()
        for raw in self.cloneTelIter(regk, sn=sn):
            stream.extend(raw)
        return bytes(stream)

    def escrowMissingAnchor(self, regk, sn, said):
        return self.baser.maes.add(keys=regk, on=sn, val=said)

    def escrowOutOfOrder(self, regk, sn, said):
        return self.baser.ooes.add(keys=regk, on=sn, val=said)

    def clearEscrows(self, regk, sn, said):
        self.baser.maes.rem(keys=regk, on=sn, val=said)
        self.baser.ooes.rem(keys=regk, on=sn, val=said)
