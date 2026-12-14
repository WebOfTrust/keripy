# -*- encoding: utf-8 -*-
"""
keri.acdc.registraring module

Registrar service support for managing Registries of ACDC state


"""

from dataclasses import dataclass, replace

from hio.help import ogler

from ..core import (BlindState, Blinder, BoundState, Diger, Infoage, Noncer,
                    Number, Parser, SealSource, Tagger, Tabs, Treeage,
                    messagize, reply)
from ..kering import (ClosedError, ConfigurationError, Ilks, MisanchorError,
                      MissingAnchorError, ValidationError, Vrsn_2_0)
from ..sit import Siter
from ..sit.parting import Partage
from . import messaging, regeventing
from .registering import RegistryStore, openRegistry

logger = ogler.getLogger()


@dataclass(frozen=True)
class BulkBatch:
    """Staged child events and the master update that will anchor them.

    ``updateRoot`` commits to this batch's leaves; ``mainRoot`` commits to every
    leaf in the main SIT. ``seal`` is for the issuer to put in its
    KEL before calling ``finalizeBulk``.
    """

    master: object
    event: object
    blinder: Blinder
    children: tuple
    updateRoot: str
    mainRoot: str
    tuid: str
    seal: dict
    priorHead: str | None


@dataclass(frozen=True)
class PublishedBatch:
    """Finalized master event, child TEL bodies, and signed SIT disclosure.

    ``stream`` carries the reply, master blinder, and this batch's leaf list.
    An observer can validate it with ``regeventing.ingestSitBatch``.
    """

    rip: object
    event: object
    children: tuple
    stream: bytes


@dataclass(frozen=True)
class BulkStatus:
    """Issuer view of a batch's in-memory phase and pending work, if any."""

    phase: str
    batch: BulkBatch | None


@dataclass
class _BulkState:
    """Local SIT and the finalized TEL frontiers visible to public readers."""

    tree: Siter
    head: str
    publishedHeads: dict[str, int]
    batches: dict[str, PublishedBatch]


class _StagedSitStore:
    """Keep Siter edits separate from the last committed StructSuber root."""

    def __init__(self, base):
        self.base = base
        self.changed = {}
        self.removed = set()

    def get(self, keys):
        key = self.base._tokey(keys)
        if key in self.changed:
            return self.base._des(self.changed[key])
        return None if key in self.removed else self.base.get(keys)

    def put(self, keys, val):
        if self.get(keys) is not None:
            return False
        return self.pin(keys, val)

    def pin(self, keys, val):
        key = self.base._tokey(keys)
        self.changed[key] = self.base._ser(val)
        self.removed.discard(key)
        return True

    def rem(self, keys):
        if self.get(keys) is None:
            return False
        key = self.base._tokey(keys)
        self.changed.pop(key, None)
        self.removed.add(key)
        return True

    def getTopItemIter(self, keys=b''):
        prefix = self.base._tokey(keys, topive=True) if keys else b''
        for parts, value in self.base.getTopItemIter(keys=keys):
            key = self.base._tokey(parts)
            if key not in self.removed and key not in self.changed:
                yield parts, value
        for key, value in self.changed.items():
            if key.startswith(prefix):
                yield self.base._tokeys(key), self.base._des(value)


class Regery:
    """Local manager for V2 ACDC blindable state registries."""

    def __init__(self, hby, name="test", base="", baser=None, temp=False, web=False):
        """Create a registry manager around one registry storage backend.

        Parameters:
            hby (Habery): local habitat environment that owns the registries.
            name (str): human-facing storage name for the registry backend.
            base (str): optional storage base path qualifier.
            baser (RegBaser | WebRegBaser | None): optional pre-opened registry
                backend. When ``None``, one is created from ``openRegistry``.
            temp (bool): True means use temporary storage semantics.
            web (bool): True means use the web storage backend.

        Returns:
            None
        """
        self.hby = hby
        self.name = name
        self.base = base
        self.temp = temp
        self.baser = baser if baser is not None else openRegistry(name=name,
                                                                  base=base,
                                                                  temp=temp,
                                                                  web=web)
        self.store = RegistryStore(self.baser)
        # Committed SIT parts live on disk; staged edits stay separate.
        self._bulkStates = {}
        self._bulkPending = {}
        self.sitStates = {}
        self.sitProofs = {}
        self.regs = {}
        self.names = {}
        if self.store.opened:
            self.loadRegistries()
            self.loadPublished()

    def makeRegistry(self, name, prefix, **kwa):
        """Create, stage, and register a new local V2 registry.

        Parameters:
            name (str): local alias for the registry.
            prefix (str): qb64 AID prefix of the habitat that controls the
                registry.
            **kwa: keyword arguments forwarded to ``messaging.regcept``.

        Returns:
            Registry: newly created managed registry instance.
        """
        if name in self.names:
            raise ConfigurationError(f"registry {name} already exists")

        hab = self.hby.habs.get(prefix)
        if hab is None:
            raise ConfigurationError(f"unknown prefix {prefix} for registry {name}")

        serder = messaging.regcept(israid=hab.pre, **kwa)
        if serder.said in self.regs:
            raise ConfigurationError(f"registry {serder.said} already exists")

        reg = Registry(hab=hab, store=self.store, name=name)
        reg.processEvent(serder)
        self.store.records.pin(keys=name,
                               val=self.store.records.klas(registryKey=reg.regk))
        self.regs[reg.regk] = reg
        self.names[name] = reg
        return reg

    def loadRegistries(self):
        """Load persisted registry aliases into the in-memory manager maps.

        Raises:
            ConfigurationError: if a persisted registry is missing its stored
                inception event, if that event is not a ``rip``, or if the
                controlling habitat named by the stored inception issuer is not
                loaded in this Habery.
        """
        for (name,), record in self.store.records.getTopItemIter():
            rip = self.store.event(record.registryKey)
            if rip is None:
                raise ConfigurationError(f"missing registry inception event {record.registryKey} for registry {name}")
            if rip.ilk != "rip":
                raise ConfigurationError(f"registry {record.registryKey} for {name} has invalid inception type {rip.ilk}")

            prefix = rip.sad["i"]
            hab = self.hby.habs.get(prefix)
            if hab is None:
                raise ConfigurationError(f"unknown prefix {prefix} for registry {name}")

            reg = self.regs.get(record.registryKey)
            if reg is None:
                reg = Registry(hab=hab, store=self.store, name=name, regk=record.registryKey)
                head = self.store.head(reg.regk)
                reg.regd = head.qb64 if head is not None else reg.regk
                self.regs[reg.regk] = reg
            self.names[name] = reg

    def loadPublished(self):
        """Restore finalized batch views and committed SITs from storage."""
        byMaster = {}
        for (master, update), stream in self.baser.bstr.getTopItemIter():
            raw = bytearray(stream.encode())
            parsed = Parser(version=Vrsn_2_0).parse(
                ims=raw, framed=False, processive=False)
            if len(parsed) != 1 or raw or len(parsed[0].tabs) != 1:
                raise ConfigurationError("published SIT batch evidence is incomplete")
            tabs = parsed[0].tabs[0]
            rip = self.store.event(master)
            event = self.store.event(update)
            if (rip is None or event is None or len(tabs) < 2 or
                    not isinstance(tabs[0], Treeage) or
                    any(not isinstance(tab, Infoage) for tab in tabs[1:])):
                raise ConfigurationError("published SIT batch evidence is incomplete")
            children = tuple(self.store.event(tab.info.qb64)
                             for tab in tabs[1:])
            if any(child is None for child in children):
                raise ConfigurationError("published SIT child event is missing")
            batch = PublishedBatch(rip=rip, event=event, children=children,
                                   stream=stream.encode())
            byMaster.setdefault(master, []).append(batch)

        seenTuids = set()
        for master, batches in byMaster.items():
            state = None
            publishedHeads = {}
            published = {}
            for batch in sorted(batches, key=lambda item: item.event.sn):
                state = regeventing.ingestSitBatch(
                    batch, db=self.hby.db, previous=state)
                published[batch.event.said] = batch
                publishedHeads[master] = batch.event.sn
                for child in batch.children:
                    regid = child.sad.get("rd") or child.said
                    publishedHeads[regid] = child.sn
                    path, included = state.tree.prove(
                        info=Noncer(nonce=child.said), full=False)
                    if included is not True:
                        raise ConfigurationError("published SIT proof is missing")
                    self.sitProofs[child.said] = regeventing.SitEventProof(
                        path=tuple(path), master=batch.rip,
                        updates=state.updates, blinder=state.blinder)
            if state.tuid in seenTuids:
                raise ConfigurationError("different masters share a SIT tree identifier")
            seenTuids.add(state.tuid)
            state.tree = self._committedSit(state.tuid, state.mainRoot)
            if master in self.regs:
                self._bulkStates[master] = _BulkState(
                    tree=state.tree, head=state.head.said,
                    publishedHeads=publishedHeads, batches=published)
            else:
                self.sitStates[master] = state

        for (said,), record in self.store.proofRecords.getTopItemIter():
            event = self.store.event(said)
            master = self.store.event(record.master)
            updates = tuple(self.store.event(update) for update in record.updates)
            path = self.baser.spfs.get(keys=Diger(qb64=said))
            if (event is None or master is None or not updates or
                    any(update is None for update in updates) or not path):
                raise ConfigurationError("selected SIT proof evidence is incomplete")
            blinder = Blinder(clan=BoundState if record.bound else BlindState,
                              qb64=record.blinder)
            regeventing.vetSitProof(event, path, master=master,
                                    updates=updates, blinder=blinder,
                                    db=self.hby.db)
            self.sitProofs[said] = regeventing.SitEventProof(
                path=tuple(path), master=master, updates=updates,
                blinder=blinder)

    def _committedSit(self, tuid, root):
        """Open the persisted SIT at the root authenticated by its master TEL."""
        tree = Siter(tuid=tuid, code=Diger(qb64=root).code,
                     store=self.baser.sits)
        said = Diger(qb64=root)
        node = tree.getNode(said)
        if node is None or tree.sayNode(node).qb64 != root:
            raise ConfigurationError("committed SIT root is missing or invalid")
        if tree.root.said != said:
            tree.remNode(tree.root.said)
        tree.root = Partage(said, node)
        return tree

    def registryByName(self, name):
        """Look up one managed registry by its local alias.

        Parameters:
            name (str): local alias used when the registry was created.

        Returns:
            Registry | None: matching registry instance when present, else None.
        """
        return self.names.get(name)

    def ingestSitBatch(self, batch):
        """Verify a published batch and retain its child TEL and SIT evidence.

        The observer supplies independently verified issuer KEL events in
        ``hby.db`` before calling this method. Accepted TEL heads, the SIT,
        and inclusion proofs survive reopening for IPEX verification. A child
        previously followed through ``ingestSitTel`` may join the full batch
        history when its accepted events agree with the published batches.

        Parameters:
            batch (PublishedBatch): one finalized master update, its children,
                and the issuer-signed SIT disclosure stream.

        Returns:
            SitBatchState: the observer's advanced committed master frontier.
        """
        master = batch.rip.said
        if master in self.regs:
            raise ConfigurationError("local master batches must use registrar finalization")
        previous = self.sitStates.get(master)
        for event in batch.children:
            regid = event.sad.get("rd") or event.said
            existing = self.store.seqEvent(regid, event.sn)
            if existing is not None and existing.said != event.said:
                raise ConfigurationError(
                    f"published SIT child conflicts with accepted TEL: registry={regid} "
                    f"sn={event.sn} said={event.said}")
            known = previous.registries.get(regid) if previous is not None else None
            head = self.store.headEvent(regid)
            if known is not None:
                priorHead = self.store.seqEvent(regid, known[1].sn)
                if (head is None or head.sn < known[1].sn or
                        priorHead is None or priorHead.said != known[1].said):
                    raise ConfigurationError(
                        f"observer child TEL differs from accepted SIT head: registry={regid}")
            # A selected TEL may lead the full SIT; its verified head must
            # come from this master before the histories are reconciled.
            if head is not None and (known is None or head.sn > known[1].sn):
                proof = self.sitProofs.get(head.said)
                if proof is None or proof.master.said != master:
                    raise ConfigurationError(
                        f"observer child TEL is not proven by this master: registry={regid}")

        if previous is not None:
            # Validation edits a disposable overlay, leaving the published root intact.
            stagedTree = Siter(
                tuid=previous.tuid, code=previous.tree.code,
                store=_StagedSitStore(self.baser.sits))
            stagedTree.root = previous.tree.root
            working = replace(previous, tree=stagedTree,
                              registries=dict(previous.registries))
        else:
            working = None

        state = regeventing.ingestSitBatch(batch, db=self.hby.db, previous=working)
        if previous is None:
            if (any(other.tuid == state.tuid for other in self.sitStates.values()) or
                    any(other.tree.tuid == state.tuid
                        for other in self._bulkStates.values()) or
                    any(pending[0].tuid == state.tuid
                        for pending in self._bulkPending.values())):
                raise ConfigurationError("different masters share a SIT tree identifier")
            stagedTree = Siter(tuid=state.tuid, code=state.tree.code,
                               store=_StagedSitStore(self.baser.sits))
            for event in batch.children:
                stagedTree.insert(info=Noncer(nonce=event.said))
            if stagedTree.root.said.qb64 != state.mainRoot:
                raise MisanchorError("published SIT root changed during storage")
            state.tree = stagedTree

        proofs = {}
        for event in batch.children:
            path, included = state.tree.prove(info=Noncer(nonce=event.said),
                                               full=False)
            if included is not True:
                raise MisanchorError("published SIT child has no inclusion proof")
            proofs[event.said] = regeventing.SitEventProof(
                path=tuple(path), master=batch.rip, updates=state.updates,
                blinder=state.blinder)

        # Retain the verified master tree before accepting child TELs one by one.
        self.store.acceptBatch((), published=batch, sitStore=state.tree.store)
        state.tree = self._committedSit(state.tuid, state.mainRoot)
        self.sitStates[master] = state
        self.sitProofs.update(proofs)
        self.store.acceptBatch(batch.children)
        return state

    def ingestSitTel(self, rip, updates, *, sitProofs):
        """Verify and accept one child TEL using its published SIT proofs.

        Supply the complete child TEL prefix and one proof per event. This
        path needs neither the other children nor a local copy of the SIT.
        The caller is responsible for obtaining the latest published head.

        Returns:
            RegStateRecord: verified state of the supplied child TEL head.
        """
        updates = tuple(sorted(updates, key=lambda event: event.sn))
        events = (rip, *updates)
        proofs = {}
        for event in events:
            proof = sitProofs.get(event.said)
            if not isinstance(proof, regeventing.SitEventProof):
                raise ValidationError(f"missing SIT proof for child event {event.said}")
            proofs[event.said] = proof
        if len({proof.master.said for proof in proofs.values()}) != 1:
            raise ValidationError("child TEL proofs must name one master registry")
        priorProof = self.sitProofs.get(rip.said)
        if (priorProof is not None and
                priorProof.master.said != proofs[rip.said].master.said):
            raise ConfigurationError("selected child TEL changes its SIT master")

        record = regeventing.vet(rip, updates, db=self.hby.db, sitProofs=proofs)
        head = self.store.headEvent(rip.said)
        if head is not None and head.sn > record.sn:
            raise ConfigurationError("selected child TEL is older than its accepted head")
        self.store.acceptBatch(events, proofs=proofs)
        self.sitProofs.update(proofs)
        return record

    def processEscrows(self):
        """Retry queued escrow work for every managed registry.

        Parameters:
            None

        Returns:
            None
        """
        for reg in self.regs.values():
            reg.processEscrows()

    def close(self):
        """Close the underlying registry storage backend.

        Parameters:
            None

        Returns:
            None

        Raises:
            ClosedError: if the registry backend has already been closed.
        """
        if not self.store.opened:
            raise ClosedError("attempt to close unopened registry store")
        self.store.close()


class Registry:
    """Transaction-state registry backed by the ACDC registry stores."""

    def __init__(self, hab, store, name="test", regk=None):
        """Create one local registry state machine bound to a habitat.

        Parameters:
            hab (Hab): controlling habitat for this registry.
            store (RegistryStore): storage adapter for registry events, anchors,
                and escrows.
            name (str): local alias for the registry.
            regk (str | None): registry identifier when reopening or attaching to
                an existing registry state.

        Returns:
            None
        """
        self.hab = hab
        self.store = store
        self.name = name
        # Registry remains the public facade, but the TEL event state machine
        # now lives in the private regeventing engine.
        self._eventer = regeventing._RegEventer(hab=hab,
                                                store=store,
                                                regk=regk)

    @property
    def regk(self):
        # Surface the engine's current registry binding through the legacy API.
        return self._eventer.regk

    @regk.setter
    def regk(self, regk):
        self._eventer.regk = regk

    @property
    def regd(self):
        # Surface the engine's current accepted TEL head SAID.
        return self._eventer.regd

    @regd.setter
    def regd(self, regd):
        self._eventer.regd = regd

    @property
    def head(self):
        """Return the SAID of the current accepted head event.

        Returns:
            Saider | None: SAID of the current accepted head event, or None when
                the registry has no accepted head yet.
        """
        return self._eventer.head

    @property
    def sn(self):
        """Return the sequence number of the current accepted head event.

        Returns:
            int: accepted head sequence number, or ``-1`` when the registry has
                not committed any event yet.
        """
        return self._eventer.sn

    @property
    def regser(self):
        """Return the accepted registry inception event when available.

        Returns:
            SerderACDC | None: accepted ``rip`` event, or None when inception has
                not been committed yet.
        """
        return self._eventer.regser

    def processEvent(self, serder):
        """Store one registry event and commit it when anchor and order allow.

        Parameters:
            serder (SerderACDC): candidate registry event to process. Supported
                ilks are ``rip`` and ``bup``.

        Returns:
            bool: True when the event is accepted immediately or was already
                accepted idempotently. False when the event is stored but left
                in escrow because its anchor or prior ordering prerequisites are
                not yet satisfied.

        Raises:
            ValidationError: if the event type is unsupported, belongs to a
                different registry, conflicts with an existing committed event,
                has an invalid inception sequence number, or names an invalid
                prior event.
        """
        # Delegate TEL ingestion to the shared local event engine.
        return self._eventer.processEvent(serder)
              
    def processEscrows(self):
        """Retry missing-anchor and out-of-order escrows for this registry.

        Parameters:
            None

        Returns:
            None
        """
        # Keep the public entrypoint here while the actual replay workflow
        # lives beside the rest of the TEL engine in regeventing.py.
        self._eventer.processEscrows()

    def anchorMsg(self, said, number=None, diger=None):
        """Validate and record the KEL anchor for one stored registry event.

        Parameters:
            said (str): SAID of the stored registry event to anchor.
            number (Number | None): optional sequence number of the sealing KEL
                event. Must be supplied together with ``diger``. When both are
                omitted, the local KEL is searched for a sealing event that
                matches this registry event.
            diger (Diger | None): optional digest of the sealing KEL event.
                Must be supplied together with ``number``. When both are
                omitted, the local KEL is searched for a sealing event that
                matches this registry event.

        Returns:
            bool: True when the validated anchor allows the event to commit
                immediately, False when the event remains queued behind an
                unmet prior-event dependency.

        Raises:
            ValidationError: if the event is unknown, if only one of
                ``number``/``diger`` is supplied, or if the supplied anchor
                does not validate against the controlling habitat's KEL.
        """
        # Preserve the existing public API while delegating anchor handling to
        # the shared local event engine.
        return self._eventer.anchorMsg(said, number=number, diger=diger)

    def make(self, **kwa):
        """Create and stage a registry inception event for this registry.

        Parameters:
            **kwa: keyword arguments forwarded to ``messaging.regcept``.

        Returns:
            SerderACDC: created ``rip`` event staged until a sealing KEL event
                is later validated with ``anchorMsg``.
        """
        serder = messaging.regcept(israid=self.hab.pre, **kwa)
        self.processEvent(serder)
        return serder

    def blind(self, acdc, state, **kwa):
        """Create and stage one blindable registry state update event.

        Parameters:
            acdc (SerderACDC): valid transaction-state ACDC whose registry
                identifier and issuer must match this registry and its
                controlling habitat.
            state (str): logical state represented by the blindable update.
            **kwa: keyword arguments forwarded to ``Blinder.blind`` and
                ``messaging.blindate``. Keys used to build a blinder are removed
                from ``kwa`` before the message event is created. Blinders are
                always derived internally for this update; passing ``blinder``
                explicitly is not supported.

        Returns:
            tuple: ``(blinder, serder)`` where ``blinder`` is the generated
                ``Blinder`` instance and ``serder`` is the created ``bup``
                event staged until a sealing KEL event is later validated with
                ``anchorMsg``.

        Raises:
            ConfigurationError: if the registry has not yet committed an
                accepted inception/head event, if ``acdc`` is not a valid
                ``SerderACDC``, if the ACDC does not belong to this registry or
                controlling habitat, or if an unsupported explicit ``blinder``
                argument is supplied.
            MissingSchemaError: if the ACDC's external schema is unavailable.
            FailedSchemaValidationError: if the ACDC violates its schema.
        """
        # Blind issuance remains a Registry method for callers, but the staged
        # frontier walk and TEL event creation now live in regeventing.py.
        return self._eventer.blind(acdc=acdc, state=state, **kwa)

    def present(self, grant, state="presented", **kwa):
        """Create a blinded registry update binding a grant message SAID."""
        # Delegate event construction to this registry's TEL engine.
        return self._eventer.present(grant=grant, state=state, **kwa)

    def vacate(self, **kwa):
        """Create a vacuous update that leaves the prior registry state in force."""
        # Delegate vacuous event construction to the TEL engine.
        return self._eventer.vacate(**kwa)


class Registrar:
    """Small facade for V2 registry inception and blindable state updates."""

    def __init__(self, rgy):
        """Create a caller-facing registry helper around a Regery.

        Parameters:
            rgy (Regery): managed registry environment used to resolve and
                operate on registries.

        Returns:
            None
        """
        self.rgy = rgy

    def _registry(self, registry):
        """Resolve a registry object from an instance, key, or local name.

        Parameters:
            registry (Registry | str): registry instance, registry key, or local
                registry alias.

        Returns:
            Registry: resolved registry instance.

        Raises:
            ConfigurationError: if the supplied registry reference cannot be
                resolved.
        """
        if isinstance(registry, Registry):
            return registry
        if registry in self.rgy.regs:
            return self.rgy.regs[registry]
        reg = self.rgy.registryByName(registry)
        if reg is None:
            raise ConfigurationError(f"unknown registry {registry}")
        return reg

    def makeRegistry(self, name, prefix, **kwa):
        """Create and register a named registry for one local habitat.

        Parameters:
            name (str): local alias for the registry.
            prefix (str): qb64 AID prefix of the controlling habitat.
            **kwa: keyword arguments forwarded to ``Regery.makeRegistry``.

        Returns:
            Registry: newly created managed registry.
        """
        return self.rgy.makeRegistry(name=name, prefix=prefix, **kwa)

    def issue(self, registry, acdc, state="issued", **kwa):
        """Create one blindable registry update through the facade.

        Parameters:
            registry (Registry | str): registry instance, key, or local alias.
            acdc (SerderACDC): transaction-state ACDC whose registry identifier
                and issuer must match the target registry and its controller.
            state (str): target logical state for the update.
            **kwa: keyword arguments forwarded to ``Registry.blind``.

        Returns:
            tuple: ``(blinder, serder)`` where ``blinder`` is the created
                ``Blinder`` and ``serder`` is the created ``bup`` event.

        Raises:
            MissingSchemaError: if the ACDC's external schema is unavailable.
            FailedSchemaValidationError: if the ACDC violates its schema.
        """
        reg = self._registry(registry)
        return reg.blind(acdc=acdc, state=state, **kwa)

    def privateHead(self, master, registry):
        """Read the issuer's latest local event, including unpublished work.

        Parameters:
            master (Registry | str): master registry, key, or local alias.
            registry (Registry | str): child or master registry to inspect.

        Returns:
            tuple: ``(event, published)``. ``event`` is the latest staged or
                accepted TEL event, or ``None`` if none exists. ``published``
                is True only when that event is accepted and included in a
                finalized batch. The event remains blinded; this method does
                not disclose its logical state.

        Raises:
            ConfigurationError: if either registry is unmanaged, belongs to
                another issuer, or has an ambiguous staged TEL frontier.
        """
        master = self._registry(master)
        reg = self._registry(registry)
        if (self.rgy.regs.get(master.regk) is not master or
                self.rgy.regs.get(reg.regk) is not reg or
                reg.hab.pre != master.hab.pre):
            raise ConfigurationError("bulk registry must belong to the master issuer")

        event = reg._eventer._effectiveFrontier()
        if event is None:
            event = self.rgy.store.event(reg.regk)  # staged inception
        state = self.rgy._bulkStates.get(master.regk)
        published = False
        if event is not None and state is not None:
            accepted = self.rgy.store.seqEvent(reg.regk, event.sn)
            published = (state.publishedHeads.get(reg.regk, -1) >= event.sn and
                         accepted is not None and accepted.said == event.said)
        return event, published

    def publishedTel(self, master, registry, sn=0):
        """Read accepted TEL events without exposing a pending bulk batch.

        Parameters:
            master (Registry | str): master registry, key, or local alias.
            registry (Registry | str): child or master registry to read.
            sn (int): first sequence number to return, inclusive.

        Returns:
            tuple[SerderACDC, ...]: events from ``sn`` through the last
                published sequence number, or an empty tuple if none are
                published. Publication heads are held in memory.

        Raises:
            ValidationError: if ``sn`` is not a nonnegative integer.
            ConfigurationError: if the registry is not managed by the master
                issuer or its published TEL history is incomplete.
        """
        master = self._registry(master)
        reg = self._registry(registry)
        if (self.rgy.regs.get(master.regk) is not master or
                self.rgy.regs.get(reg.regk) is not reg or
                reg.hab.pre != master.hab.pre):
            raise ConfigurationError("bulk registry must belong to the master issuer")
        if isinstance(sn, bool) or not isinstance(sn, int) or sn < 0:
            raise ValidationError("published TEL sequence number must be nonnegative")

        state = self.rgy._bulkStates.get(master.regk)
        last = state.publishedHeads.get(reg.regk) if state is not None else None
        if last is None or sn > last:
            return ()
        events = tuple(self.rgy.store.seqEvent(reg.regk, on)
                       for on in range(sn, last + 1))
        if any(event is None for event in events):
            raise ConfigurationError("published TEL prefix is incomplete")
        return events

    def publishedSitProof(self, master, eventSaid):
        """Return an inclusion proof for one published child TEL event.

        The proof is restored from the finalized batch on reopening and can
        be paired with ``publishedTel`` for a selected child registry.
        """
        master = self._registry(master)
        if self.rgy.regs.get(master.regk) is not master:
            raise ConfigurationError("bulk master is not managed by this registrar")
        state = self.rgy._bulkStates.get(master.regk)
        event = self.rgy.store.event(eventSaid)
        if state is None or event is None:
            return None
        regid = event.sad.get('rd') or event.said
        accepted = self.rgy.store.seqEvent(regid, event.sn)
        if (state.publishedHeads.get(regid, -1) < event.sn or
                accepted is None or accepted.said != eventSaid):
            return None
        proof = self.rgy.sitProofs.get(eventSaid)
        return proof if proof is not None and proof.master.said == master.regk else None

    def publishedBulk(self, master, updateSaid):
        """Read the signed reply for a finalized master registry update.

        Parameters:
            master (Registry | str): master registry, key, or local alias.
            updateSaid (str): SAID of the batch's master ``bup`` event.

        Returns:
            bytes | None: signed reply with the master blinder and SIT leaf
                attachments, or ``None`` if the batch is not published. Child
                TEL event bodies are retrieved separately with
                ``publishedTel``. Published streams survive reopening.

        Raises:
            ConfigurationError: if the master is not managed by this registrar.
        """
        master = self._registry(master)
        if self.rgy.regs.get(master.regk) is not master:
            raise ConfigurationError("bulk master is not managed by this registrar")
        state = self.rgy._bulkStates.get(master.regk)
        batch = state.batches.get(updateSaid) if state is not None else None
        return batch.stream if batch is not None else None

    def publishedBatches(self, master, afterMasterSn=0):
        """Return complete finalized SIT batches after a master TEL sequence.

        The cursor is exclusive and belongs to the master TEL. Each batch
        includes child TEL bodies and the signed SIT disclosure, so a caller
        can deliver it without reading unpublished registry storage.

        Parameters:
            master (Registry | str): managed master registry, key, or alias.
            afterMasterSn (int): last master update sequence already received.

        Returns:
            tuple[PublishedBatch, ...]: finalized batches in master TEL order.

        Raises:
            ConfigurationError: if the master is not managed here.
            ValidationError: if the cursor is not a nonnegative integer.
        """
        master = self._registry(master)
        if self.rgy.regs.get(master.regk) is not master:
            raise ConfigurationError("bulk master is not managed by this registrar")
        if isinstance(afterMasterSn, bool) or not isinstance(afterMasterSn, int) or afterMasterSn < 0:
            raise ValidationError("master batch cursor must be nonnegative")
        state = self.rgy._bulkStates.get(master.regk)
        if state is None:
            return ()
        return tuple(sorted((batch for batch in state.batches.values()
                             if batch.event.sn > afterMasterSn),
                            key=lambda batch: batch.event.sn))

    def bulkStatus(self, master, updateSaid):
        """Read one issuer batch's in-memory progress by master update SAID.

        Returns ``None`` for an unknown update, ``awaiting-anchor`` while its
        issuer KEL seal is missing, ``anchored`` once the seal is visible, or
        ``published`` after finalization. An anchored batch can still await
        witness finality; only ``finalizeBulk`` makes it public.

        Parameters:
            master (Registry | str): managed master registry, key, or alias.
            updateSaid (str): SAID of the staged or published master ``bup``.

        Returns:
            BulkStatus | None: phase and pending BulkBatch, or ``None`` when
                the update is unknown. Published work has no pending batch.

        Raises:
            ConfigurationError: if the master is not managed here.
        """
        master = self._registry(master)
        if self.rgy.regs.get(master.regk) is not master:
            raise ConfigurationError("bulk master is not managed by this registrar")
        pending = self.rgy._bulkPending.get(master.regk)
        if pending is not None and pending[0].event.said == updateSaid:
            batch = pending[0]
            try:
                regeventing.vetAnchor(batch.event, db=self.rgy.hby.db,
                                       issuer=master.hab.pre)
            except MissingAnchorError:
                return BulkStatus(phase="awaiting-anchor", batch=batch)
            return BulkStatus(phase="anchored", batch=batch)
        state = self.rgy._bulkStates.get(master.regk)
        if state is not None and updateSaid in state.batches:
            return BulkStatus(phase="published", batch=None)
        return None

    def stageBulk(self, master, events, *, tuid=None):
        """Prepare one batch without changing the published TEL view.

        Insert child event SAIDs into the batch SIT and an isolated main SIT,
        then stage a master ``bup`` binding the batch root. The committed SIT
        stays at its prior root until ``finalizeBulk``.

        Parameters:
            master (Registry | str): anchored master registry, key, or alias.
            events (Iterable[SerderACDC]): staged child ``rip`` or ``bup``
                events in TEL order, all controlled by the master issuer.
            tuid (Noncer | str | None): SIT identifier for the first batch.
                Later batches reuse it; a supplied value must match.

        Returns:
            BulkBatch: staged master update, child events, SIT roots and
                attachments, blinder, and KEL seal for the issuer to anchor.

        Raises:
            ConfigurationError: if the master is unanchored, has another
                pending update, or does not follow the current SIT frontier.
            ValidationError: if the batch is empty or its child events are
                invalid, out of order, or already in the SIT.
        """
        # Retrieve the master registry
        master = self._registry(master)

        # Validate the master registry
        if self.rgy.regs.get(master.regk) is not master:
            raise ConfigurationError("bulk master is not managed by this registrar")
        if isinstance(tuid, Noncer):
            tuid = tuid.qb64
        if master.regk in self.rgy._bulkPending:
            raise ConfigurationError("bulk master already has a pending batch")
        if master.head is None:
            raise ConfigurationError("bulk master registry must be anchored")
        if master._eventer._effectiveFrontier().said != master.regd:
            raise ConfigurationError("bulk master already has a staged update")
        events = tuple(events)
        if not events:
            raise ValidationError("bulk batch requires child registry events")

        prior = self.rgy._bulkStates.get(master.regk)
        if prior is None and master.sn != 0:
            raise ConfigurationError("new SIT requires a master at inception")
        if prior is not None and (prior.head != master.regd or
                                  tuid is not None and
                                  Noncer(nonce=tuid).qb64 != prior.tree.tuider.qb64):
            raise ConfigurationError("bulk batch does not follow the master SIT head or TUID")
        tuid = prior.tree.tuider.qb64 if prior else Noncer(nonce=tuid).qb64
        if prior is None:
            if (any(state.tree.tuid == tuid for state in self.rgy._bulkStates.values()) or
                    any(state.tuid == tuid for state in self.rgy.sitStates.values())):
                raise ConfigurationError("different masters share a SIT tree identifier")
            if any(pending[0].tuid == tuid for pending in self.rgy._bulkPending.values()):
                raise ConfigurationError("different masters share a SIT tree identifier")
        updateTree = Siter(tuid=tuid)
        # A pending batch reads committed parts but holds its edits off disk.
        mainTree = Siter(tuid=tuid,
                         store=_StagedSitStore(self.rgy.baser.sits))
        if prior is not None:
            mainTree.root = prior.tree.root

        # Walk child TEL order, allowing consecutive updates in one batch.
        pending = {}
        for event in events:
            regid = event.sad.get("rd") or event.said
            reg = self.rgy.regs.get(regid)
            if (reg is None or regid == master.regk or
                    reg.hab.pre != master.hab.pre or
                    self.rgy.store.event(event.said) is None):
                raise ValidationError("bulk child must be a staged registry of the master issuer")
            if event.ilk == Ilks.rip:
                regeventing.vetRip(event)
                if reg.head is not None or regid in pending:
                    raise ValidationError("bulk child inception is already accepted")
                for otherMaster, (otherBatch, _) in self.rgy._bulkPending.items():
                    if otherMaster != master.regk and any(
                            (child.sad.get("rd") or child.said) == regid
                            for child in otherBatch.children):
                        raise ValidationError(
                            "bulk child inception is pending under another master")
            elif event.ilk == Ilks.bup:
                regeventing.vetUpdate(event, self.rgy.store.event(regid))
                priorEvent = pending.get(regid)
                if priorEvent is None:
                    if prior is None or regid not in prior.publishedHeads:
                        raise ValidationError(
                            "bulk child update has no inception in this master SIT")
                    priorEvent = self.rgy.store.seqEvent(
                        regid, prior.publishedHeads[regid])
                    acceptedHead = self.rgy.store.headEvent(regid)
                    if (priorEvent is None or acceptedHead is None or
                            acceptedHead.said != priorEvent.said):
                        raise ConfigurationError(
                            "bulk child TEL advanced outside its master SIT")
                if (priorEvent is None or event.sn != priorEvent.sn + 1 or
                        event.sad["p"] != priorEvent.said):
                    raise ValidationError("bulk child update does not follow its accepted TEL")
            else:
                raise ValidationError("bulk batch contains an unsupported TEL event")
            if updateTree.insert(info=Noncer(nonce=event.said)) is None:
                raise ValidationError("bulk batch repeats a SIT leaf")
            pending[regid] = event

        # The master binds this update's root. Its BoundState also binds the
        # main tree root after inserting these leaves.
        updateRoot = updateTree.root.said.qb64
        for event in events:
            if mainTree.insert(info=Noncer(nonce=event.said)) is None:
                raise ValidationError("bulk batch repeats a SIT leaf")
        mainRoot = mainTree.root.said.qb64
        blindkwa = dict(bound=True, bsn=0, bd=mainRoot) if prior else {}
        blinder, update = master._eventer._blind(
            target=updateRoot, state="updated" if prior else "created", **blindkwa)
        seal = dict(i=master.regk, s=update.sad["n"], d=update.said)
        batch = BulkBatch(master=master, event=update, blinder=blinder,
                          children=events, updateRoot=updateRoot,
                          mainRoot=mainRoot, tuid=tuid, seal=seal,
                          priorHead=prior.head if prior else None)
        self.rgy._bulkPending[master.regk] = (batch, mainTree)
        return batch

    def finalizeBulk(self, batch):
        """Commit and publish a staged batch after verifying its KEL anchor.

        Recreate only this batch's SIT from its leaves, verify its root and
        master blinder, and require the issuer's KEL seal before accepting the
        master and child TEL events. Persist the staged main SIT parts and the
        signed publication record.

        Parameters:
            batch (BulkBatch): batch returned by ``stageBulk`` in this process,
                after the issuer has anchored ``batch.seal`` in its KEL.

        Returns:
            tuple: ``(reply, stream)`` where ``reply`` is the signed reply
                serder and ``stream`` includes its CESR attachments.

        Raises:
            ValidationError: if the batch or its anchor is invalid.
            ConfigurationError: if the batch is no longer pending or its TEL
                or SIT frontier has changed.
            MisanchorError: if child leaves do not match the committed SIT root.
            MissingAnchorError: if the master KEL seal is not yet available.
        """
        if not isinstance(batch, BulkBatch):
            raise ValidationError("finalizeBulk requires a staged BulkBatch")

        master = batch.master
        pending = self.rgy._bulkPending.get(master.regk)
        if pending is None or pending[0] is not batch:
            raise ConfigurationError("bulk batch is not pending in this process")

        mainTree = pending[1]
        prior = self.rgy._bulkStates.get(master.regk)
        if (prior.head if prior else None) != batch.priorHead:
            raise ConfigurationError("master SIT frontier changed before bulk finality")
        previousHead = prior.head if prior else master.regk
        if master.regd not in (previousHead, batch.event.said):
            raise ConfigurationError("master TEL advanced beyond the published SIT")
        if (self.rgy.regs.get(master.regk) is not master or
                self.rgy.store.event(batch.event.said) is None or
                batch.event.sad.get("rd") != master.regk):
            raise ValidationError("bulk batch no longer matches its staged events")

        # Validate the master bup event
        target, state = regeventing.vetBlind(batch.blinder,
                                             blid=batch.event.sad["b"])
        if target != batch.updateRoot or state != ("updated" if prior else "created"):
            raise ValidationError("bulk master disclosure does not bind the batch root")

        if (mainTree.tuider.qb64 != batch.tuid or
                mainTree.root.said.qb64 != batch.mainRoot):
            raise ValidationError("bulk master disclosure has the wrong cumulative root")
        if prior is None and batch.blinder.clan is not BlindState:
            raise ValidationError("bulk master disclosure has the wrong cumulative root")
        if prior is not None and (batch.blinder.clan is not BoundState or
                                  batch.blinder.bsn != 0 or
                                  batch.blinder.bd != batch.mainRoot):
            raise ValidationError("bulk master disclosure has the wrong cumulative root")

        updateTree = Siter(tuid=batch.tuid, code=Diger(qb64=batch.updateRoot).code)
        for event in batch.children:
            said = event.said
            if updateTree.insert(info=Noncer(nonce=said)) is None:
                raise ValidationError("bulk batch repeats a SIT leaf")
        if updateTree.root.said.qb64 != batch.updateRoot:
            raise MisanchorError("bulk leaves do not reproduce the batch root")
        for event in batch.children:
            regid = event.sad.get("rd") or event.said
            stored = self.rgy.store.event(event.said)
            if (self.rgy.regs.get(regid) is None or stored is None or
                    stored.raw != event.raw):
                raise MisanchorError("bulk child event is absent from its staged SIT")

        # The master KEL seal and disclosed root authenticate the whole batch.
        anchor = regeventing.vetAnchor(batch.event, db=self.rgy.hby.db,
                                       issuer=master.hab.pre)
        rip = self.rgy.store.seqEvent(master.regk, 0)
        updates = tuple(self.rgy.store.seqEvent(master.regk, sn)
                        for sn in range(1, batch.event.sn)) + (batch.event,)
        if rip is None or any(update is None for update in updates):
            raise ConfigurationError("bulk master TEL is incomplete")
        regeventing.vetBinds(rip, updates, db=self.rgy.hby.db,
                             blinders=[batch.blinder], target=batch.updateRoot,
                             controller=master.hab.pre)

        sitProofs = {}
        for event in batch.children:
            path, included = mainTree.prove(info=Noncer(nonce=event.said),
                                            full=False)
            if included is not True:
                raise ConfigurationError("finalized SIT child has no inclusion proof")
            sitProofs[event.said] = regeventing.SitEventProof(
                path=tuple(path), master=rip, updates=updates,
                blinder=batch.blinder)

        response = reply(pre=master.hab.pre, route="/sedi/bulk/create",
                         data=dict(rd=master.regk, d=batch.event.said,
                                   sn=batch.event.sad["n"], tuid=batch.tuid),
                         version=Vrsn_2_0)
        kever = master.hab.kever
        tsgs = [(kever.prefixer, Number(sn=kever.lastEst.s),
                 Diger(qb64=kever.lastEst.d),
                 master.hab.sign(ser=response.raw, indexed=True))]
        header = Treeage(tab=Tagger(tag=Tabs.tree), tuid=updateTree.tuider,
                         root=updateTree.root.said)
        tabs = (header, *(Infoage(tab=Tagger(tag=Tabs.info),
                                 info=Noncer(nonce=event.said))
                          for event in batch.children))
        stream = messagize(response, tsgs=tsgs,
                           bonds=[SealSource(s=batch.event.sad["n"], d=batch.event.said),
                                  batch.blinder.crew],
                           tabs=[tabs], gvrsn=Vrsn_2_0)

        # Commit the master and children before exposing any of them publicly.
        number, diger = Number(num=anchor[0]), Diger(qb64=anchor[1])
        master.anchorMsg(batch.event.said, number=number, diger=diger)
        for event in batch.children:
            regid = event.sad.get("rd") or event.said
            self.rgy.regs[regid]._eventer._acceptSitEvent(event)

        publishedHeads = dict(prior.publishedHeads) if prior else {}
        publishedHeads[master.regk] = batch.event.sn
        for event in batch.children:
            publishedHeads[event.sad.get("rd") or event.said] = event.sn
        batches = dict(prior.batches) if prior else {}
        published = PublishedBatch(
            rip=rip, event=batch.event, children=batch.children,
            stream=bytes(stream))
        self.rgy.store.acceptBatch((), published=published,
                                   sitStore=mainTree.store)
        batches[batch.event.said] = published
        self.rgy._bulkStates[master.regk] = _BulkState(
            tree=self.rgy._committedSit(batch.tuid, batch.mainRoot),
            head=batch.event.said,
            publishedHeads=publishedHeads, batches=batches)
        self.rgy.sitProofs.update(sitProofs)
        del self.rgy._bulkPending[master.regk]
        return response, stream

    def present(self, registry, grant, state="presented", **kwa):
        """Bind a grant message SAID in an issuee-controlled registry."""
        # Resolve an instance, registry key, or local alias.
        reg = self._registry(registry)
        # Build the presentation update through the resolved registry.
        return reg.present(grant=grant, state=state, **kwa)

    def vacate(self, registry, **kwa):
        """Append a vacuous blinded update through the public facade."""
        # Resolve an instance, registry key, or local alias.
        reg = self._registry(registry)
        # Build the vacuous update through the resolved registry.
        return reg.vacate(**kwa)
