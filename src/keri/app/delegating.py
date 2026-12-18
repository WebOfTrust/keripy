# -*- encoding: utf-8 -*-
"""
KERI
keri.app.delegating module

module for enveloping and forwarding KERI message
"""

from hio.base import doing
from hio.help import ogler

from .agenting import WitnessInquisitor, Receiptor, WitnessPublisher
from .forwarding import Poster
from .habbing import GroupHab

from ..kering import ValidationError, Version, Vrsn_1_0, Kinds, MissingEntryError, SerializeError
from ..core import Number, Diger, Seqner, Serder, SerderKERI, NumDex, Parser, exchange
from ..peer import specialExchange
from ..peer.exchanging import serializeParsedSubstream

logger = ogler.getLogger()


class Anchorer(doing.DoDoer):
    """Anchorer subclass of DoDoer
    Sends messages to Delegator of an identifier and wait for the anchoring event to
    be processed to ensure the inception or rotation event has been approved by the delegator.

    Removes all Doers and exits as Done once the event has been anchored.

    """

    def __init__(self, hby, proxy=None, auths=None, version=None, kind=None, **kwa):
        """
        Initialize Anchorer.

        Parameters:
            hby (Habery): local controller database for this Anchorer
            proxy (Hab): optional proxy Habitat to use for sending messages
            auths (list[str]): TOTP authentication codes to send to witnesses to authorize event receipting
        """
        self.hby = hby
        self.version = version
        self.kind = kind if kind is not None else Kinds.json
        self.postman = Poster(hby=hby, version=self.version, kind=self.kind)
        self.witq = WitnessInquisitor(hby=hby)
        self.witDoer = Receiptor(hby=self.hby)
        self.publishers = dict()
        self.proxy = proxy
        self.auths = auths

        super(Anchorer, self).__init__(doers=[self.witq, self.witDoer, self.postman, doing.doify(self.escrowDo)], **kwa)

    def delegation(self, pre, sn=None, proxy=None, auths=None, version=None):
        """
        Add witness publishers by prefix and send delegation event to witnesses and place event on
        the delegation partial witness escrow.

        Parameters:
            pre (str): qb64 identifier prefix of delegated identifier
            sn (int): optional sequence number of event to anchor, defaults to latest event
            proxy (Hab): optional proxy Habitat to use for sending messages
            auths (list[str]): TOTP authentication codes to send to witnesses to authorize event receipting
            version (Versionage | None): optional explicit framing version for the delegated event message
        """
        if pre not in self.hby.habs:
            raise ValidationError(f"{pre} is not a valid local AID for delegation")

        if proxy is not None:
            self.proxy = proxy

        self.publishers[pre] = WitnessPublisher(hby=self.hby)
        # load the hab of the delegated identifier to anchor
        hab = self.hby.habs[pre]
        delpre = hab.kever.delpre  # get the delegator identifier
        if delpre not in hab.kevers:
            raise ValidationError(f"delegator {delpre} not found, unable to process delegation")

        sn = sn if sn is not None else hab.kever.sner.num
        self.auths = auths if auths is not None else self.auths

        # load the event and signatures
        evt = hab.msgOwnEvent(sn=sn, gvrsn=version if version is not None else self.version)

        # Send exn message for notification purposes
        srdr = SerderKERI(raw=evt)
        self.witDoer.msgs.append(dict(pre=pre, sn=srdr.sn, auths=self.auths))
        self.hby.db.dpwe.pin(keys=(srdr.pre, srdr.said), val=srdr)

    def complete(self, prefixer, number, diger=None):
        """ Check for completed delegation for the specific delegation event

        Parameters:
            prefixer (Prefixer): qb64 identifier prefix of event to check
            number (Number.huge): number of event to check
            diger (Diger): optional digest of event to verify

        Returns:
            bool: True if delegation protocol is complete, False otherwise
        """
        cdiger = self.hby.db.cdel.get(keys=prefixer.qb64b, on=number.sn)
        if not cdiger:
            return False
        else:
            if diger and (cdiger.qb64 != diger.qb64):
                raise ValidationError(f"invalid delegation protocol escrowed event {cdiger.qb64}-{diger.qb64}")

        return True

    def escrowDo(self, tymth, tock=1.0, **kwa):
        """ Process escrows of delegation events waiting to be completed.

        Steps involve:
           1. Sending local event with sig to other participants
           2. Waiting for signature threshold to be met.
           3. If elected and delegated identifier, send complete event to delegator
           4. If delegated, wait for delegator's anchored seal
           5. If elected, send event to witnesses and collect receipts.
           6. Otherwise, wait for fully receipted event

        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock (float): injected initial tock value.  Default to 1.0 to slow down processing
        """
        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        while True:
            self.processEscrows()
            yield 0.5

    def processEscrows(self):
        """Process delegation escrows"""
        self.processPartialWitnessEscrow()
        self.processUnanchoredEscrow()
        self.processWitnessPublication()

    def processUnanchoredEscrow(self):
        """
        Process escrow of unanchored delegation events.  Message processing will send this local
        controller's event to witnesses.
        """
        for (pre, said), serder in self.hby.db.dune.getTopItemIter():  # delegated unanchored escrow
            kever = self.hby.kevers[pre]
            dkever = self.hby.kevers[kever.delpre]

            seal = dict(i=serder.pre, s=serder.snh, d=serder.said)
            if dserder := self.hby.db.fetchLastSealingEventByEventSeal(dkever.prefixer.qb64, seal=seal):
                sner = Number(num=dserder.sn, code=NumDex.Huge)
                diger = Diger(qb64b=dserder.saidb)
                self.hby.db.aess.pin(keys=(kever.prefixer.qb64b, kever.serder.saidb),
                                     val=(sner, diger))  # authorizer event seal (delegator/issuer)

                # Move to escrow waiting for witness receipts
                logger.info(f"Delegation approval received, {serder.pre} confirmed, publishing to my witnesses")
                self.publishDelegator(pre)
                self.hby.db.dpub.put(keys=(pre, said), val=serder)
                self.hby.db.dune.rem(keys=(pre, said))


    def processPartialWitnessEscrow(self):
        """
        Process escrow of delegated events that do not have a full complement of receipts
        from witnesses yet.  When receipting is complete, remove from escrow and cue up a message
        that the event is complete.

        """
        for (pre, said), serder in self.hby.db.dpwe.getTopItemIter():  # group partial witness escrow
            kever = self.hby.kevers[pre]
            seqner = Seqner(sn=serder.sn)

            # Load all the witness receipts we have so far
            wigers = self.hby.db.wigs.get(keys=(pre, serder.said))
            if len(wigers) == len(kever.wits):  # We have all of them, this event is finished
                if len(kever.wits) > 0:
                    witnessed = False
                    for cue in self.witDoer.cues:
                        if cue["pre"] == serder.pre and cue["sn"] == seqner.sn:
                            witnessed = True
                    if not witnessed:
                        continue
                logger.info(f"Witness receipts complete, waiting for delegation approval.")
                if pre not in self.hby.habs:
                    continue

                hab = self.hby.habs[pre]
                delpre = hab.kever.delpre  # get the delegator identifier
                dkever = hab.kevers[delpre]  # and the delegator's kever
                smids = []

                if isinstance(hab, GroupHab):
                    phab = hab.mhab
                    smids = hab.smids
                elif self.proxy is not None:
                    phab = self.proxy
                else:
                    raise ValidationError("no proxy to send messages for delegation")

                try:
                    evt = hab.db.cloneEvtMsg(pre=serder.pre, fn=0, dig=serder.said,
                                             version=serder.pvrsn)
                except (MissingEntryError, SerializeError) as ex:
                    logger.debug("Problem cloning message=\n%s\n", serder.pretty())
                    raise

                srdr = SerderKERI(raw=evt)
                exn, atc = delegateRequestExn(phab, delpre=delpre, evt=bytes(evt), aids=smids,
                                              version=self.postman.version, kind=self.kind)

                logger.info(
                    "Sending delegation request exn for %s from %s to delegator %s", srdr.ilk, phab.pre, delpre)
                logger.debug("Delegation request=\n%s\n", exn.pretty())
                self.postman.send(hab=phab, dest=hab.kever.delpre, topic="delegate", serder=exn, attachment=atc)

                del evt[:srdr.size]
                logger.info("Sending delegation event %s from %s to delegator %s", srdr.ilk, phab.pre, delpre)
                logger.debug("Delegated inception=\n%s\n", srdr.pretty())
                self.postman.send(hab=phab, dest=delpre, topic="delegate", serder=srdr, attachment=evt)

                seal = dict(i=srdr.pre, s=srdr.snh, d=srdr.said)
                kwa = dict(version=self.version, gvrsn=self.version, kind=self.kind) if self.version is not None else {}
                self.witq.query(hab=phab, pre=dkever.prefixer.qb64, anchor=seal, **kwa)

                self.hby.db.dpwe.rem(keys=(pre, said))
                self.hby.db.dune.pin(keys=(srdr.pre, srdr.said), val=srdr)

    def processWitnessPublication(self):
        """
        Process escrow of partially signed delegation events.  Message processing waits for
        publication to the witnesses to complete then completes the delegation.
        """
        for (pre, said), serder in self.hby.db.dpub.getTopItemIter():  # group partial witness escrow
            if pre not in self.publishers:
                continue

            publisher = self.publishers[pre]

            if not publisher.idle or not publisher.cues:
                continue

            self.remove([publisher])
            del self.publishers[pre]

            self.hby.db.dpub.rem(keys=(pre, said))
            self.hby.db.cdel.put(keys=pre, on=serder.sn, val=Diger(qb64=serder.said))

    def publishDelegator(self, pre):
        """Publish the delegation event to my witnesses."""
        if pre not in self.publishers:
            return

        publisher = self.publishers[pre]
        hab = self.hby.habs[pre]
        self.extend([publisher])
        for msg in hab.db.cloneDelegation(hab.kever):
            publisher.msgs.append(dict(pre=hab.pre, msg=bytes(msg)))


def loadHandlers(hby, exc, notifier):
    """ Load handlers for the peer-to-peer delegation protocols

    Parameters:
        hby (Habery): Database and keystore for environment
        exc (Exchanger): Peer-to-peer message router
        notifier (Notifier): Outbound notifications

    """
    delreq = DelegateRequestHandler(hby=hby, notifier=notifier)
    exc.addHandler(delreq)


class DelegateRequestHandler:
    """
    Handler for multisig group inception notification EXN messages

    """
    resource = "/delegate/request"

    def __init__(self, hby, notifier):
        """

        Parameters:
            hby (Habery) database environment for this handler
            notifier (str) notifier for converting delegate request exn messages to controller notifications

        """
        self.hby = hby
        self.notifier = notifier

    def handle(self, serder, attachments=None, nests=None):
        """  Do route specific processsing of delegation request messages

        Parameters:
            serder (Serder): Serder of the exn delegation request message
            attachments (list): list of tuples of pather, CESR SAD path attachments to the exn event
            nests (list | None): parsed V2 nested substreams carrying the delegated event

        """

        src = serder.pre
        pay = serder.ked['a']

        delpre = pay["delpre"]
        if delpre not in self.hby.habs:
            logger.error(f"invalid delegate request message, no local delpre for evt=: {pay}")
            return

        if serder.pvrsn.major == Vrsn_1_0.major:
            ked = serder.ked['e']["evt"]
        else:
            if not nests or len(nests) != 1:
                logger.error("invalid delegate request message, expected one nested "
                             "substream, got %s", len(nests) if nests else 0)
                return
            nserder = nests[0]["serder"] if isinstance(nests[0], dict) else nests[0].serder
            if nserder.said != pay.get("evt"):
                logger.error("invalid delegate request message, nested event said=%s "
                             "does not match evt=%s", nserder.said, pay.get("evt"))
                return
            ked = nserder.ked

        data = dict(
            src=src,
            r='/delegate/request',
            delpre=delpre,
            ked=ked
        )
        if "aids" in pay:
            data["aids"] = pay["aids"]

        self.notifier.add(attrs=data)


def delegateRequestExn(hab, delpre, evt, aids=None, version=None, gvrsn=None, kind=None):
    """
    Create a /delegate/request exn. A V1 exn embeds the event in the `e` field.
    A V2 (default) exn carries the event's SAID at `a.evt` and the signed event
    as one nested attachment substream.

    Parameters:
        hab (Hab): database environment of sender
        delpre (str): qb64 AID of delegator
        evt (bytes): serialized and signed event requiring delegation approval
        aids (list | None): list of multisig AIDs participating
        version (Versionage | None): exn protocol and framing version, defaults to Version (2.0)
        gvrsn (Versionage | None): attachment genus version of evt, defaults to
            the event's own genus or protocol version
        kind (str | None): serialization kind, defaults to JSON

    Returns:
        tuple: ``(exn, ims)`` where ``exn`` is the delegation request exchange
            message serder and ``ims`` is the endorsed attachment stream
        """
    data = dict(
        delpre=delpre,
    )

    embeds = dict(
        evt=evt
    )

    if aids is not None:
        data["aids"] = aids

    version = version if version is not None else Version
    kind = kind if kind is not None else Kinds.json

    if version.major == Vrsn_1_0.major:
        exn, _ = specialExchange(sender=hab.pre,
                                 route=DelegateRequestHandler.resource,
                                 modifiers=dict(),
                                 attributes=data,
                                 embeds=embeds,
                                 version=Vrsn_1_0,
                                 kind=kind)
        ims = hab.endorse(serder=exn, last=False, framed=True, gvrsn=version)
        del ims[:exn.size]

        return exn, ims

    child = Serder(raw=evt)
    childGvrsn = (gvrsn if gvrsn is not None
                  else child.gvrsn if child.gvrsn else child.pvrsn)

    # Bind the delegated event by SAID in the signed outer payload
    data["evt"] = child.said

    # Parse the signed event without processing to recover body and attachments
    parsed = Parser(version=childGvrsn).parse(ims=bytearray(evt), framed=True,
                                              processive=False)
    if not parsed or len(parsed) != 1:
        raise ValueError("Expected one delegate request payload stream")
    nest = serializeParsedSubstream(parsed[0], gvrsn=childGvrsn)

    exn = exchange(sender=hab.pre,
                   route=DelegateRequestHandler.resource,
                   modifiers=dict(),
                   attributes=data,
                   version=version,
                   gvrsn=version,
                   kind=kind)
    ims = hab.endorse(serder=exn, last=False, framed=False, gvrsn=version,
                      nests=[nest])
    exn = SerderKERI(raw=ims)

    return exn, bytearray(ims[exn.size:])
