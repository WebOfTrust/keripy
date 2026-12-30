# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.delegate module

"""
import argparse
from ordered_set import OrderedSet as oset

from hio.base import doing
from hio.help import ogler


from ...common import setupHby, Parsery, parseVersion

from ....app import (GroupHab, HaberyDoer, MailboxDirector,
                     WitnessInquisitor, WitnessReceiptor,
                     Counselor, Multiplexor, Notifier,
                     Poster, grouping, delegating)
from ....kering import Ilks, Kinds, TraitDex, Vrsn_1_0

from ....core import Number, Diger, Saider, Prefixer, SerderKERI, NumDex, Parser
from ....help import helping
from ....peer import Exchanger


logger = ogler.getLogger()

parser = argparse.ArgumentParser(description='Confirm success delegate event (icp or rot) and gather and '
                                             'propagate witness receipts.',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: confirm(args))
parser.add_argument('--alias', '-a', help='human readable alias for the new identifier prefix', required=True)
parser.add_argument("--interact", "-i", help="anchor the delegation approval in an interaction event.  "
                                             "Default is to use a rotation event.", action="store_true")
parser.add_argument("--auto", "-Y", help="auto approve any delegation request non-interactively", action="store_true")
parser.add_argument("--require-dnd", help="decline any delegated inception whose configuration traits do not "
                                          "include DND, so the delegate cannot delegate onward",
                    action="store_true")
parser.add_argument("--authenticate", '-z', help="Prompt the controller for authentication codes for each witness",
                    action='store_true')
parser.add_argument('--code', help='<Witness AID>:<code> formatted witness auth codes.  Can appear multiple times',
                    default=[], action="append", required=False)
parser.add_argument('--code-time', help='Time the witness codes were captured.', default=None, required=False)
parser.add_argument('--version', default=None, required=False, type=parseVersion,
                    help='KERI protocol version for the delegation approval event, such as 1.0 or 2.0')


def traitSummary(ked):
    """Returns a printable summary of the configuration traits in an event.

    Reads the event rather than the Kever because Kever.config keeps only EstOnly and DoNotDelegate
    out of the `c` field and drops the rest, and a delegator approving a delegated inception needs
    to see everything it is anchoring -- including traits this version does not interpret. DID is
    the live example: it is defined in TraitCodex and read nowhere else in the source.

    Parameters:
        ked (dict): key event dict of the delegated event awaiting approval

    Returns:
        str: one line per recognized trait, plus a line naming any others

    """
    cnfg = ked.get("c") or []  # rotations have no `c` field at all; traits are inception only
    known = (("Establishment Only", TraitDex.EstOnly),
             ("Do Not Delegate", TraitDex.DoNotDelegate))

    lines = [f"  {label}: {code in cnfg}" for label, code in known]
    if others := [trait for trait in cnfg if trait not in [code for _, code in known]]:
        lines.append(f"  Other traits: {', '.join(others)}")

    return "\n".join(lines)


def confirm(args):
    """

    Parameters:
        args(Namespace): parsed arguements namespace object

    """
    name = args.name
    base = args.base
    bran = args.bran
    alias = args.alias
    interact = args.interact
    auto = args.auto
    authenticate = args.authenticate
    codes = args.code
    codeTime = args.code_time
    version = args.version
    requireDnD = args.require_dnd

    confirmDoer = ConfirmDoer(name=name, base=base, alias=alias, bran=bran, interact=interact, auto=auto,
                              authenticate=authenticate, codes=codes, codeTime=codeTime, version=version,
                              requireDnD=requireDnD)

    doers = [confirmDoer]
    return doers


class ConfirmDoer(doing.DoDoer):
    def __init__(self, name, base, alias, bran, interact=False, auto=False, authenticate=False, codes=None,
                 codeTime=None, version=None, requireDnD=False):
        self.version = version
        self.requireDnD = requireDnD
        self.declined = set()  # SAIDs already announced as declined; see .declineForDnD
        hby = setupHby(name=name, base=base, bran=bran, version=self.version)
        self.hbyDoer = HaberyDoer(habery=hby)  # setup doer
        self.witq = WitnessInquisitor(hby=hby)
        self.postman = Poster(hby=hby, version=self.version, kind=Kinds.json)
        self.counselor = Counselor(hby=hby, version=self.version, kind=Kinds.json)
        self.notifier = Notifier(hby=hby)
        self.mux = Multiplexor(hby=hby, notifier=self.notifier)
        self.authenticate = authenticate
        self.codes = codes if codes is not None else []
        self.codeTime = codeTime

        exc = Exchanger(hby=hby, handlers=[])
        delegating.loadHandlers(hby=hby, exc=exc, notifier=self.notifier)
        grouping.loadHandlers(exc=exc, mux=self.mux)

        self.eventKwargs = dict(version=self.version, gvrsn=self.version) if self.version is not None else {}
        kwa = dict(version=self.version, gvrsn=self.version, kind=Kinds.json) if self.version is not None else dict(kind=Kinds.json)
        self.mbx = MailboxDirector(hby=hby, topics=['/receipt', '/multisig', '/replay', '/delegate'],
                                               exc=exc, **kwa)
        doers = [self.hbyDoer, self.witq, self.postman, self.counselor, self.mbx]
        self.toRemove = list(doers)
        doers.extend([doing.doify(self.confirmDo)])

        self.alias = alias
        self.hby = hby
        self.interact = interact
        self.auto = auto
        super(ConfirmDoer, self).__init__(doers=doers)

    def declineForDnD(self, ked, said):
        """Returns True if --require-dnd is set and this delegated inception lacks DND.

        Announces the refusal once per event rather than on every pass. .confirmDo polls
        the delegation escrow on each tock and declining leaves the entry where it is, so
        announcing every time would spin the console for as long as the request sits
        there. The interactive path avoids that by blocking on input() and --auto avoids
        it by always approving; this is the only path that neither blocks nor resolves.

        Parameters:
            ked (dict): key event dict of the delegated event awaiting approval
            said (str): qb64 digest of that event, used to announce only once

        Returns:
            bool: True means skip this request

        """
        if not self.requireDnD:
            return False

        # Config traits are inception only, so a delegated rotation has none to require.
        if ked.get("t") not in (Ilks.dip,):
            return False

        if TraitDex.DoNotDelegate in (ked.get("c") or []):
            return False

        if said not in self.declined:
            self.declined.add(said)
            print(f"Declining delegation inception request from {ked.get('i')}: "
                  f"--require-dnd is set and the event does not carry "
                  f"{TraitDex.DoNotDelegate}.")

        return True

    def _addAuthorizerSeal(self, pre, edig, anchorSn, anchorSaid):
        """Save the authorizer (delegator) event seal of the anchoring IXN event for an approved delegation."""
        edig = edig.encode("utf-8")
        sner = Number(num=anchorSn, code=NumDex.Huge)
        diger = Diger(qb64=anchorSaid)
        self.hby.db.aess.pin(keys=(pre, edig), val=(sner, diger))

    def _processEvent(self, pre, edig, eserder, anchorSn, anchorSaid):
        """Process the DIP or DRT event so it appears in the delegator's hby.kevers."""
        committed = self.hby.db.kels.getLast(keys=pre, on=eserder.sn)
        if committed == eserder.said:
            return

        edig = edig.encode("utf-8")
        sigers = self.hby.db.sigs.get(keys=(pre, edig))
        wigers = self.hby.db.wigs.get(keys=(pre, edig))
        sner = Number(num=anchorSn, code=NumDex.Huge)
        saider = Saider(qb64=anchorSaid)
        self.hby.kvy.processEvent(serder=eserder, sigers=sigers, wigers=wigers, delsner=sner,
                                      delsger=saider, local=True)

    def confirmDo(self, tymth, tock=0.0, **kwa):
        """
        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock (float): injected initial tock value

        Returns:
            doifiable Doist compatible generator method
        """
        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)
        kwa = dict(version=self.version, gvrsn=self.version, kind=Kinds.json) if self.version is not None else {}

        while True:
            esc = self.escrowed()
            for pre, sn, edig in esc:
                if (eserder := self.hby.db.evts.get(keys=(pre, edig))) is None:
                    continue

                ilk = eserder.sad["t"]
                if ilk in (Ilks.dip,):
                    typ = "inception"
                    delpre = eserder.sad["di"]

                elif ilk in (Ilks.drt,):
                    typ = "rotation"
                    dkever = self.hby.kevers[eserder.pre]
                    delpre = dkever.delpre

                else:
                    continue

                if delpre in self.hby.prefixes:
                    hab = self.hby.habs[delpre]

                    # Configuration traits are inception only, so a delegated rotation has none to
                    # show and none to require.
                    inceptive = ilk in (Ilks.dip,)

                    if self.declineForDnD(eserder.sad, edig):
                        continue

                    if self.auto:
                        approve = True
                    else:
                        traits = f"Config traits:\n{traitSummary(eserder.sad)}\n" if inceptive else ""
                        yn = input(f"Delegation {typ} request from {eserder.pre}.\n{traits}Accept [Y|n]? ")
                        approve = yn in ('', 'y', 'Y')

                    if not approve:
                        continue

                    if isinstance(hab, GroupHab):
                        aids = hab.smids

                        anchor = dict(i=eserder.ked["i"], s=eserder.snh, d=eserder.said)
                        if self.interact:
                            msg = hab.interact(data=[anchor], **self.eventKwargs)
                        else:
                            print("Confirm does not support rotation for delegation approval with group multisig")
                            continue

                        serder = SerderKERI(raw=msg)
                        exn, atc = grouping.multisigInteractExn(ghab=hab, aids=aids, ixn=bytearray(msg),
                                                                version=Vrsn_1_0, kind=Kinds.json)
                        local = Parser(version=exn.pvrsn).parse(ims=bytearray(exn.raw + atc),
                                                                framed=True,
                                                                processive=False)[0]
                        self.mux.exc.logEvent(serder=local.serder, pathed=local.ptds,
                                              tsgs=local.tsgs, cigars=local.cigars,
                                              essrs=local.essrs)
                        self.mux.add(local.serder)
                        others = list(oset(hab.smids + (hab.rmids or [])))
                        others.remove(hab.mhab.pre)

                        for recpt in others:  # send notification to other participants as a signalling mechanism
                            self.postman.send(src=hab.mhab.pre, dest=recpt, topic="multisig", serder=exn,
                                              attachment=atc)

                        prefixer = Prefixer(qb64=hab.pre)
                        sner = Number(num=serder.sn, code=NumDex.Huge)  # maybe serder.sner instead so not Huge
                        diger = Diger(qb64b=serder.saidb)
                        self.counselor.start(ghab=hab, prefixer=prefixer, number=sner, diger=diger)

                        while True:
                            saider = self.hby.db.cgms.get(keys=(prefixer.qb64, sner.qb64))
                            if saider is not None:
                                break

                            yield self.tock

                        print(f"Delegate {eserder.pre} {typ} event committed.")

                        # TODO: once both delegables and misfit escrows are automated then refactor
                        #   the following direct removal to instead rely on normal escrow processing.
                        self.hby.db.delegables.rem(keys=(pre, sn), val=edig)
                        self._addAuthorizerSeal(pre, edig, anchorSn=serder.sn, anchorSaid=serder.said)
                        self._processEvent(pre=pre, edig=edig, eserder=eserder, anchorSn=serder.sn, anchorSaid=serder.said)
                        self.remove(self.toRemove)
                        return True

                    else:
                        cur = hab.kever.sner.num

                        anchor = dict(i=eserder.ked["i"], s=eserder.snh, d=eserder.said)
                        if self.interact:
                            hab.interact(data=[anchor], framed=True, **self.eventKwargs)
                        else:
                            hab.rotate(data=[anchor], framed=True, **self.eventKwargs)

                        auths = {}
                        if self.authenticate:
                            codeTime = helping.fromIso8601(
                                self.codeTime) if self.codeTime is not None else helping.nowIso8601()
                            for arg in self.codes:
                                (wit, code) = arg.split(":")
                                auths[wit] = f"{code}#{codeTime}"

                            for wit in hab.kever.wits:
                                if wit in auths:
                                    continue
                                code = input(f"Entire code for {wit}: ")
                                auths[wit] = f"{code}#{helping.nowIso8601()}"

                        witDoer = WitnessReceiptor(hby=self.hby, auths=auths)
                        self.extend(doers=[witDoer])
                        self.toRemove.append(witDoer)
                        yield self.tock

                        if hab.kever.wits:
                            witDoer.msgs.append(dict(pre=hab.pre, sn=cur+1))
                            while not witDoer.cues:
                                _ = yield self.tock

                        print(f'Delegator Prefix  {hab.pre}')
                        print(f'\tDelegate {eserder.pre} {typ} Anchored at Seq. No.  {hab.kever.sner.num}')

                        # wait for confirmation of fully committed event
                        if eserder.pre in self.hby.kevers:
                            self.witq.query(src=hab.pre, pre=eserder.pre, sn=eserder.sn, **kwa)

                            while self.hby.kevers[eserder.pre].sn < eserder.sn:
                                yield self.tock

                            print(f"Delegate {eserder.pre} {typ} event committed.")
                        else:  # It should be an inception event then...
                            wits = [werfer.qb64 for werfer in eserder.berfers]
                            self.witq.query(src=hab.pre, pre=eserder.pre, sn=eserder.sn, wits=wits,
                                            **kwa)

                            while eserder.pre not in self.hby.kevers:
                                yield self.tock

                            print(f"Delegate {eserder.pre} {typ} event committed.")

                        # TODO: once both delegables and misfit escrows are automated then refactor
                        #   the following direct removal to instead rely on normal escrow processing.
                        self.hby.db.delegables.rem(keys=(pre, sn), val=edig)
                        self._addAuthorizerSeal(pre, edig, anchorSn=hab.kever.sn, anchorSaid=hab.kever.serder.said)
                        self._processEvent(pre=pre, edig=edig, eserder=eserder,
                                           anchorSn=hab.kever.sn, anchorSaid=hab.kever.serder.said)
                        self.remove(self.toRemove)
                        return True

                yield self.tock

            yield self.tock

    def escrowed(self):
        esc = []
        for (pre, sn), edig in self.hby.db.delegables.getTopItemIter():
            esc.append((pre, sn, edig))
        return esc
