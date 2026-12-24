# -*- encoding: utf-8 -*-
"""
kraming module - KRAM (KERI Request Authentication Mechanism) implementation

This module implements Full KRAM, a strict monotonic timed cache for preventing
replay attacks in KERI. The last request from any client is cached inside a
sliding time window. A new request must both have a strictly later datetime
than the cached request and must be inside the host time window.

Full KRAM employs a strictly monotonically ordered timeliness cache to protect
from replay attacks. It includes protection from retrograde attacks on the
receiver's clock.
"""
from collections import namedtuple, defaultdict
from dataclasses import dataclass, astuple

from ordered_set import OrderedSet as oset

from hio.base import doing
from hio.help import ogler


from .coring import Verser, Prefixer, Diger, Dater, Number
from .indexing import Siger
from .eventing import verifySigs

from ..kering import (KramConfigurationError, KramError,
                      MissingSenderKeyStateError, MissingAuthAttachmentError,
                      Ilks, Vrsn_2_0)
from ..help import helping
from ..recording import CacheTypeRecord, MsgCacheRecord, TxnMsgCacheRecord


logger = ogler.getLogger()


@dataclass(frozen=True)
class AuthTypeCodex:
    """AuthTypeCodex is codex of KRAM authentication type code strings.

    Only provide defined codes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works.
    """
    AttachedSealReference: str = 'asr'  # Attached seal reference. Short lag window.
    AttachedSignatureSingleKey: str = 'assk'  # Attached single-key signature. Short lag window.
    AttachedSignatureMultiKey: str = 'asmk'  # Attached multi-key signature. Long lag window. Accumulates sigs.

    def __iter__(self):
        return iter(astuple(self))

AuthTypes = AuthTypeCodex()

SigVerifyResult = namedtuple("SigVerifyResult", "verified sigers stale_tsgs")
"""Result of _verifyAttachedSigs dispatching.

Fields:
    verified (bool): True if at least one signature verified
    sigers (list[Siger]): verified Siger instances (empty for cigars)
    stale_tsgs (list[tuple]): tsgs entries of the form
        (prefixer, number, sdiger, vsigers) whose (number, sdiger) references
        a past establishment event and whose signatures verified against that
        historical key state. Not counted toward the current threshold.
        These quads are removed from kwa['tsgs'] and are not forwarded
        to downstream processMsg dispatch (scrubbed in
        Kramer._scrubSameSenderPriorEventTsgs).
        Empty when no such tsgs verified historically.
        Non-auth DB storage skips sender-addressed tsgs when writing
        kramTSGS (see :meth:`Kramer._storeNonAuthAttachments`).

Key state ref and tholder are derivable from the sender's kever
(current key state) and are not included here. Callers that need
them should construct directly from kever.lastEst.s, kever.lastEst.d,
and kever.tholder. Signing keys change only at establishment events,
so the key state ref names the last establishment event rather than
the last event of any kind.
"""


class Kramer:
    """KRAM (KERI Request Authentication Mechanism) processor.

    Implements Full KRAM timeliness cache for replay attack prevention in KERI.
    Manages authentication of messages via attached seals and signatures, enforcing
    strictly monotonic ordering and sliding time windows.

    The Kramer processes incoming messages through denial lists and cache logic,
    validating authentication attachments (seal references or signatures) and
    enforcing timeliness constraints based on configurable cache types. Supports
    both non-transactioned (message-ID-based) and transactioned (exchange-ID-based)
    message flows.

    Attributes:
        db: Database instance providing KRAM cache tables
        cf: Configuration provider for KRAM settings
        cues (list): Output queue for keystate retrieval notifications
        enabled (bool): Whether KRAM is enabled
        denials (list): Compacted denial strings for exempted messages
        fullDenials (list): Raw denial configurations
    """
    OobiDenials = (
        [[2, 0], Ilks.rpy, "/end/role"],
        [[2, 0], Ilks.rpy, "/loc/scheme"],
        [[2, 0], Ilks.rpy, "/decl/"],
    )

    def __init__(self, db, cf=None, cues=None):
        self.db = db
        self.cf = cf if cf else None

        # Define cues
        self.cues = cues if cues is not None else []

        # Load config once at init, inject into runtime state
        config = self.cf.get() if self.cf is not None else {}
        kram = config.get('kram', {})

        self._enabled = kram.get('enabled', False)

        fullDenials = kram.get('denials', [])
        if self._enabled:
            fullDenials = self._mergeOobiDenials(fullDenials)

        self._fullDenials = fullDenials
        self._denials = self._compactDenials(self._fullDenials)

        self._kramCTYPCf = kram.get('caches', {})
        self._populateCtyp(self._kramCTYPCf)

        # Staged accept-window increases (see changeConfig, reconcileConfig)
        self._pending = {}

    @classmethod
    def _mergeOobiDenials(cls, fullDenials):
        """Add built-in OOBI denial exemptions unless config already covers them.

        OOBI endpoint discovery replies rely on BADA acceptance rather than
        KRAM replay protection, so V2 service-endpoint reply routes must bypass
        ``kramit`` even when KRAM is enabled.
        """
        merged = list(fullDenials)
        compact = cls._compactDenials(merged)

        for denial in cls.OobiDenials:
            bcompact = cls._compactDenials([denial])[0]
            if any(bcompact.startswith(cdenial) for cdenial in compact):
                continue
            merged.append(list(denial))
            compact.append(bcompact)

        return merged

    def _parseValidateCtyp(self, key, val):
        """Parse and validate one cache-type tuple from config.

        Parameters:
            key (str): cache-type key expression
            val (list|tuple): (d, sl, ll, xl, psl, pll, pxl)

        Returns:
            CacheTypeRecord: validated cache-type record

        Raises:
            KramConfigurationError: if tuple cannot be parsed or violates constraints
        """
        try:
            record = CacheTypeRecord(*map(int, val))
        except Exception as e:
            raise KramConfigurationError(
                f"Invalid cache configuration for {key}, {val}: {e}")

        if record.d < 0:
            raise KramConfigurationError(
                f"Cache type {key}: d must be >= 0, got {record.d}")
        if not (record.sl > 0 and record.sl <= record.ll <= record.xl):
            raise KramConfigurationError(
                f"Cache type {key}: require 0 < sl <= ll <= xl, "
                f"got sl={record.sl} ll={record.ll} xl={record.xl}")
        if record.psl < record.sl:
            raise KramConfigurationError(
                f"Cache type {key}: psl must be >= sl, got psl={record.psl} sl={record.sl}")
        if record.pll < record.ll:
            raise KramConfigurationError(
                f"Cache type {key}: pll must be >= ll, got pll={record.pll} ll={record.ll}")
        if record.pxl < record.xl:
            raise KramConfigurationError(
                f"Cache type {key}: pxl must be >= xl, got pxl={record.pxl} xl={record.xl}")

        return record

    def _validateCtypConfig(self, ctypCf):
        """Validate all cache-type tuples and return parsed records."""
        records = {}
        for key, val in ctypCf.items():
            records[key] = self._parseValidateCtyp(key, val)
        return records

    def _populateCtyp(self, ctypCf):
        """Prepopulate ctyp cache with configured values.

        Validates each cache-type tuple against KRAM spec constraints before pinning.
        Raises KramConfigurationError if any constraint is violated.

        Parameters:
            ctypCf (dict): cache-type config key -> list of (d, sl, ll, xl, psl, pll, pxl)
        """
        for key, record in self._validateCtypConfig(ctypCf).items():
            self.db.kramCTYP.pin(key, record)

    @staticmethod
    def _compactDenials(fullDenials):
        """Compact raw denials into strings of the form Mmm.iii.route

        Where:
            Mmm = three-character base64 version from Verser.verToB64
            iii = three-character ilk (message type), may be empty
            route = route string, may be empty

        A trailing period is kept when route is absent to distinguish
        partial denials (version-only or version+ilk) from full ones.

        Parameters:
            fullDenials (list): raw denials [[major, minor], ilk, route]

        Returns:
            list: compact denial strings
        """
        compact = []
        for denial in fullDenials:
            try:
                vrsn, ilk, route = denial
                major, minor = vrsn
                verB64 = Verser.verToB64(major=major, minor=minor)
                parts = [verB64]
                if ilk:
                    parts.append(ilk)
                if route:
                    parts.append(route)
                compact.append(".".join(parts) + ("" if route else "."))
            except Exception as e:
                raise KramConfigurationError(f"Invalid denial for {denial}: {e}")
        return compact

    @property
    def enabled(self):
        return self._enabled

    @property
    def fullDenials(self):
        """Returns raw denials list from config.
        Each denial is [[major, minor], ilk, route]
        OOBIs routes /end/role and /loc/scheme are automatically added to the list when KRAM is enabled.
        """
        return self._fullDenials

    @property
    def denials(self):
        """Returns compacted denials as strings of the form Mmm.iii.route"""
        return self._denials

    @staticmethod
    def denial(serder):
        """Returns compacted denial string for serder.

        Parameters:
            serder (SerderKERI): message instance
        """
        return f"{Verser.verToB64(version=serder.pvrsn)}.{serder.ilk}.{serder.route}"


    def _fetchCacheType(self, msgType, route):
        """Fetch the most specific matching cache-type entry.

        Uses Komer.getTopItemIter to scan the message-type branch of the kramCTYP
        database in a single LMDB cursor pass. The cursor positions at the
        first key >= msgType and iterates forward through all keys sharing
        the msgType prefix. Among matches, the most specific key (longest
        match against the message vector) is selected.

        Cascade specificity:
            1. msgType.R.route  (type + route, most specific)
            2. msgType          (type only)
            3. ~                (default catchall, separate lookup)

        Parameters:
            msgType (str): message ilk (qry, rpy, exn, etc.)
            route (str): message route string

        Returns:
            CacheTypeRecord: matching cache-type record

        Raises:
            KramError: if no matching cache-type entry found
        """
        bestRec = None
        exactRoute = f"{msgType}.R.{route}" if route else None

        # Single cursor scan of the msgType branch
        for keys, rec in self.db.kramCTYP.getTopItemIter(keys=msgType):
            key = self.db.kramCTYP.sep.join(keys)  # rejoin tuple to string
            if exactRoute and key == exactRoute:
                return rec  # exact type+route match, most specific
            elif key == msgType:
                bestRec = rec  # type-only match, keep as candidate

        if bestRec is not None:
            return bestRec

        # Fall back to default catchall
        rec = self.db.kramCTYP.get("~")
        if rec is not None:
            return rec

        raise KramError(f"No cache-type entry found for "
                               f"msgType={msgType}, route={route}")


    @staticmethod
    def _hasSeals(senderId, kwa):
        """Check if kwa contains seal reference attachments from the sender.

        Two attachment types qualify for KRAM seal-based authentication:

        sscs (seal source couples) are (number, diger) tuples that
        implicitly reference the sender's own KEL. Always qualify.

        ssts (seal source triples) are (prefixer, number, diger) tuples
        where the prefixer can point to any entity's KEL. Only qualify
        when prefixer.qb64 == senderId (i.e., the sender is sealing
        in their own KEL). Non-matching ssts are not dropped, they
        remain in kwa for downstream forwarding (e.g., ACDC credential
        anchoring) but do not contribute to KRAM authentication.

        tdcs (typed digest seal couples) contain protocol/version info
        and a digest but lack the event reference components (prefix,
        sequence number) needed to locate a specific event in the
        sender's KEL. Do not qualify.

        Parameters:
            senderId (str): sender AID prefix (qb64)
            kwa (dict): parser exts / attachment dict (read-only here)

        Returns:
            bool: True if KRAM-applicable seal reference attachments present
        """
        if kwa.get('sscs'):
            return True
        for prefixer, number, diger in kwa.get('ssts', []):
            if prefixer.qb64 == senderId:
                return True
        return False


    @staticmethod
    def _hasSigs(senderId, kwa):
        """Check if kwa contains signature attachments applicable to sender.

        Bare sigers always count. For cigars, lsgs, and tsgs, only entries
        matching senderId are considered. No keystate check is performed
        here since the kever is not yet available at the call site.

        Parameters:
            senderId (str): qb64 of sender AID
            kwa (dict): parser exts / attachment dict (read-only here)

        Returns:
            bool: True if applicable signature attachments present
        """
        if kwa.get('sigers'):
            return True
        for cigar in kwa.get('cigars', []):
            if cigar.verfer.qb64 == senderId:
                return True
        for prefixer, sigers in kwa.get('lsgs', []):
            if prefixer.qb64 == senderId:
                return True
        for prefixer, number, sdiger, sigers in kwa.get('tsgs', []):
            if prefixer.qb64 == senderId:
                return True
        return False

    @staticmethod
    def _normalizeSenderSeals(senderId, kwa):
        """Move sender-matching seal source triples (ssts) into sscs couples.

        ssts entries are (prefixer, number, diger). When
        prefixer.qb64 == senderId, the triple carries the same seal
        reference as an sscs (number, diger) couple. Copying those triples
        into sscs and dropping them from ssts matches _validateSenderSeal
        candidate ordering (all sscs first, then sender-matching ssts) and
        leaves only non-sender triples in ssts for non-auth forwarding / escrow.

        Parameters:
            senderId (str): message sender AID (qb64)
            kwa (dict): parser attachment keyword arguments
        """
        ssts = kwa.get('ssts')
        if not ssts:
            return
        keep = []
        moved = []
        for triple in ssts:
            prefixer, number, diger = triple
            if prefixer.qb64 == senderId:
                moved.append((number, diger))
            else:
                keep.append(triple)
        if not moved:
            return
        kwa.setdefault('sscs', []).extend(moved)
        if keep:
            kwa['ssts'] = keep
        else:
            kwa.pop('ssts', None)

    @staticmethod
    def _normalizeSenderTlsgs(senderId, kwa):
        """Move sender-matching last-sig groups (lsgs) into sigers.

        Each lsgs entry is (prefixer, sigers). When prefixer.qb64 ==
        senderId, those signatures are authenticators for this message in
        the same way as bare sigers; folding them into sigers and removing
        them from lsgs leaves only groups for other prefixers in lsgs for
        non-auth forwarding / escrow.

        Parameters:
            senderId (str): message sender AID (qb64)
            kwa (dict): parser attachment keyword arguments; ``sigers`` must
                exist (``kramit`` ensures this before calling).
        """
        lsgs = kwa.get('lsgs', [])
        scrub = []
        for prefixer, sigers in lsgs:
            if prefixer.qb64 == senderId:
                kwa['sigers'].extend(sigers)
                scrub.append((prefixer, sigers))
        if scrub:
            for pair in scrub:
                lsgs.remove(pair)
        if not lsgs:
            kwa.pop('lsgs', None)

    def _normalizeCurrentSenderTsgs(self, senderId, kever, kwa):
        """Fold sender-matching current-key trans last-sig groups into sigers.

        Each tsgs entry is (prefixer, number, sdiger, sigers). When
        prefixer.qb64 == senderId and (number, sdiger) references the
        sender's current establishment event, those sigers are also added
        to ``sigers`` so _hasSigs and signature auth paths see them.

        Unlike :meth:`_normalizeSenderTlsgs`, matching quads are **not**
        removed from ``tsgs``; downstream exn/rpy handling still needs the
        full transferable-signature groups on the message.

        Parameters:
            senderId (str): message sender AID (qb64)
            kever (Kever): sender's Kever (current key state)
            kwa (dict): parser attachment keyword arguments; ``sigers`` must
                exist (``kramit`` ensures this before calling).
        """
        tsgs = kwa.get('tsgs', [])
        cur_sn = kever.lastEst.s
        cur_said = kever.lastEst.d
        for prefixer, number, sdiger, sigers in tsgs:
            if prefixer.qb64 != senderId:
                continue
            if number.sn == cur_sn and sdiger.qb64 == cur_said:
                kwa['sigers'].extend(sigers)
        if not tsgs:
            kwa.pop('tsgs', None)

    def _resolveAuthType(self, msg, kwa, kever, hasSealRef, hasSigs, senderId):
        """Resolve authentication type, validating seal exactly once for
        "both attached" case.

        For the "both attached" case (seal refs AND signatures present),
        seal validation is attempted here as part of type resolution
        (cheaper than sig verification). If valid, auth type resolves to
        AttachedSealReference with sealValidated=True so the caller skips
        re-validation. If invalid, falls back to signature auth type
        based on key list cardinality.

        Parameters:
            msg (SerderKERI): message being authenticated
            kwa (dict): keyword arguments from parser exts dict
            kever (Kever): sender's Kever instance
            hasSealRef (bool): True if seal reference attachments present
            hasSigs (bool): True if signature attachments present
            senderId (str): sender AID prefix (qb64)

        Returns:
            tuple: (authType, sealValidated) where authType is an
                AuthTypeCodex value (or None) and sealValidated is True
                if the seal was already validated during resolution
        """
        if hasSealRef and not hasSigs:
            return AuthTypes.AttachedSealReference, False

        if hasSigs and not hasSealRef:
            if len(kever.verfers) == 1:
                return AuthTypes.AttachedSignatureSingleKey, False
            return AuthTypes.AttachedSignatureMultiKey, False

        if hasSealRef and hasSigs:
            sealValid = self._validateSenderSeal(msg, senderId, kwa)

            if sealValid:
                return AuthTypes.AttachedSealReference, True
            if len(kever.verfers) == 1:
                return AuthTypes.AttachedSignatureSingleKey, False
            return AuthTypes.AttachedSignatureMultiKey, False

        return None, False

    @staticmethod
    def _isNewerMdt(newMdtMs, cachedMdtIso):
        """Return True when incoming mdt is strictly newer than cached mdt."""
        try:
            cachedMdtMs = helping.fromIso8601(cachedMdtIso).timestamp() * 1000
        except Exception:
            return False
        return newMdtMs > cachedMdtMs

    def _scrubSameSenderPriorEventTsgs(self, msg, senderId, kever, kwa):
        """Drop sender-matching non-current establishment tsgs from ``kwa``.

        Per KRAM PR #1788: "Decided on scrubbing same-sender prior-event tsgs
        since they cannot be used for authentication, and we do not have a
        known use case at the moment. If someone comes up with a reason we
        should be forwarding prior-event tsgs, we can adjust this logic."

        Other-prefix tsgs quads are unchanged. For each sender-matching
        quad whose (sn, said) is not the sender's current establishment event,
        the quad is removed from kwa. When the referenced event exists in
        the KEL and signatures verify against that event's keys, the verified
        quad is appended to the returned list (for SigVerifyResult.stale_tsgs
        only); it is still not left in kwa.

        Parameters:
            msg (SerderKERI): message being authenticated
            senderId (str): message sender AID (qb64)
            kever (Kever): sender's Kever (current key state)
            kwa (dict): parser attachment dict; ``tsgs`` mutated in place

        Returns:
            list: ``stale_tsgs`` tuples
                (prefixer, number, sdiger, vsigers) for historically verified
                non-current sender quads (may be empty)
        """
        stale_tsgs = []
        tsgs = kwa.get('tsgs', [])
        if not tsgs:
            return stale_tsgs

        cur_sn = kever.lastEst.s
        cur_said = kever.lastEst.d
        new_tsgs = []
        for quad in tsgs:
            prefixer, number, sdiger, sigers = quad
            if prefixer.qb64 != senderId:
                new_tsgs.append(quad)
                continue
            if number.sn == cur_sn and sdiger.qb64 == cur_said:
                new_tsgs.append(quad)
                continue

            sdig = self.db.kels.getLast(keys=senderId, on=number.sn)
            if sdig is not None and sdig == sdiger.qb64:
                if (evtSerder := self.db.evts.get(keys=(senderId, sdiger.qb64))) is not None:
                    vsigers, _ = verifySigs(
                        raw=msg.raw, sigers=list(sigers),
                        verfers=evtSerder.verfers)
                    if vsigers:
                        stale_tsgs.append((prefixer, number, sdiger, vsigers))
            # Same-sender non-current quads are never forwarded in kwa.
        kwa['tsgs'] = new_tsgs
        if not kwa['tsgs']:
            kwa.pop('tsgs', None)
        return stale_tsgs

    def _scrubFailedVerification(self, senderId, kever, kwa, verified):
        """Drop sender-side pool signatures from kwa that did not verify.

        verified is the set of Siger.qb64 values that verified
        against the sender's current establishment keys. Non-sender lsgs
        and tsgs rows are unchanged. Sender-matching tsgs quads that
        reference a non-current establishment event are dropped entirely
        (not forwarded).

        Parameters:
            senderId (str): message sender AID (qb64)
            kever (Kever): sender's Kever (current establishment ref)
            kwa (dict): attachment dict; mutated in place
            verified (set[str]): qb64 of signatures that verified
        """
        kwa['sigers'][:] = [s for s in kwa['sigers'] if s.qb64 in verified]

        if kwa.get('lsgs'):
            newtsgs = []
            for prefixer, sigers in kwa['lsgs']:
                if prefixer.qb64 != senderId:
                    newtsgs.append((prefixer, sigers))
                else:
                    filtered = [s for s in sigers if s.qb64 in verified]
                    if filtered:
                        newtsgs.append((prefixer, filtered))
            kwa['lsgs'] = newtsgs
            if not kwa['lsgs']:
                kwa.pop('lsgs', None)

        curSn = kever.lastEst.s
        curSaid = kever.lastEst.d
        if kwa.get('tsgs'):
            newTsgs = []
            for quad in kwa['tsgs']:
                prefixer, number, sdiger, sigers = quad
                if prefixer.qb64 != senderId:
                    newTsgs.append(quad)
                    continue
                if number.sn == curSn and sdiger.qb64 == curSaid:
                    filtered = [s for s in sigers if s.qb64 in verified]
                    if filtered:
                        newTsgs.append((prefixer, number, sdiger, filtered))
            kwa['tsgs'] = newTsgs
            if not kwa['tsgs']:
                kwa.pop('tsgs', None)

    @staticmethod
    def _setVerifiedSenderTsg(senderId, kever, sigers, kwa):
        """Replace sender groups with one verified last-establishment group."""
        tsgs = [tsg for tsg in kwa.get('tsgs', [])
                if tsg[0].qb64 != senderId]
        tsgs.insert(0, (kever.prefixer,
                        Number(sn=kever.lastEst.s),
                        Diger(qb64=kever.lastEst.d),
                        list(sigers)))
        kwa['tsgs'] = tsgs

    def _verifyAttachedSigs(self, *, msg, senderId, kever, kwa):
        """Verify attached signatures using cigar gate then oset pooling.

        Cigars are tried first (either-or). If a cigar from the matching
        sender verifies, returns immediately. If no cigar verifies, builds
        an oset pool of sigers from all applicable sources (bare sigers,
        lsgs, tsgs) and verifies the pool in one pass against the sender's
        current key state.

        Gating logic for pool contributions:
            - bare sigers: always included
            - lsgs: prefixer must match senderId
            - tsgs: prefixer must match senderId AND (number, diger)
              must correspond to sender's current key state

        Signatures that fail crypto verification are dropped from the
        returned sigers and scrubbed from sender-side ``sigers``, sender
        ``lsgs`` couples, and sender **current** ``tsgs`` quads in ``kwa``.
        Sender-matching ``tsgs`` for a **non-current** establishment event are
        removed from ``kwa`` entirely (historically verified tuples appear only
        in ``SigVerifyResult.stale_tsgs``). Signatures that don't apply
        (non-matching tsgs, non-sender lsgs) remain in kwa for downstream
        forwarding but are not counted toward KRAM threshold.

        Parameters:
            msg (SerderKERI): message being authenticated
            senderId (str): sender AID prefix (qb64)
            kever (Kever): sender's Kever instance (current key state)
            kwa (dict): parser attachment dict; mutated in place for
                normalization (must not use **kwa at call sites or updates
                would not propagate). After verification, ``kwa['tsgs']``
                retains only other-prefix quads and sender quads for the
                current establishment event (signatures may be filtered).

        Returns:
            SigVerifyResult: namedtuple with (verified, sigers, stale_tsgs)
        """
        self._normalizeCurrentSenderTsgs(senderId, kever, kwa)
        stale_tsgs = self._scrubSameSenderPriorEventTsgs(
            msg, senderId, kever, kwa)

        # If any cigar from the matching sender verifies, return immediately.
        for cigar in kwa.get('cigars', []):
            if cigar.verfer.transferable:
                continue  # skip transferable verfers
            if senderId != cigar.verfer.qb64:  # sender identity check
                continue
            if cigar.verfer.verify(cigar.raw, msg.raw):
                return SigVerifyResult(
                    verified=True, sigers=[], stale_tsgs=stale_tsgs)

        # Build siger pool, oset by siger.qb64 to deduplicate.
        pool = oset()

        # Bare sigers, always included
        for siger in kwa['sigers']:
            pool.add(siger.qb64)

        # lsgs gate: prefixer must match senderId
        for prefixer, sigers in kwa.get('lsgs', []):
            if prefixer.qb64 != senderId:
                continue
            for siger in sigers:
                pool.add(siger.qb64)

        # tsgs gate: prefixer matches AND current keystate matches.
        for prefixer, number, sdiger, sigers in kwa.get('tsgs', []):
            if prefixer.qb64 != senderId:
                continue
            if (number.sn != kever.lastEst.s or
                    sdiger.qb64 != kever.lastEst.d):
                continue
            for siger in sigers:
                pool.add(siger.qb64)

        # Verify pool against current key state;
        # scrub using the verified qb64 set.
        poolSigers = [Siger(qb64=q) for q in pool]
        vsigers, _ = verifySigs(
            raw=msg.raw, sigers=poolSigers, verfers=kever.verfers)
        verified = {s.qb64 for s in vsigers}
        self._scrubFailedVerification(senderId, kever, kwa, verified)
        if msg.ilk in (Ilks.xip, Ilks.exn) and vsigers:
            self._setVerifiedSenderTsg(senderId, kever, vsigers, kwa)

        return SigVerifyResult(
            verified=True if vsigers else False,
            sigers=vsigers,
            stale_tsgs=stale_tsgs)

    def _cueMissingSenderKeyState(self, senderId, sn, error):
        """Request the sender KEL event required for authentication."""
        self.cues.append({
            "kin": "keystate",
            "aid": senderId,
            "sn": sn,
        })
        logger.info(
            "Cueing keystate retrieval: missing key state "
            "for sender=%s, sn=%s, error=%s",
            senderId,
            sn,
            error,
        )

    def _validateSenderSeal(self, msg, senderId, kwa):
        """Validate seal reference attachments against sender's KEL.

        Checks both sscs (seal source couples) and ssts (seal source
        triples, filtered by sender identity) for a valid seal. Tries
        sscs first, then ssts where prefixer matches senderId.

        Per the KRAM spec: "Authentication requires finding the associated
        seal in the referenced event in the Sender's KEL."

        For each candidate seal reference, looks up the event at the
        referenced (sn, said) in the sender's KEL and searches the
        event's seal list for a digest matching the message SAID.

        Parameters:
            msg (SerderKERI): message being authenticated
            senderId (str): sender AID prefix (qb64)
            kwa (dict): parser exts / attachment dict (read-only here)

        Returns:
            bool: True if seal is valid, False if invalid

        Raises:
            MissingSenderKeyStateError: when a referenced event is not
                found in the sender's KEL; queues the exact missing event
                before raising so the caller can drop the message
        """
        # Build list of (number, diger) candidates to check.
        # sscs first (implicit sender KEL ref), then sender-matching ssts.
        candidates = []
        for number, diger in kwa.get('sscs', []):
            candidates.append((number, diger))
        for prefixer, number, diger in kwa.get('ssts', []):
            if prefixer.qb64 == senderId:
                candidates.append((number, diger))

        if not candidates:
            return False

        # Use last candidate per parser convention
        number, diger = candidates[-1]

        # Look up event digest at (senderId, sn) in sender's KEL
        prefixer = Prefixer(qb64=senderId)
        sdig = self.db.kels.getLast(keys=prefixer.qb64b, on=number.sn)

        if sdig is None:
            error = MissingSenderKeyStateError(
                f"Event at sn={number.sn} not in KEL for sender {senderId}")
            self._cueMissingSenderKeyState(senderId, number.sn, error)
            raise error

        # Verify the event SAID matches the seal reference
        if bytes(sdig, "utf-8") != diger.qb64b:
            return False  # Event at that sn doesn't match reference

        # Fetch the actual event
        evtSerder = self.db.evts.get(keys=(prefixer.qb64b, bytes(sdig, "utf-8")))
        if evtSerder is None:
            error = MissingSenderKeyStateError(
                f"Event data missing for sender {senderId} at sn={number.sn}")
            self._cueMissingSenderKeyState(senderId, number.sn, error)
            raise error

        # Search event's seal list for a seal whose 'd' field matches msg SAID
        for seal in (evtSerder.seals or []):
            if seal.get('d') == msg.said:
                return True

        return False  # No matching seal digest found

    def _storeNonAuthAttachments(self, key, senderId, kwa):
        """Idempotently store non-authenticator attachments for a partially
        signed multi-key message pending threshold satisfaction.

        Handles parser kwa attachment keys except essrs, sscs, and
        sender-matching ssts. Seal couples (sscs) and source triples whose
        prefix is the message sender are anchoring-seal-reference material
        for this AID and are not stored here. Only ssts whose prefix differs
        from the sender cannot authenticate this message via that triple and
        are retained as ordinary attachments.

        Sender-addressed tsgs quads are not written to kramTSGS (they are
        authenticator material, not non-auth forwarding); other prefixers'
        tsgs are stored. A foreign last-establishment signature group is
        resolved to that endorser's current establishment event at receipt
        and stored in the same explicit form. This freezes the establishment
        reference so a later endorser rotation before the sender reaches its
        signature threshold does not reinterpret the escrowed signatures. The
        live kwa dict is not mutated by this method; signature scrubbing may
        already have run in _verifyAttachedSigs.

        Parameters:
            key (tuple): (AID, MID) partial db key
            senderId (str): message sender AID (qb64), for ssts filtering
            kwa (dict): parser exts / attachment dict (read-only here)
        """
        for item in kwa.get('trqs', []):
            self.db.kramTRQS.add(key, item)
        for prefixer, number, diger, sigers in kwa.get('tsgs', []):
            if prefixer.qb64 == senderId:
                continue
            for siger in sigers:
                self.db.kramTSGS.add(key, (prefixer, number, diger, siger))
        for prefixer, sigers in kwa.get('lsgs', []):
            if prefixer.qb64 == senderId:
                continue
            kever = self.db.kevers.get(prefixer.qb64)
            if kever is None:
                self.db.kramULGS.add(key, prefixer)
                continue
            self.db.kramULGS.rem(keys=key, val=prefixer)
            number = Number(sn=kever.lastEst.s)
            diger = Diger(qb64=kever.lastEst.d)
            for siger in sigers:
                self.db.kramTSGS.add(key, (prefixer, number, diger, siger))
        for cigar in kwa.get('cigars', []):
            if cigar.verfer.qb64 != senderId:
                self.db.kramCIGS.add(key, (cigar.verfer, cigar))
        for prefixer, number, diger in kwa.get('ssts', []):
            if prefixer.qb64 != senderId:
                self.db.kramSSTS.add(key, (prefixer, number, diger))
        for item in kwa.get('frcs', []):
            self.db.kramFRCS.add(key, item)
        for item in kwa.get('tdcs', []):
            self.db.kramTDCS.add(key, item)
        for item in kwa.get('ptds', []):
            self.db.kramPTDS.add(key, item)
        for item in kwa.get('bsqs', []):
            self.db.kramBSQS.add(key, item)
        for item in kwa.get('bsss', []):
            self.db.kramBSSS.add(key, item)
        for item in kwa.get('tmqs', []):
            self.db.kramTMQS.add(key, item)


    def _remNonAuthAttachments(self, key):
        """Remove all non-authenticator attachment db entries for key.

        Parameters:
            key (tuple): (AID, MID) partial db key
        """
        self.db.kramTRQS.rem(key)
        self.db.kramTSGS.rem(key)
        self.db.kramULGS.rem(key)
        self.db.kramCIGS.rem(key)
        self.db.kramSSCS.rem(key)
        self.db.kramSSTS.rem(key)
        self.db.kramFRCS.rem(key)
        self.db.kramTDCS.rem(key)
        self.db.kramPTDS.rem(key)
        self.db.kramBSQS.rem(key)
        self.db.kramBSSS.rem(key)
        self.db.kramTMQS.rem(key)

    @staticmethod
    def _dedupeAttachmentItems(items):
        """Return items in first-seen order with duplicates removed.

        Items are CESR tuples or bytes; identity uses a nested qb64/raw key.
        """
        seen = set()
        out = []
        for item in items:
            key = Kramer._attachmentItemKey(item)
            if key in seen:
                continue
            seen.add(key)
            out.append(item)
        return out

    @staticmethod
    def _attachmentItemKey(item):
        if isinstance(item, (bytes, memoryview)):
            return ('b', bytes(item))
        if isinstance(item, (list, tuple)):
            return tuple(Kramer._attachmentItemKey(x) for x in item)
        if hasattr(item, 'qb64'):
            return item.qb64
        return repr(item)

    def _rehydrateKwaFromEscrow(self, partialKey, _senderId, kwa):
        """Merge escrowed partial multisig state into ``kwa`` for downstream dispatch.

        After threshold is satisfied on a later delivery, ``kwa`` reflects only
        that parse; ``kramPMKS`` and non-auth attachment DBs hold the union of
        state accumulated across deliveries. The caller removes that partial
        state after this method copies it into the accepted delivery.

        Parameters:
            partialKey (tuple): ``(AID, MID)`` escrow key
            _senderId (str): message sender AID (qb64); reserved for filtering
            kwa (dict): parser attachment dict; mutated in place
        """
        escrowSigs = self.db.kramPMKS.get(partialKey)
        if escrowSigs:
            kwa['sigers'] = sorted(escrowSigs, key=lambda s: s.index)

        trqsEsc = list(self.db.kramTRQS.get(partialKey) or [])
        kwa['trqs'] = self._dedupeAttachmentItems(
            trqsEsc + kwa.get('trqs', []))

        flatTsgs = list(self.db.kramTSGS.get(partialKey) or [])
        groups = {}
        for prefixer, number, diger, siger in flatTsgs:
            gk = (prefixer.qb64, number.sn, diger.qb64)
            if gk not in groups:
                groups[gk] = [prefixer, number, diger, []]
            sigers = groups[gk][3]
            if not any(s.qb64 == siger.qb64 for s in sigers):
                sigers.append(siger)

        mergedTsgs = {}
        for quad in groups.values():
            prefixer, number, diger, sigers = quad
            gk = (prefixer.qb64, number.sn, diger.qb64)
            mergedTsgs[gk] = (prefixer, number, diger, list(sigers))

        for prefixer, number, diger, sigers in kwa.get('tsgs', []):
            gk = (prefixer.qb64, number.sn, diger.qb64)
            if gk not in mergedTsgs:
                mergedTsgs[gk] = (prefixer, number, diger, [])
            bucket = mergedTsgs[gk][3]
            for s in sigers:
                if not any(x.qb64 == s.qb64 for x in bucket):
                    bucket.append(s)

        if mergedTsgs:
            kwa['tsgs'] = list(mergedTsgs.values())
        else:
            kwa.pop('tsgs', None)

        ulgsEsc = list(self.db.kramULGS.get(partialKey) or [])
        kwa['ulgs'] = self._dedupeAttachmentItems(
            ulgsEsc + kwa.get('ulgs', []))

        cigarsEsc = []
        for verfer, cigar in self.db.kramCIGS.get(partialKey) or []:
            cigar.verfer = verfer
            cigarsEsc.append(cigar)
        kwa['cigars'] = self._dedupeAttachmentItems(
            cigarsEsc + kwa.get('cigars', []))

        sstsEsc = list(self.db.kramSSTS.get(partialKey) or [])
        kwa['ssts'] = self._dedupeAttachmentItems(
            sstsEsc + kwa.get('ssts', []))

        frcsEsc = list(self.db.kramFRCS.get(partialKey) or [])
        kwa['frcs'] = self._dedupeAttachmentItems(
            frcsEsc + kwa.get('frcs', []))

        tdcsEsc = list(self.db.kramTDCS.get(partialKey) or [])
        kwa['tdcs'] = self._dedupeAttachmentItems(
            tdcsEsc + kwa.get('tdcs', []))

        ptdsEsc = list(self.db.kramPTDS.get(partialKey) or [])
        kwa['ptds'] = self._dedupeAttachmentItems(
            ptdsEsc + kwa.get('ptds', []))

        bsqsEsc = list(self.db.kramBSQS.get(partialKey) or [])
        kwa['bsqs'] = self._dedupeAttachmentItems(
            bsqsEsc + kwa.get('bsqs', []))

        bsssEsc = list(self.db.kramBSSS.get(partialKey) or [])
        kwa['bsss'] = self._dedupeAttachmentItems(
            bsssEsc + kwa.get('bsss', []))

        tmqsEsc = list(self.db.kramTMQS.get(partialKey) or [])
        kwa['tmqs'] = self._dedupeAttachmentItems(
            tmqsEsc + kwa.get('tmqs', []))

        for name in ('trqs', 'ulgs', 'cigars', 'ssts', 'frcs', 'tdcs', 'ptds',
                     'bsqs', 'bsss', 'tmqs'):
            if not kwa.get(name):
                kwa.pop(name, None)

    def intake(self, serder, kwa=None, *, persist=True):
        """Process message through KRAM denial and cache logic.

        Parameters:
            serder (SerderKERI): message instance
            kwa (dict | None): parser exts / attachment dict; mutated in place
                when KRAM normalizes seals or signature groups.
            persist (bool): store replay markers and partial signatures.
        """
        if kwa is None:
            kwa = {}
        if self.enabled:
            md = self.denial(serder)  # message denial string
            for d in self.denials:
                if md.startswith(d):
                    return serder
            if persist:
                return self.kramit(serder, kwa)
            return self.kramit(serder, kwa, persist=False)
        return serder  # KRAM disabled for all messages return message for further processing


    def kramit(self, msg, kwa=None, *, persist=True):
        """Core KRAM processing logic.

        Implements timeliness cache checking, auth type detection,
        and cache management for replay attack prevention.

        For exn messages, exchange ID routing is version-gated: v2 exn
        messages use the x field to determine transactioned vs non-transactioned
        routing. v1 exn messages have no x field and are always treated as
        non-transactioned (routed to the msgc cache).

        Parameters:
            msg (SerderKERI): message instance
            kwa (dict | None): parser exts / attachment dict; normalized and
                otherwise mutated in place (e.g. seal and lsgs folding).
            persist (bool): for application qry/rpy routes only, False leaves
                replay handling to the application and requires a complete
                set of signatures in one delivery.

        Returns:
            SerderKERI: the message if it passes KRAM
            None: if the message fails KRAM or is pending (multi-key)

        Raises:
            MissingAuthAttachmentError: no auth attachments on message
            MissingSenderKeyStateError: sender KEL unavailable
            KramError: general errors used for linter compliance; indicates
                something is very wrong if raised
        """
        if kwa is None:
            kwa = {}
        kwa.setdefault('sigers', [])

        senderId = msg.pre
        msgType = msg.ilk
        if not persist and msgType not in (Ilks.qry, Ilks.rpy):
            raise KramError("KRAM without storage requires a query or reply")
        msgId = msg.said
        route = msg.route
        mdts = msg.stamp
        if not mdts:
            return None  # no datetime, cannot check timeliness
        mdt = helping.fromIso8601(mdts).timestamp() * 1000  # ms

        self._normalizeSenderSeals(senderId, kwa)
        self._normalizeSenderTlsgs(senderId, kwa)

        hasSealRef = self._hasSeals(senderId, kwa)
        hasSigs = self._hasSigs(senderId, kwa)

        if not hasSealRef and not hasSigs:
            raise MissingAuthAttachmentError(
                f"No authentication attachments for "
                f"message {msgType} with SAID={msgId}")

        exId = None

        match msgType:
            case Ilks.xip:
                exId = msgId
            case Ilks.exn:
                if msg.pvrsn >= Vrsn_2_0:
                    exId = msg.ked.get('x', None)
            case _:
                pass

        # Non-transactioned-exchange message is checked against the message-ID-based cache database.
        if not exId:
            key = (senderId, msgId)
            cache = self.db.kramMSGC.get(key) if persist else None

            if cache:  # Existing message-ID-cache processing logic.
                # Strict monotonic check blocks retrograde/equal replays early.
                # Exception: when a partial multi-key escrow exists for this key,
                # equal-mdt re-deliveries must be allowed to accumulate sigs.
                hasPartialEscrow = self.db.kramPMKM.get(key) is not None
                if (not self._isNewerMdt(mdt, cache.mdt) and not hasPartialEscrow):
                    return None

                # Determine authentication type (resolve "both attached"
                # special case) then drop or accumulate.

                # Pure seal reference case (no sigs attached)
                if hasSealRef and not hasSigs:
                    # Seal auth is idempotent, cache already exists
                    return None

                # All remaining paths need sender's key state
                kever = self.db.kevers.get(senderId)
                if kever is None:
                    # Append the cue for the keystate retrieval notification including the senderID
                    self.cues.append({
                        "kin": "keystate",
                        "aid": senderId,
                        "sn": None,
                    })
                    logger.info(
                        "Cueing keystate retrieval: missing KEL for sender=%s, current_sn=%s, error=%s",
                        senderId,
                        None,
                        None,
                    )
                    raise MissingSenderKeyStateError(
                        f"Sender KEL unavailable for {senderId}")

                # "Both attached" case, try seal validation first
                if hasSealRef and hasSigs:
                    try:
                        sealValidated = self._validateSenderSeal(
                            msg, senderId, kwa)
                    except MissingSenderKeyStateError:
                        return None
                    if sealValidated:
                        # Seal valid -> treat as seal auth -> idempotent drop
                        return None
                    # Seal invalid -> fall through to signature auth below

                # Signature auth: check key list cardinality
                if len(kever.verfers) == 1:
                    # Single-key sig auth is idempotent, cache already exists
                    return None

                # Multi-key signature accumulation.
                # Reached from both "pure sig multi-key" and
                # "both attached with invalid seal, multi-key" paths.

                # Key state change detection:
                # Compare stored key state ref against current kever state
                currentKeyState = (Number(num=kever.lastEst.s),
                                   Diger(qb64=kever.lastEst.d))
                storedKeyState = self.db.kramPMSK.get(key)
                if storedKeyState:
                    storedSn, storedSaid = storedKeyState
                    if (storedSn.num != currentKeyState[0].num or
                            storedSaid.qb64 != currentKeyState[1].qb64):
                        # Keep the timeliness cache to block this stale SAID.
                        self.db.kramPMKM.rem(key)
                        self.db.kramPMKS.rem(key)
                        self.db.kramPMSK.rem(key)
                        self._remNonAuthAttachments(key)
                        return None  # drop, key state changed

                # Verify attached sigs using type-appropriate dispatch only
                # after confirming that the accumulated pool is still usable.
                sigResult = self._verifyAttachedSigs(
                    msg=msg, senderId=senderId, kever=kever, kwa=kwa)

                if not sigResult.verified:
                    return None  # no valid sigs in this delivery

                # Idempotently accumulate newly verified signatures
                existingSigs = self.db.kramPMKS.get(key)
                if existingSigs is None:
                    existingSigs = []

                existingSigIndices = {sig.index for sig in existingSigs}
                newSigs = [sig for sig in sigResult.sigers
                           if sig.index not in existingSigIndices]

                for sig in newSigs:
                    self.db.kramPMKS.add(key, sig)

                # Store message and key state on first verified signature
                if newSigs:
                    if self.db.kramPMKM.get(key) is None:
                        self.db.kramPMKM.put(key, msg)

                    if storedKeyState is None:
                        self.db.kramPMSK.pin(key, currentKeyState)

                # A repeated valid sender signature may carry new non-auth
                # attachments. Preserve them even when the signature exists.
                self._storeNonAuthAttachments(key, senderId, kwa)

                # Check threshold using current kever's tholder
                allSigs = existingSigs + newSigs
                if kever.tholder and len(allSigs) > 0:
                    sigIndices = [sig.index for sig in allSigs]

                    if kever.tholder.satisfy(indices=sigIndices):
                        self._rehydrateKwaFromEscrow(key, senderId, kwa)
                        if msg.ilk == Ilks.exn:
                            self._setVerifiedSenderTsg(
                                senderId, kever, allSigs, kwa)
                        # The cache remains as the replay marker. Partial state
                        # is no longer retryable after the accepted handoff.
                        self.db.kramPMKM.rem(key)
                        self.db.kramPMKS.rem(key)
                        self.db.kramPMSK.rem(key)
                        self._remNonAuthAttachments(key)
                        return msg

                # Threshold not satisfied, message remains pending
                return None

            else:  # New cache logic when no existing cache is found for (AID.MID)
                cacheTypeRecord = self._fetchCacheType(msgType, route)

                kever = self.db.kevers.get(senderId)
                rdt = helping.fromIso8601(
                    helping.nowIso8601()).timestamp() * 1000  # ms
                if not persist:
                    # Reject stale messages before an unverified attachment can
                    # request more KEL. The long lag is the permissive bound;
                    # the selected authentication type is checked below.
                    if not (rdt - cacheTypeRecord.d - cacheTypeRecord.ll
                            <= mdt <= rdt + cacheTypeRecord.d):
                        return None
                if kever is None:
                    # Append the cue for the keystate retrieval notification including the senderID
                    sn = 0 if not persist else None
                    self.cues.append({
                        "kin": "keystate",
                        "aid": senderId,
                        "sn": sn,
                    })
                    logger.info(
                        "Cueing keystate retrieval: missing KEL for sender=%s, current_sn=%s, error=%s",
                        senderId,
                        sn,
                        None,
                    )
                    raise MissingSenderKeyStateError(
                        f"Sender KEL unavailable for {senderId}")

                # Resolve auth type before timeliness check per spec.
                # Ensures "both attached" fallback to multi-key gets long lag.
                try:
                    authType, sealValidated = self._resolveAuthType(
                        msg, kwa, kever, hasSealRef, hasSigs, senderId)
                except MissingSenderKeyStateError:
                    return None

                # Select lag values based on resolved auth type
                d = cacheTypeRecord.d
                if authType == AuthTypes.AttachedSignatureMultiKey:
                    ml = cacheTypeRecord.ll   # long lag for multi-key
                    pml = cacheTypeRecord.pll
                else:
                    ml = cacheTypeRecord.sl   # short lag for seal/single-key
                    pml = cacheTypeRecord.psl

                # Timeliness check (millisecond units)
                # We can check timeliness here because we perform this for all auth types and the only difference is
                # the value of ml based on the auth type.
                if not (rdt - d - ml) <= mdt <= (rdt + d):
                    return None  # outside timeliness window

                if not persist and authType != AuthTypes.AttachedSealReference:
                    # A future signature group cannot be verified until its
                    # establishment event arrives. Cue only the next missing
                    # KEL event, and only when no locally checkable sender
                    # signature is available for normal verification.
                    future = any(prefixer.qb64 == senderId and sigers and
                                 number.sn > kever.sn
                                 for prefixer, number, _, sigers in kwa.get('tsgs', []))
                    checkable = (bool(kwa['sigers']) or
                                 any(cigar.verfer.qb64 == senderId
                                     for cigar in kwa.get('cigars', [])) or
                                 any(prefixer.qb64 == senderId and sigers and
                                     number.sn <= kever.sn
                                     for prefixer, number, _, sigers in kwa.get('tsgs', [])))
                    if future and not checkable:
                        sn = kever.sn + 1
                        error = MissingSenderKeyStateError(
                            f"Sender KEL unavailable for {senderId} at sn={sn}")
                        self._cueMissingSenderKeyState(senderId, sn, error)
                        raise error

                # Validate/verify by auth type
                if authType == AuthTypes.AttachedSealReference:
                    # Pure seal: validate now. "Both attached" with valid
                    # seal: already validated during _resolveAuthType.
                    if not sealValidated:
                        try:
                            sealValidated = self._validateSenderSeal(
                                msg, senderId, kwa)
                        except MissingSenderKeyStateError:
                            return None
                        if not sealValidated:
                            return None

                    if hasSigs and msg.ilk == Ilks.exn:
                        self._verifyAttachedSigs(
                            msg=msg, senderId=senderId, kever=kever, kwa=kwa)

                    if not persist:
                        return msg

                    # Create cache and accept
                    mcr = MsgCacheRecord(
                        mdt=mdts, d=d, ml=ml, pml=pml,
                        xl=cacheTypeRecord.xl, pxl=cacheTypeRecord.pxl)
                    self.db.kramMSGC.pin(key, mcr)
                    return msg

                elif authType == AuthTypes.AttachedSignatureSingleKey:
                    # Verify single-key signature
                    sigResult = self._verifyAttachedSigs(
                        msg=msg, senderId=senderId, kever=kever, kwa=kwa)

                    if not sigResult.verified:
                        return None

                    if not persist:
                        return msg

                    # Create cache and accept
                    mcr = MsgCacheRecord(
                        mdt=mdts, d=d, ml=ml, pml=pml,
                        xl=cacheTypeRecord.xl, pxl=cacheTypeRecord.pxl)
                    self.db.kramMSGC.pin(key, mcr)
                    return msg

                elif authType == AuthTypes.AttachedSignatureMultiKey:
                    # Verify multi-key signatures
                    sigResult = self._verifyAttachedSigs(
                        msg=msg, senderId=senderId, kever=kever, kwa=kwa)

                    if not sigResult.verified:
                        return None  # no sigs verified at all

                    sigIndices = [sig.index for sig in sigResult.sigers]
                    satisfied = kever.tholder and kever.tholder.satisfy(indices=sigIndices)
                    if not persist:
                        return msg if satisfied else None

                    # Create cache entry (at least one sig verified)
                    mcr = MsgCacheRecord(
                        mdt=mdts, d=d, ml=ml, pml=pml,
                        xl=cacheTypeRecord.xl, pxl=cacheTypeRecord.pxl)
                    self.db.kramMSGC.pin(key, mcr)

                    # Check if threshold is immediately satisfied
                    if satisfied:
                        return msg

                    # Threshold not met, store partials for accumulation
                    currentKeyState = (Number(num=kever.lastEst.s),
                                       Diger(qb64=kever.lastEst.d))
                    self.db.kramPMKM.put(key, msg)
                    for sig in sigResult.sigers:
                        self.db.kramPMKS.add(key, sig)

                    self.db.kramPMSK.pin(key, currentKeyState)

                    # Store non-auth attachments for forwarding on threshold satisfaction
                    self._storeNonAuthAttachments(key, senderId, kwa)

                    return None  # message pending

        else:  # If we have an exchange id, x field value
            key = (senderId, exId, msgId)
            partialKey = (senderId, msgId)  # partial dbs keyed by (AID.MID) per spec
            cache = self.db.kramTMSC.get(key)

            if cache:
                # Strict monotonic check blocks retrograde/equal replays early.
                # Exception: when a partial multi-key escrow exists for this key,
                # equal-mdt re-deliveries must be allowed to accumulate sigs.
                hasPartialEscrow = self.db.kramPMKM.get(partialKey) is not None
                if (not self._isNewerMdt(mdt, cache.mdt) and not hasPartialEscrow):
                    return None

                # Existing message-ID-cache processing logic.
                # Determine authentication type (resolve "both attached"
                # special case per whitepaper) then drop or accumulate.

                # Pure seal reference case (no sigs attached)
                if hasSealRef and not hasSigs:
                    # Seal auth is idempotent, cache already exists
                    return None

                # All remaining paths need sender's key state
                kever = self.db.kevers.get(senderId)
                if kever is None:
                    # Append the cue for the keystate retrieval notification including the senderID
                    self.cues.append({
                        "kin": "keystate",
                        "aid": senderId,
                        "sn": None,
                    })
                    logger.info(
                        "Cueing keystate retrieval: missing KEL for sender=%s, current_sn=%s, error=%s",
                        senderId,
                        None,
                        None,
                    )
                    raise MissingSenderKeyStateError(
                        f"Sender KEL unavailable for {senderId}")

                # "Both attached" case, try seal validation first
                if hasSealRef and hasSigs:
                    try:
                        sealValidated = self._validateSenderSeal(
                            msg, senderId, kwa)
                    except MissingSenderKeyStateError:
                        return None
                    if sealValidated:
                        # Seal valid -> treat as seal auth -> idempotent drop
                        return None
                    # Seal invalid -> fall through to signature auth below

                # Signature auth: check key list cardinality
                if len(kever.verfers) == 1:
                    # Single-key sig auth is idempotent, cache already exists
                    return None

                # Multi-key signature accumulation.
                # Reached from both "pure sig multi-key" and
                # "both attached with invalid seal, multi-key" paths.

                # Key state change detection:
                # Compare stored key state ref against current kever state.
                # Partial dbs use (AID.MID) key per spec, not (AID.XID.MID).
                currentKeyState = (Number(num=kever.lastEst.s),
                                   Diger(qb64=kever.lastEst.d))
                storedKeyState = self.db.kramPMSK.get(partialKey)
                if storedKeyState:
                    storedSn, storedSaid = storedKeyState
                    if (storedSn.num != currentKeyState[0].num or
                            storedSaid.qb64 != currentKeyState[1].qb64):
                        # Keep the timeliness cache to block this stale SAID.
                        self.db.kramPMKM.rem(partialKey)
                        self.db.kramPMKS.rem(partialKey)
                        self.db.kramPMSK.rem(partialKey)
                        self._remNonAuthAttachments(partialKey)
                        return None  # drop, key state changed

                # Verify attached sigs using type-appropriate dispatch only
                # after confirming that the accumulated pool is still usable.
                sigResult = self._verifyAttachedSigs(
                    msg=msg, senderId=senderId, kever=kever, kwa=kwa)

                if not sigResult.verified:
                    return None  # no valid sigs in this delivery

                # Idempotently accumulate newly verified signatures
                existingSigs = self.db.kramPMKS.get(partialKey)
                if existingSigs is None:
                    existingSigs = []

                existingSigIndices = {sig.index for sig in existingSigs}
                newSigs = [sig for sig in sigResult.sigers
                           if sig.index not in existingSigIndices]

                for sig in newSigs:
                    self.db.kramPMKS.add(partialKey, sig)

                # Store message and key state on first verified signature
                if newSigs:
                    if self.db.kramPMKM.get(partialKey) is None:
                        self.db.kramPMKM.put(partialKey, msg)

                    if storedKeyState is None:
                        self.db.kramPMSK.pin(partialKey, currentKeyState)

                # A repeated valid sender signature may carry new non-auth
                # attachments. Preserve them even when the signature exists.
                self._storeNonAuthAttachments(partialKey, senderId, kwa)

                # Check threshold using current kever's tholder
                allSigs = existingSigs + newSigs
                if kever.tholder and len(allSigs) > 0:
                    sigIndices = [sig.index for sig in allSigs]

                    if kever.tholder.satisfy(indices=sigIndices):
                        self._rehydrateKwaFromEscrow(partialKey, senderId, kwa)
                        if msg.ilk in (Ilks.xip, Ilks.exn):
                            self._setVerifiedSenderTsg(
                                senderId, kever, allSigs, kwa)
                        cache.rdt = helping.nowIso8601()
                        self.db.kramTMSC.pin(key, cache)
                        # The cache remains as the replay marker. Partial state
                        # is no longer retryable after the accepted handoff.
                        self.db.kramPMKM.rem(partialKey)
                        self.db.kramPMKS.rem(partialKey)
                        self.db.kramPMSK.rem(partialKey)
                        self._remNonAuthAttachments(partialKey)
                        return msg

                # Threshold not satisfied, message remains pending
                return None

            else:  # New cache logic when no existing cache is found for (AID.XID.MID)
                cacheTypeRecord = self._fetchCacheType(msgType, route)

                kever = self.db.kevers.get(senderId)
                if kever is None:
                    # Append the cue for the keystate retrieval notification including the senderID
                    self.cues.append({
                        "kin": "keystate",
                        "aid": senderId,
                        "sn": None,
                    })
                    logger.info(
                        "Cueing keystate retrieval: missing KEL for sender=%s, current_sn=%s, error=%s",
                        senderId,
                        None,
                        None,
                    )
                    raise MissingSenderKeyStateError(
                        f"Sender KEL unavailable for {senderId}")

                # Resolve auth type before timeliness check per spec.
                try:
                    authType, sealValidated = self._resolveAuthType(
                        msg, kwa, kever, hasSealRef, hasSigs, senderId)
                except MissingSenderKeyStateError:
                    return None

                d = cacheTypeRecord.d
                if authType == AuthTypes.AttachedSignatureMultiKey:
                    ml = cacheTypeRecord.ll   # long lag for multi-key
                    pml = cacheTypeRecord.pll
                else:
                    ml = cacheTypeRecord.sl   # short lag for seal/single-key
                    pml = cacheTypeRecord.psl

                if authType == AuthTypes.AttachedSealReference or authType == AuthTypes.AttachedSignatureSingleKey:
                    match msgType:
                        case Ilks.xip:
                            xdts = msg.ked.get('dt', None)
                        case Ilks.exn:
                            # First try the sender-scoped transactional cache (TMSC).
                            # This is the fast path when the same sender has
                            # already contributed earlier messages in the thread.
                            existingCache = next(self.db.kramTMSC.getTopItemIter((senderId, exId)), None)

                            if existingCache is not None:
                                _, cacheRecord = existingCache
                                xdts = cacheRecord.xdt
                            else:
                                # If the current sender has no row yet (ie no prior message)
                                # fall back to the Exchange Opener Datetime cache (XDT)
                                # and use the xid for this exchange to find the
                                # opener's xdt
                                threadDater = self.db.kramXDT.get(keys=(exId,))
                                if threadDater is not None:
                                    xdts = threadDater.dts
                                # A bare transactional exn with no prior opens
                                # a new thread, so its own mdt becomes the xdt.
                                elif not msg.ked.get('p'):
                                    xdts = mdts
                                else:
                                    # Replies with neither a sender-local cache
                                    # row nor a thread-wide xid record cannot be
                                    # tied to any known transaction.
                                    return None
                        case _:
                            # Should never be reaching this case
                            raise KramError("Unexpected transactioned message type while kraming.")

                    xdt = helping.fromIso8601(xdts).timestamp() * 1000  # ms
                    rdts = helping.nowIso8601()
                    rdt = helping.fromIso8601(rdts).timestamp() * 1000  # ms

                    # Timeliness window
                    if not (rdt - d - ml) <= mdt <= (rdt + d):
                        return None

                    xl = cacheTypeRecord.xl

                    # Echange window
                    if not (xdt <= mdt <= xdt + xl):
                        return None

                    if authType == AuthTypes.AttachedSealReference:
                        # Pure seal: validate now. "Both attached" with valid
                        # seal: already validated during _resolveAuthType.
                        if not sealValidated:
                            try:
                                sealValidated = self._validateSenderSeal(
                                    msg, senderId, kwa)
                            except MissingSenderKeyStateError:
                                return None
                            if not sealValidated:
                                return None

                        if hasSigs and msg.ilk == Ilks.exn:
                            self._verifyAttachedSigs(
                                msg=msg, senderId=senderId, kever=kever, kwa=kwa)

                        # Create txn cache and accept
                        mcr = TxnMsgCacheRecord(
                            mdt=mdts, xdt=xdts, rdt=rdts, d=d, ml=ml, pml=pml,
                            xl=cacheTypeRecord.xl, pxl=cacheTypeRecord.pxl)
                        self.db.kramTMSC.pin(key, mcr)
                        # Keep the xid-level opener time in sync so later
                        # replies from any participant can recover this thread.
                        self.db.kramXDT.pin(keys=(exId,), val=Dater(dts=xdts))
                        return msg

                    elif authType == AuthTypes.AttachedSignatureSingleKey:
                        # Verify single-key signature
                        sigResult = self._verifyAttachedSigs(
                            msg=msg, senderId=senderId, kever=kever, kwa=kwa)

                        if not sigResult.verified:
                            return None

                        # Create txn cache and accept
                        mcr = TxnMsgCacheRecord(
                            mdt=mdts, xdt=xdts, rdt=rdts, d=d, ml=ml, pml=pml,
                            xl=cacheTypeRecord.xl, pxl=cacheTypeRecord.pxl)
                        self.db.kramTMSC.pin(key, mcr)
                        # Single-key transactional replies also refresh the
                        # thread-wide xid lookup for later participants.
                        self.db.kramXDT.pin(keys=(exId,), val=Dater(dts=xdts))
                        return msg

                elif authType == AuthTypes.AttachedSignatureMultiKey:
                    # Per spec: for multi-key, mdt timeliness check comes before xdt resolution
                    rdts = helping.nowIso8601()
                    rdt = helping.fromIso8601(rdts).timestamp() * 1000  # ms

                    if not (rdt - d - ml) <= mdt <= (rdt + d):
                        return None  # outside mdt timeliness window

                    # Resolve xdt after mdt check
                    match msgType:
                        case Ilks.xip:
                            xdts = msg.ked.get('dt', None)
                        case Ilks.exn:
                            # Reuse any sender-local transactional row first
                            # before consulting the xid-level thread record.
                            existingCache = next(self.db.kramTMSC.getTopItemIter((senderId, exId)), None)
                            if existingCache is not None:
                                _, cacheRecord = existingCache
                                xdts = cacheRecord.xdt
                            else:
                                # Multi-key replies may arrive from a different
                                # sender than the opener, so recover xdt from
                                # the thread-wide xid index when needed.
                                threadDater = self.db.kramXDT.get(keys=(exId,))
                                if threadDater is not None:
                                    xdts = threadDater.dts
                                # A bare transactional exn still opens its own
                                # thread even on the multi-key auth path.
                                elif not msg.ked.get('p'):
                                    xdts = mdts
                                else:
                                    # Without either cache source, this reply
                                    # cannot be placed inside a known exchange.
                                    return None
                        case _:
                            raise KramError(
                                "Unexpected transactioned message type "
                                "while kraming.")

                    xdt = helping.fromIso8601(xdts).timestamp() * 1000
                    xl = cacheTypeRecord.xl

                    if not (xdt <= mdt <= xdt + xl):
                        return None  # outside exchange window

                    # Verify multi-key signatures
                    sigResult = self._verifyAttachedSigs(
                        msg=msg, senderId=senderId, kever=kever, kwa=kwa)

                    if not sigResult.verified:
                        return None  # no sigs verified at all

                    sigIndices = [sig.index for sig in sigResult.sigers]
                    accepted = bool(kever.tholder and
                                    kever.tholder.satisfy(indices=sigIndices))

                    # A partial cache is only a replay marker. Receiver time is
                    # recorded once the complete threshold is accepted.
                    mcr = TxnMsgCacheRecord(
                        mdt=mdts, xdt=xdts, rdt=rdts if accepted else '',
                        d=d, ml=ml, pml=pml,
                        xl=cacheTypeRecord.xl, pxl=cacheTypeRecord.pxl)
                    self.db.kramTMSC.pin(key, mcr)
                    # Record the shared opener time once the transaction row is
                    # accepted so later cross-sender replies reuse the same xdt.
                    self.db.kramXDT.pin(keys=(exId,), val=Dater(dts=xdts))

                    if accepted:
                        return msg

                    # Threshold not met, store partials for accumulation.
                    # Partial dbs use (AID.MID) key per spec, not (AID.XID.MID).
                    currentKeyState = (Number(num=kever.lastEst.s),
                                       Diger(qb64=kever.lastEst.d))
                    self.db.kramPMKM.put(partialKey, msg)
                    for sig in sigResult.sigers:
                        self.db.kramPMKS.add(partialKey, sig)

                    self.db.kramPMSK.pin(partialKey, currentKeyState)

                    # Store non-auth attachments for forwarding on threshold satisfaction
                    self._storeNonAuthAttachments(partialKey, senderId, kwa)

                    return None  # message pending
                else:
                    raise KramError("Unexpected auth type while kraming.")

    def changeConfig(self, newCf, deltaOverride=None):
        """
        Apply a new cache‑type configuration using full Case‑3 (see KRAM specs), coverage‑aware
        semantics. This method enforces all KRAM invariants for safe dynamic
        reconfiguration, including:
            • No coverage holes
            • Deterministic accept‑window transitions
            • Correct staging of accept‑window expansions
            • Immediate application of pure decreases
            • Safe initialization of newly introduced cache‑types

        Overview of the algorithm:

            1. Extract the old and new cache‑type configurations.
            2. Build semantic coverage graphs for both configurations.
            3. Validate that the new configuration preserves coverage
            where No old pattern becomes uncovered (no holes)
            4. Compute the semantic coverage diff, identifying:
                – Newly introduced patterns
                – Patterns whose covering cache‑types changed
            5. Compute the worst‑case staging delta across all changed
            patterns. This ensures that no message becomes valid earlier
            than allowed under the old configuration.
            6. For each cache‑type:
                – If new: apply immediately or stage depending on delta
                – If existing:
                        Case 1: pure decreases → apply immediately
                        Case 2: increases → prune immediately, stage accept
                        Unified delta = max(Case‑2 delta, Case‑3 delta)
            7. Update the internal configuration.

        Parameters:
            newCf:
                A configuration provider object. `newCf.get()` must return a
                dictionary containing the new cache‑type configuration under:
                    config["kram"]["caches"]

            deltaOverride:
                Optional runtime override injected at call time.
                If absent, staging delays are computed automatically
                (Case‑2 / Case‑3), including Case‑3 coverage diff and worst‑case
                delta. If set to a positive integer (milliseconds), that value
                is used as ``_pending[ctype]["delta"]`` for every staged update
                and no Case‑3 delta computation is performed. Newly introduced
                cache‑types are staged with this delay. The admin/user is
                responsible for choosing a safe value.

        Behavior by case:

            • New cache‑type:
                – If delta == 0 → apply immediately
                – Otherwise → stage accept windows and initialize pruning
                    windows conservatively using the smallest old accept windows

            • Case 1 (pure decreases):
                – All windows shrink or stay the same
                – Safe to apply immediately

            • Case 2 (increases):
                – Pruning windows update immediately
                – Accept windows are staged
                – Staging delta = max(Case‑2 delta, Case‑3 delta)
        """
        # Get the old Kram config
        old = self._kramCTYPCf

        # Get the new config
        config = newCf.get()
        new = config.get("kram", {}).get("caches", {})
        if deltaOverride is not None:
            try:
                deltaOverride = int(deltaOverride)
                if deltaOverride <= 0:
                    raise ValueError
            except (TypeError, ValueError) as e:
                raise KramConfigurationError(
                    f"Invalid kram.acceptDeltaOverride: {deltaOverride!r}"
                ) from e
        newRecords = self._validateCtypConfig(new)

        # Case 3 coverage aware logic
        # Build the semantic coverage graphs used to detect holes, and compute deltas
        oldGraph = self._buildCoverageGraph(old)
        newGraph = self._buildCoverageGraph(new)

        # Validate coverage (no coverage holes)
        self._validateCoverage(oldGraph, newGraph, new)

        if deltaOverride is None:
            coverageDiff = self._computeCoverageDiff(oldGraph, newGraph)
            deltaCase3 = self._computeWorstCaseDelta(coverageDiff, old, new)
        else:
            deltaCase3 = None

        # Get the smallest old accept windows so that it cannot accept
        # messages earlier than any existing cache‑type
        if old:
            min_sl = min(int(vals[1]) for vals in old.values())
            min_ll = min(int(vals[2]) for vals in old.values())
            min_xl = min(int(vals[3]) for vals in old.values())
        else:
            # No old cache-types, new config is first-time initialization
            min_sl = min_ll = min_xl = 0

        # Iterate through the new config against the old config
        for ctype, newvals in new.items():
            newrec = newRecords[ctype]
            d_new = newrec.d
            sl_new = newrec.sl
            ll_new = newrec.ll
            xl_new = newrec.xl
            psl_new = newrec.psl
            pll_new = newrec.pll
            pxl_new = newrec.pxl

            # Newly introduced cache
            if ctype not in old:

                if deltaOverride is not None:
                    delta = deltaOverride
                elif deltaCase3 == 0:
                    rec = newrec
                    self.db.kramCTYP.pin(ctype, rec)
                    continue
                else:
                    delta = deltaCase3

                start = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000
                self._pending[ctype] = {
                    "d_new": d_new,
                    "sl_new": sl_new,
                    "ll_new": ll_new,
                    "xl_new": xl_new,
                    "start": start,
                    "delta": delta,
                }
                rec = CacheTypeRecord(
                    d=d_new,
                    sl=min_sl, ll=min_ll, xl=min_xl,
                    psl=max(psl_new, sl_new),
                    pll=max(pll_new, ll_new),
                    pxl=max(pxl_new, xl_new),
                )
                self.db.kramCTYP.pin(ctype, rec)
                continue

            # Cache is already in old config, determine if case 1 or case 2
            # Old values
            d_old, sl_old, ll_old, xl_old, psl_old, pll_old, pxl_old = map(int, old[ctype])

            # Case 1: pure decreases so changes can be made immediately
            if (sl_new <= sl_old and ll_new <= ll_old and xl_new <= xl_old and
                psl_new <= psl_old and pll_new <= pll_old and pxl_new <= pxl_old):

                # Create cache record with the new values
                rec = CacheTypeRecord(
                    d=d_old,    # Drift is unchanged
                    sl=sl_new, ll=ll_new, xl=xl_new,
                    psl=psl_new, pll=pll_new, pxl=pxl_new,
                )

                # Update the cache record inside db
                self.db.kramCTYP.pin(ctype, rec)
                continue

            # Case 2: increases = prune values changes immediately, accept window changes are staged

            # Keep the old message lag values
            sl_cur = sl_old
            ll_cur = ll_old
            xl_cur = xl_old

            # Get the highest value for pruning to make sure it doesn't
            # go against the invariant pruning window >= accept window
            psl_cur = max(psl_new, sl_new)
            pll_cur = max(pll_new, ll_new)
            pxl_cur = max(pxl_new, xl_new)

            # Check accept window accross all 3 and get delta from the highest
            d_sl = max(0, sl_new - sl_old)
            d_ll = max(0, ll_new - ll_old)
            d_xl = max(0, xl_new - xl_old)
            deltaCase2  = max(d_sl, d_ll, d_xl)

            if deltaOverride is None:
                delta = max(deltaCase2, deltaCase3)
            else:
                delta = deltaOverride

            start = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000
            self._pending[ctype] = {
                "d_new": d_new,
                "sl_new": sl_new,
                "ll_new": ll_new,
                "xl_new": xl_new,
                "start": start,
                "delta": delta,
            }

            # Create cache record with the new values
            rec = CacheTypeRecord(
                d=d_old,    # Drift is unchanged
                sl=sl_cur, ll=ll_cur, xl=xl_cur,
                psl=psl_cur, pll=pll_cur, pxl=pxl_cur,
            )

            # Update the cache record inside db
            self.db.kramCTYP.pin(ctype, rec)

        # Delete old cache type to prevent corruption due to specification
        for ctype in list(old.keys()):
            if ctype not in new:
                self.db.kramCTYP.rem(ctype)

        self._kramCTYPCf = new


    def reconcileConfig(self):
        """
        Finalize staged accept‑window updates whose required delta time has elapsed.

        During a Case‑3 configuration change, increases to accept windows (sl, ll, xl)
        cannot be applied immediately because doing so would create replay or
        first‑play gaps. Instead, such increases are staged in `self._pending` with:

            {
                "start": <timestamp when staging began>,
                "delta": <required delay in ms>,
                "sl_new": <new sl>,
                "ll_new": <new ll>,
                "xl_new": <new xl>
            }

        This method checks each pending entry and applies the new accept‑window
        values once the elapsed time satisfies:

            now - start >= delta

        At that point, it is safe to commit the new windows to the database because
        all messages that could have been valid under the old configuration have
        aged out.

        Behavior:
            • If no pending updates exist, the method returns immediately.
            • For each pending cache‑type whose delta has expired:
                – Load the current record from the database.
                – Update only the accept‑window fields (sl, ll, xl).
                – Persist the updated record.
                – Remove the entry from `_pending`.
        """


        # Return if pending is empty
        if not self._pending.items():
            return

        # Get the current time
        now = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000

        # Iterate through pending
        for ctype, pend in list(self._pending.items()):

            # Once delta expires, it is safe to change the accept window values
            if now - pend["start"] >= pend["delta"]:
                rec = self.db.kramCTYP.get(ctype)

                # Update accept windows only
                rec.sl = pend["sl_new"]
                rec.ll = pend["ll_new"]
                rec.xl = pend["xl_new"]

                # Update the values in db
                self.db.kramCTYP.pin(ctype, rec)

                # Remove from pending
                del self._pending[ctype]


    def _buildCoverageGraph(self, cf):
        """
        Construct the semantic coverage graph from a cache-type configuration.

        Each cache-type key in the configuration is translated into one or more
        (msgType, route) coverage patterns. These patterns define the semantic
        domain over which KRAM evaluates coverage diffs, detects expansions or
        holes, and computes staging deltas.

        Naming conventions:
            "~"
                Catch-all cache-type. Covers all message types and all routes:
                    ("ANY", "ANY")

            "<msgType>.R.<route>"
                Route-specific cache-type. Covers exactly:
                    (msgType, route)

            "<msgType>"
                Message-type-only cache-type. Covers:
                    (msgType, "ANY")

        Parameters:
            cf (dict[str, list[int]]):
                Raw cache-type configuration mapping cache-type names to their
                window values.

        Returns:
            dict[str, set[(str, str)]]:
                A mapping from cache-type name to the set of semantic coverage
                patterns it provides.
        """
        # Initialize coverage graph
        graph = defaultdict(set)

        # Iterate through each cache-type defined in the configuration
        for ctype in cf:

            # Assign the default fallback "~" to be (ANY,ANY)
            if ctype == "~":
                graph["~"].add(("ANY", "ANY"))

            # If message-type and route is provided (ie "exn.R.test"), assign it to be ("msgType","route")
            elif ".R." in ctype:
                msgType, _, route = ctype.partition(".R.")
                graph[ctype].add((msgType, route))

            # If only message-type is provided (ie "exn"), assign it to be ("msgType","ANY")
            # A message‑type‑only cache‑type covers all routes for that message type
            else:
                graph[ctype].add((ctype, "ANY"))

        return graph


    def _computeCoverageDiff(self, oldGraph, newGraph):
        """
        Compute the semantic coverage differences between the old and new graphs.

        For every pattern that appears in either graph, determine which cache-types
        covered it before and which cover it now, using the semantic "covers"
        relation:

            A pattern (msgA, routeA) covers (msgB, routeB) iff:
                msgA   == "ANY" or msgA   == msgB
                routeA == "ANY" or routeA == routeB

        Parameters:
            oldGraph (dict[str, set[(str, str)]]):
                Coverage graph derived from the old configuration.

            newGraph (dict[str, set[(str, str)]]):
                Coverage graph derived from the new configuration.

        Returns:
            list[(pattern, set[str], set[str])]:
                A list of triples:
                    (pattern, oldCtypes, newCtypes)
                where coverage changed or the pattern is newly introduced.
        """

        # Initialize diff
        diff = []

        # Create the set of all patterns that appear in both old and new graphs
        allPatterns = set().union(*oldGraph.values(), *newGraph.values())

        for pattern in allPatterns:
            pat_msg, pat_route = pattern

            # Compute oldCtypes using covers-logic
            oldCtypes = set()
            for ct, pats in oldGraph.items():
                for old_pat in pats:
                    old_msg, old_route = old_pat

                    # Check what message-type the old pattern covered
                    msg_ok = (old_msg == "ANY") or (old_msg == pat_msg)

                    # Check what route the old pattern covered
                    route_ok = (old_route == "ANY") or (old_route == pat_route)

                    # If both are correct, add it to the oldCtypes for later computation
                    if msg_ok and route_ok:
                        oldCtypes.add(ct)

            # Compute newCtypes using covers-logic
            newCtypes = set()
            for ct, pats in newGraph.items():
                for new_pat in pats:
                    new_msg, new_route = new_pat

                    # Check what message-type the new pattern covers
                    msg_ok = (new_msg == "ANY") or (new_msg == pat_msg)

                    # Check what route the new pattern covers
                    route_ok = (new_route == "ANY") or (new_route == pat_route)

                    # If both are correct, add it to the newCtypes for later computation
                    if msg_ok and route_ok:
                        newCtypes.add(ct)

            # Newly introduce pattern that did not exist in the old graph
            if pattern not in set().union(*oldGraph.values()):
                diff.append((pattern, set(), newCtypes))
                continue

            # Pattern existed in both but coverage changed
            if oldCtypes != newCtypes:
                diff.append((pattern, oldCtypes, newCtypes))

        return diff


    def _computeWorstCaseDelta(self, diff, old, new):
        """
        Compute the worst-case staging delay required to safely transition from
        the old configuration to the new one.

        For each changed pattern in the diff, compute the increase in effective
        accept-window size (sl) between the old and new covering cache-types:

            oldAccept = min(old[ct].sl for ct in oldCtypes)
            newAccept = min(new[ct].sl for ct in newCtypes)

        If the pattern is newly introduced (oldCtypes = ∅), then:
            oldAccept = 0
        which represents a first-play gap risk.

        The staging delta for a pattern is:
            max(0, newAccept - oldAccept)

        The worst-case delta is the maximum across all patterns.

        Parameters:
            diff (list[(pattern, set[str], set[str])]):
                Coverage diff produced by _computeCoverageDiff.

            old (dict[str, list[int]]):
                Old configuration values indexed by cache-type.

            new (dict[str, list[int]]):
                New configuration values indexed by cache-type.

        Returns:
            int:
                The maximum required staging delay (in milliseconds). Zero if no
                pattern expands its accept window.
        """
        # Initialize deltas
        deltas = []

        # Iterate over each changed pattern from the coverage diff
        for pattern, oldCtypes, newCtypes in diff:

            # New pattern
            if not oldCtypes:
                # A newly covered pattern had no accept window before, so its effective old accept window is 0
                oldAccept = 0

            else:
                # Choose the smallest accept window from old
                oldAccept = min(int(old[ct][1]) for ct in oldCtypes)

            # Choose the smallest accept window from new
            newAccept = min(int(new[ct][1]) for ct in newCtypes)

            # Compute delta: if new > old = expansion, changes must be staged
            # if new < old = shrink, no staging needed, delta = 0
            deltas.append(max(0, newAccept - oldAccept))

        # Return the worst-case delta
        return max(deltas) if deltas else 0


    def _validateCoverage(self, oldGraph, newGraph, newCF):
        """
        Validate that the new coverage graph preserves the fundamental KRAM
        coverage invariants. This check ensures that configuration changes
        do not introduce unsafe gaps in message coverage.

        Coverage validation enforces the following invariant:

            **Every pattern covered in the old configuration must still be
            covered by at least one cache-type in the new configuration.**

        This prevents *coverage holes*, which would otherwise create replay
        or first‑play gaps by making previously valid message patterns
        unrecognized under the new configuration.

        Parameters:
            oldGraph (dict[str, set[(str, str)]]):
                The semantic coverage graph derived from the old configuration.
                Maps each cache-type to the set of (msgType, route) patterns
                it covers.

            newGraph (dict[str, set[(str, str)]]):
                The semantic coverage graph derived from the new configuration.

            newCF (dict[str, list[int]]):
                The raw new configuration values for each cache-type. Included
                for symmetry with other validation routines, though not used
                directly in this check.

        Raises:
            KramError:
                If any pattern present in the old coverage graph is not covered
                by *any* cache-type in the new graph. This indicates a
                configuration change that would drop support for an existing
                message pattern, which is forbidden because it introduces
                replay/first‑play gaps.
    """

        # No coverage holes
        # Check each pattern in the old graph against the new ones
        for old_pat in set().union(*oldGraph.values()):
            covered = False
            for pats in newGraph.values():
                for new_pat in pats:
                    new_msg, new_route = new_pat
                    old_msg, old_route = old_pat

                    # Check if the new message type covers the old message type either by being ANY or the exact same message type
                    msg_ok = (new_msg == "ANY") or (new_msg == old_msg)

                    # Check if the new route covers the old route either by being ANY or the exact same route
                    route_ok = (new_route == "ANY") or (new_route == old_route)

                    # If both are true, the old pattern is considered covered, the code breaks out of the inner loop
                    # so it can move on to the next old pattern
                    if msg_ok and route_ok:
                        covered = True
                        break
                if covered:
                    break
            # If after going through all of the new patterns, an old pattern is still not being covered,
            # the new configuration introduces a coverage hole and must be rejected
            if not covered:
                logger.info(
                    f"Coverage hole detected: old pattern msg={old_msg}, route={old_route} "
                    f"is not covered by ANY new pattern. New graph={newGraph}"
                )
                raise KramError("Coverage hole detected, new configuration is invalid")


    def _pruneMessages(self, rdt_ms):
        """
        Check message ID and prune expired cache entries and associated state.
        rdt (Iso8601): receiver time
        pml (int): prune lag cache value in milliseconds
        d (int): drift lag cache value in milliseconds
        """
        # Initialize a flag to track if pruned
        pruned = False

        # Iterate over all message cache entries
        for (aid, mid), cache in list(self.db.kramMSGC.getTopItemIter()):

            # Convert messsage time from cache to milliseconds Int for comparison
            mdt_ms = int(helping.fromIso8601(cache.mdt).timestamp() * 1000)

            # Get the drift and prune lag values from the cache record
            d = cache.d
            pml = cache.pml

            # Apply the comparison from the whitepaper
            if not rdt_ms - d - pml <= mdt_ms <= rdt_ms + d:
                self.db.kramMSGC.rem(keys=(aid, mid))
                self.db.kramPMKM.rem(keys=(aid, mid))
                self.db.kramPMKS.rem(keys=(aid, mid))
                self.db.kramPMSK.rem(keys=(aid, mid))

                # Remove non Auth Partials
                self._remNonAuthAttachments((aid, mid))

                pruned = True

        return pruned

    def _pruneExchanges(self, rdt_ms):
        """
        Check exchanges ID and prune expired cache entries and associated state.
        rdt (int): receiver time in milliseconds
        pxl (int): prune lag cache value in milliseconds
        """
        # Initialize a flag to track if pruned
        pruned = False

        # Iterate over all message cache entries
        for (aid, xid, mid), cache in list(self.db.kramTMSC.getTopItemIter()):

            # Get the exchange time from the cache
            xdt_ms = int(helping.fromIso8601(cache.xdt).timestamp() * 1000)

            # Get the prune lag values from the cache record
            pxl = cache.pxl

            # Apply the comparison
            if not xdt_ms <= rdt_ms <= xdt_ms + pxl:
                self.db.kramTMSC.rem(keys=(aid, xid, mid))
                self.db.kramPMKM.rem(keys=(aid, mid))
                self.db.kramPMKS.rem(keys=(aid, mid))
                self.db.kramPMSK.rem(keys=(aid, mid))

                # Remove non Auth Partials
                self._remNonAuthAttachments((aid, mid))

                # Drop the xid-level opener record only after the last
                # transaction-cache row for that thread has been pruned.
                if not any(rxid == xid for (_, rxid, _), _ in self.db.kramTMSC.getTopItemIter()):
                    self.db.kramXDT.rem(keys=(xid,))

                pruned = True

        return pruned


class Pruner(doing.Doer):

    def __init__(self, kramer, tock, period=1.0):
        self.kramer = kramer
        self.tock = tock
        super().__init__(doers=[self.do], tock=period)

    def do(self, tymth, tock=0.0, **opts):
        self.wind(tymth)
        self.tock = tock

        while True:
            # compute receiver time in ms
            rdt_ms = int(helping.nowUTC().timestamp() * 1000)

            # check prune both messages and exchanges
            self.kramer._pruneMessages(rdt_ms=rdt_ms)
            self.kramer._pruneExchanges(rdt_ms=rdt_ms)

            # yield back to Doist
            yield self.tock
