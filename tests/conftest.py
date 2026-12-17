"""
Configure PyTest

Use this module to configure pytest
https://docs.pytest.org/en/latest/pythonpath.html

"""
import errno
import os
import shutil
import socket

import lmdb
import multicommand

import pytest

from hio.base import doing

from keri import help, Schemes, Roles
from keri.kering import Vrsn_1_0, Version, Kinds
from keri.core import scheming, coring, routing, eventing, parsing, signing
from keri.help import helping
from keri.recording import EndpointRecord, LocationRecord

from keri.cli import commands

import datetime

WitnessUrls = {
    "wan:tcp": "tcp://127.0.0.1:5632/",
    "wan:http": "http://127.0.0.1:5642/",
    "wes:tcp": "tcp://127.0.0.1:5634/",
    "wes:http": "http://127.0.0.1:5644/",
    "wil:tcp": "tcp://127.0.0.1:5633/",
    "wil:http": "http://127.0.0.1:5643/",
}


@pytest.fixture(scope="session", autouse=True)
def lmdbNoSync():
    """
    Open every test LMDB environment with sync/metasync disabled.

    keripy creates ~150 named sub-databases per Habery + Reger, each in its own
    write transaction. With sync on, every commit fsyncs (F_FULLFSYNC on macOS,
    ~5ms each), so opening one temp keystore costs ~0.85s. Test databases are
    throwaway, so durability is irrelevant here; this drops that to a few ms.
    """
    mp = pytest.MonkeyPatch()
    _open = lmdb.open
    mp.setattr(lmdb, "open", lambda path, **kwa: _open(path, **{**kwa, "sync": False, "metasync": False}))
    yield
    mp.undo()


@pytest.fixture()
def mockHelpingNowUTC(monkeypatch):
    """
    Replace nowUTC universally with fixed value for testing
    """

    def mockNowUTC():
        """
        Use predetermined value for now (current time)
        '2021-01-01T00:00:00.000000+00:00'
        """
        return helping.fromIso8601("2021-01-01T00:00:00.000000+00:00")

    monkeypatch.setattr(helping, "nowUTC", mockNowUTC)


@pytest.fixture()
def mockHelpingNowIso8601(monkeypatch):
    """
    Replace nowIso8601 universally with fixed value for testing
    """

    def mockNowIso8601():
        """
        Use predetermined value for now (current time)
        '2021-01-01T00:00:00.000000+00:00'
        """
        return "2021-06-27T21:26:21.233257+00:00"

    monkeypatch.setattr(helping, "nowIso8601", mockNowIso8601)


@pytest.fixture()
def fakeHelpingClock(monkeypatch):
    """
    Monkeypatch helping.nowUTC and helping.nowIso8601 with a dynamic, mutable clock.
    """

    class FakeClock:
        def __init__(self):
            self._now = helping.fromIso8601("2021-01-01T00:00:00.000000+00:00")

        def set(self, iso):
            """Set time to an ISO8601 string."""
            self._now = helping.fromIso8601(iso)

        def advance(self, seconds=0, milliseconds=0):
            """Move time forward."""
            delta = datetime.timedelta(seconds=seconds, milliseconds=milliseconds)
            self._now = self._now + delta

        def nowUTC(self):
            """Return datetime."""
            return self._now

        def nowIso8601(self):
            """Return ISO8601 string."""
            return helping.toIso8601(self._now)

    clock = FakeClock()

    # Patch both helpers
    monkeypatch.setattr(helping, "nowUTC", clock.nowUTC)
    monkeypatch.setattr(helping, "nowIso8601", clock.nowIso8601)

    return clock


@pytest.fixture()
def mockCoringRandomNonce(monkeypatch):
    """ Replay randomNonce with fixed falue for testing"""

    def mockRandomNonce():
        return "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U"

    @property
    def mockRandomSalt(self):
        return "0AAUiJMii_rPXXCiLTEEaDT7"

    #monkeypatch.setattr(coring, "randomNonce", mockRandomNonce)
    monkeypatch.setattr(coring.Dicter, "_randomNonce", mockRandomNonce)
    monkeypatch.setattr(signing.Salter, "qb64", mockRandomSalt)


@pytest.fixture
def seeder():
    return DbSeed


@pytest.fixture(scope="session", autouse=True)
def isolate_keri_store_roots(tmp_path_factory):
    """Give each pytest-xdist worker its own on-disk root for non-temp stores.

    CI runs ``pytest -n auto``. Several tests open persistent (``temp=False``)
    stores with a fixed name/base (e.g. ``name="test"``), which all resolve to
    the same on-disk path under the store classes' ``HeadDirPath`` -- or
    ``AltHeadDirPath`` when the head dir is not writable, as on CI. Under
    parallel workers those paths collide, so one worker can observe another's
    half-migrated database ("DB version None; migrations must be run") or a
    half-written KEL ("Attempt to replay nonexistent pre=..."). Point each
    worker's store root at its own per-worker temp directory so the paths can
    never overlap.

    Only active under xdist (where ``PYTEST_XDIST_WORKER`` is set); serial runs
    are unchanged. ``temp=True`` stores are unaffected -- they already use
    isolated ``/tmp`` directories. ``LMDBer`` is the base of the db (``Baser``),
    keystore (``Keeper``) and registry (``Reger``) stores, so patching it covers
    all three; ``Configer`` covers the config store.
    """
    if not os.environ.get("PYTEST_XDIST_WORKER"):
        yield
        return

    from keri.db.dbing import LMDBer
    from keri.app.configing import Configer

    root = str(tmp_path_factory.getbasetemp())  # unique per xdist worker
    saved = [(cls, cls.HeadDirPath, cls.AltHeadDirPath)
             for cls in (LMDBer, Configer)]
    for cls in (LMDBer, Configer):
        cls.HeadDirPath = root
        cls.AltHeadDirPath = root
    try:
        yield
    finally:
        for cls, head, alt in saved:
            cls.HeadDirPath = head
            cls.AltHeadDirPath = alt


@pytest.fixture(scope="session")
def unused_tcp_port_factory(tmp_path_factory):
    """Return a callable that allocates currently free TCP listener ports."""

    # Keep test listeners below the macOS automatic port range (49152-65535).
    candidates = iter(range(20000, 30000))
    base = tmp_path_factory.getbasetemp()
    root = base.parent if os.environ.get("PYTEST_XDIST_WORKER") else base
    reservationDir = root / "keripy-port-reservations"
    reservationDir.mkdir(parents=True, exist_ok=True)

    def make():
        for port in candidates:
            try:
                fd = os.open(reservationDir / f"{port}.lock",
                             os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                continue

            os.close(fd)

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    sock.bind(("0.0.0.0", port))
                    sock.listen()
                except OSError as ex:
                    if ex.errno == errno.EADDRINUSE:
                        continue
                    raise

            return port

        raise RuntimeError("unable to allocate an unused TCP port")

    return make


@pytest.fixture()
def unused_tcp_port(unused_tcp_port_factory):
    return unused_tcp_port_factory()


@pytest.fixture()
def witnessPorter(unused_tcp_port_factory):
    """Allocate witness TCP/HTTP ports and matching endpoint URLs for one test."""

    def make(*aliases):
        ports = {}
        urls = {}
        for alias in aliases:
            tcpPort = unused_tcp_port_factory()
            httpPort = unused_tcp_port_factory()
            ports[alias] = {"tcp": tcpPort, "http": httpPort}
            urls[f"{alias}:tcp"] = f"tcp://127.0.0.1:{tcpPort}/"
            urls[f"{alias}:http"] = f"http://127.0.0.1:{httpPort}/"

        return ports, urls

    return make


class DbSeed:
    @staticmethod
    def seedWitEnds(db, witHabs, protocols=None, version=Version, kind=Kinds.json, witnessUrls=None):
        """ Add endpoint and location records for well known test witnesses

        Args:
            db (Baser): database to add records
            witHabs (list): list of witness Habs for whom to create Ends
            protocols (list) array of str protocol names to load URLs for.
        Returns:

        """

        rtr = routing.Router()
        rvy = routing.Revery(db=db, rtr=rtr)
        kvy = eventing.Kevery(db=db, lax=False, local=True, rvy=rvy)
        kvy.registerReplyRoutes(router=rtr)
        psr = parsing.Parser(framed=True, kvy=kvy, rvy=rvy, version=version)

        if protocols is None:
            protocols = [Schemes.tcp, Schemes.http]

        witnessUrls = witnessUrls if witnessUrls is not None else WitnessUrls

        for scheme in protocols:
            msgs = bytearray()
            for hab in witHabs:
                url = witnessUrls[f"{hab.name}:{scheme}"]
                msgs.extend(hab.makeEndRole(eid=hab.pre,
                                            role=Roles.controller,
                                            stamp=help.nowIso8601(),
                                            version=version,
                                            kind=kind,
                                            gvrsn=version,))

                msgs.extend(hab.makeLocScheme(url=url,
                                              scheme=scheme,
                                              stamp=help.nowIso8601(),
                                              version=version,
                                              kind=kind,
                                              gvrsn=version,))
                psr.parse(ims=msgs)

    @staticmethod
    def seedWatcherEnds(db, protocols=None):
        """ Add endpoint and location records for well known test watchers

        Args:
            db (Baser): database to add records
            protocols (list) array of str protocol names to load URLs for.
        Returns:

        """
        if protocols is None:
            protocols = [Schemes.tcp, Schemes.http]

        watEndKeys = ('BGYNONqsgWKDQuKyCNanZ-7DyT0oeb6ectMZ1WGyT7o8', "controller",
                      'BGYNONqsgWKDQuKyCNanZ-7DyT0oeb6ectMZ1WGyT7o8')
        ender = EndpointRecord(allowed=True)  # create new record
        db.ends.pin(keys=watEndKeys, val=ender)  # overwrite

        if Schemes.tcp in protocols:
            locer = LocationRecord(url="tcp://127.0.0.1:5634/")  # create new record
            watLocKeys = ('BGYNONqsgWKDQuKyCNanZ-7DyT0oeb6ectMZ1WGyT7o8', Schemes.tcp)
            db.locs.pin(keys=watLocKeys, val=locer)  # overwrite

        if Schemes.http in protocols:
            httplocer = LocationRecord(url="http://127.0.0.1:5644/")  # create new record
            watHttpLocKeys = ('BGYNONqsgWKDQuKyCNanZ-7DyT0oeb6ectMZ1WGyT7o8', Schemes.http)
            db.locs.pin(keys=watHttpLocKeys, val=httplocer)  # overwrite

    @staticmethod
    def seedSchema(db):
        # EAv8omZ-o3Pk45h72_WnIpt6LTWNzc8hmLjeblpxB9vz
        sad = {'$id': '',
               '$schema': 'http://json-schema.org/draft-07/schema#', 'title': 'Optional Issuee',
               'description': 'A credential with an optional issuee',
               'credentialType': 'UntargetedAttestation',
               'properties': {'v': {'type': 'string'}, 'd': {'type': 'string'}, 'i': {'type': 'string'},
                              'ri': {'description': 'credential status registry', 'type': 'string'},
                              's': {'description': 'schema SAID', 'type': 'string'}, 'a': {'properties': {
                                                                                               'd': {'type': 'string'},
                                                                                               'i': {'type': 'string'},
                                                                                               'dt': {
                                                                                                   'format':
                                                                                                       'date-time',
                                                                                                   'type': 'string'},
                                                                                               'claim': {
                                                                                                   'type': 'string'}},
                                                                                           'additionalProperties':
                                                                                               False,
                                                                                           'required': ['dt',
                                                                                                        'claim'],
                                                                                           'type': 'object'},
                              'e': {'description': 'edges block', 'type': 'object'},
                              'r': {'type': 'object', 'description': 'rules block'}}, 'additionalProperties': False,
               'required': ['i', 'ri', 's', 'd', 'e', 'r'], 'type': 'object'}

        _, sad = coring.Saider.saidify(sad, label=coring.Saids.dollar)
        schemer = scheming.Schemer(sed=sad)
        db.schema.pin(schemer.said, schemer)

        # OLD: "E1MCiPag0EWlqeJGzDA9xxr1bUSUR4fZXtqHDrwdXgbk"
        sad = {'$id': '',
               '$schema': 'http://json-schema.org/draft-07/schema#', 'title': 'Legal Entity vLEI Credential',
               'description': 'A vLEI Credential issued by a Qualified vLEI issuer to a Legal Entity',
               'credentialType': 'LegalEntityvLEICredential',
               'properties': {'v': {'type': 'string'}, 'd': {'type': 'string'}, 'i': {'type': 'string'},
                              'ri': {'description': 'credential status registry', 'type': 'string'},
                              's': {'description': 'schema SAID', 'type': 'string'}, 'a': {'description': 'data block',
                                                                                           'properties': {
                                                                                               'd': {'type': 'string'},
                                                                                               'i': {'type': 'string'},
                                                                                               'dt': {
                                                                                                   'description':
                                                                                                       'issuance date '
                                                                                                       'time',
                                                                                                   'format':
                                                                                                       'date-time',
                                                                                                   'type': 'string'},
                                                                                               'LEI': {
                                                                                                   'type': 'string'}},
                                                                                           'additionalProperties':
                                                                                               False,
                                                                                           'required': ['i', 'dt',
                                                                                                        'LEI'],
                                                                                           'type': 'object'},
                              'e': {'description': 'edges block', 'type': 'object'},
                              'r': {'type': 'object', 'description': 'rules block'}}, 'additionalProperties': False,
               'required': ['i', 'ri', 's', 'd', 'e', 'r'], 'type': 'object'}

        _, sad = coring.Saider.saidify(sad, label=coring.Saids.dollar)
        schemer = scheming.Schemer(sed=sad)
        # NEW: "ENTAoj2oNBFpaniRswwPcca9W1ElEeH2V7ahw68HV4G5
        db.schema.pin(schemer.said, schemer)

        # OLD: "ExBYRwKdVGTWFq1M3IrewjKRhKusW9p9fdsdD0aSTWQI"
        sad = {'$id': '',
               '$schema': 'http://json-schema.org/draft-07/schema#', 'title': 'GLEIF vLEI Credential',
               'description': 'The vLEI Credential issued to GLEIF', 'credentialType': 'GLEIFvLEICredential',
               'type': 'object',
               'properties': {'v': {'type': 'string'}, 'd': {'type': 'string'}, 'i': {'type': 'string'},
                              'ri': {'description': 'credential status registry', 'type': 'string'},
                              's': {'description': 'schema SAID', 'type': 'string'}, 'a': {'description': 'data block',
                                                                                           'properties': {
                                                                                               'd': {'type': 'string'},
                                                                                               'i': {'type': 'string'},
                                                                                               'dt': {
                                                                                                   'description':
                                                                                                       'issuance date '
                                                                                                       'time',
                                                                                                   'format':
                                                                                                       'date-time',
                                                                                                   'type': 'string'},
                                                                                               'LEI': {
                                                                                                   'type': 'string'}},
                                                                                           'additionalProperties':
                                                                                               False,
                                                                                           'required': ['d', 'dt',
                                                                                                        'LEI'],
                                                                                           'type': 'object'},
                              'e': {'type': 'object'}}, 'additionalProperties': False, 'required': ['d', 'i', 'ri']}
        _, sad = coring.Saider.saidify(sad, label=coring.Saids.dollar)
        schemer = scheming.Schemer(sed=sad)
        # NEW: EMQWEcCnVRk1hatTNyK3sIykYSrrFvafX3bHQ9Gkk1kC
        db.schema.pin(schemer.said, schemer)

        # OLD: EPz3ZvjQ_8ZwRKzfA5xzbMW8v8ZWLZhvOn2Kw1Nkqo_Q
        sad = {'$id': '', '$schema':
               'http://json-schema.org/draft-07/schema#', 'title': 'Legal Entity vLEI Credential',
               'description': 'A vLEI Credential issued by a Qualified vLEI issuer to a Legal Entity',
               'credentialType': 'LegalEntityvLEICredential',
               'properties': {'v': {'type': 'string'}, 'd': {'type': 'string'}, 'i': {'type': 'string'},
                              'ri': {'description': 'credential status registry', 'type': 'string'},
                              's': {'description': 'schema SAID', 'type': 'string'}, 'a': {'description': 'data block',
                                                                                           'properties': {
                                                                                               'd': {'type': 'string'},
                                                                                               'i': {'type': 'string'},
                                                                                               'dt': {
                                                                                                   'description':
                                                                                                       'issuance date '
                                                                                                       'time',
                                                                                                   'format':
                                                                                                       'date-time',
                                                                                                   'type': 'string'},
                                                                                               'LEI': {
                                                                                                   'type': 'string'}},
                                                                                           'additionalProperties':
                                                                                               False,
                                                                                           'required': ['i', 'dt',
                                                                                                        'LEI'],
                                                                                           'type': 'object'},
                              'e': {'description': 'edges block',
                                    'properties': {'d': {'description': 'SAID of edges block', 'type': 'string'},
                                                   'qualifiedvLEIIssuervLEICredential': {
                                                       'description': 'node SAID of issuer credential',
                                                       'properties': {'n': {'type': 'string'}},
                                                       'additionalProperties': False, 'required': ['n'],
                                                       'type': 'object'}}, 'additionalProperties': False,
                                    'required': ['d', 'qualifiedvLEIIssuervLEICredential'], 'type': 'object'},
                              'r': {'type': 'array', 'items': {'type': 'object'}, 'description': 'rules block',
                                    'minItems': 0}}, 'additionalProperties': False,
               'required': ['i', 'ri', 's', 'd', 'e', 'r'], 'type': 'object'}
        _, sad = coring.Saider.saidify(sad, label=coring.Saids.dollar)
        schemer = scheming.Schemer(sed=sad)
        # NEW: ED892b40P_GcESs3wOcc2zFvL_GVi2Ybzp9isNTZKqP0
        db.schema.pin(schemer.said, schemer)

        # OLD: EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao
        sad = {'$id': '',
               '$schema': 'http://json-schema.org/draft-07/schema#', 'title': 'Qualified vLEI Issuer Credential',
               'description': 'A vLEI Credential issued by GLEIF to Qualified vLEI Issuers which allows the Qualified '
                              'vLEI Issuers to issue, verify and revoke Legal Entity vLEI Credentials and Legal '
                              'Entity Official Organizational Role vLEI Credentials',
               'credentialType': 'QualifiedvLEIIssuervLEICredential',
               'properties': {'v': {'type': 'string'}, 'd': {'type': 'string'}, 'i': {'type': 'string'},
                              'ri': {'description': 'credential status registry', 'type': 'string'},
                              's': {'description': 'schema SAID', 'type': 'string'}, 'a': {'description': 'data block',
                                                                                           'properties': {
                                                                                               'd': {'type': 'string'},
                                                                                               'i': {'type': 'string'},
                                                                                               'dt': {
                                                                                                   'description':
                                                                                                       'issuance date '
                                                                                                       'time',
                                                                                                   'format':
                                                                                                       'date-time',
                                                                                                   'type': 'string'},
                                                                                               'LEI': {
                                                                                                   'type': 'string'},
                                                                                               'gracePeriod': {
                                                                                                   'default': 90,
                                                                                                   'type': 'integer'}},
                                                                                           'additionalProperties':
                                                                                               False,
                                                                                           'required': ['i', 'dt',
                                                                                                        'LEI'],
                                                                                           'type': 'object'},
                              'e': {'type': 'object'}}, 'additionalProperties': False,
               'required': ['i', 'ri', 's', 'd'], 'type': 'object'}

        _, sad = coring.Saider.saidify(sad, label=coring.Saids.dollar)
        schemer = scheming.Schemer(sed=sad)
        # NEW: EFgnk_c08WmZGgv9_mpldibRuqFMTQN-rAgtD-TCOwbs
        db.schema.pin(schemer.said, schemer)


class Helpers:

    @staticmethod
    def remove_test_dirs(name):
        if os.path.exists(f'/usr/local/var/keri/db/{name}'):
            shutil.rmtree(f'/usr/local/var/keri/db/{name}')
        if os.path.exists(f'/usr/local/var/keri/ks/{name}'):
            shutil.rmtree(f'/usr/local/var/keri/ks/{name}')
        if os.path.exists(f'/usr/local/var/keri/reg/{name}'):
            shutil.rmtree(f'/usr/local/var/keri/reg/{name}')
        if os.path.exists(f'/usr/local/var/keri/cf/{name}.json'):
            os.remove(f'/usr/local/var/keri/cf/{name}.json')
        if os.path.exists(f'/usr/local/var/keri/cf/{name}'):
            shutil.rmtree(f'/usr/local/var/keri/cf/{name}')
        home_keri_db = os.path.expanduser(f'~/.keri/db/{name}')
        if os.path.exists(home_keri_db):
            shutil.rmtree(home_keri_db)
        home_keri_ks = os.path.expanduser(f'~/.keri/ks/{name}')
        if os.path.exists(home_keri_ks):
            shutil.rmtree(home_keri_ks)
        home_keri_reg = os.path.expanduser(f'~/.keri/reg/{name}')
        if os.path.exists(home_keri_reg):
            shutil.rmtree(home_keri_reg)
        home_keri_cf_json = os.path.expanduser(f'~/.keri/cf/{name}.json')
        if os.path.exists(home_keri_cf_json):
            os.remove(home_keri_cf_json)
        home_keri_cf = os.path.expanduser(f'~/.keri/cf/{name}')
        if os.path.exists(home_keri_cf):
            shutil.rmtree(home_keri_cf)


@pytest.fixture
def helpers():
    return Helpers


class CommandDoer(doing.DoDoer):
    """
    DoDoer for running a single command-line command by initializing
    the doers for that command and executing them until they complete.

    """

    def __init__(self, command, **kwa):
        self.command = command
        super(CommandDoer, self).__init__(doers=[doing.doify(self.cmdDo)], **kwa)

    def cmdDo(self, tymth, tock=0.0):
        """  Execute single command from .command by parsing and executing the resulting doers """

        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        parser = multicommand.create_parser(commands)
        args = parser.parse_args(self.command)
        assert args.handler is not None
        doers = args.handler(args)

        self.extend(doers)

        while True:
            done = True
            for doer in doers:
                if not doer.done:
                    done = False

            if done:
                break
            yield self.tock

        return True
