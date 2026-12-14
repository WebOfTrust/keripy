# -*- encoding: utf-8 -*-
"""
tests.help.test_helping module

"""
import pytest

from collections import namedtuple
import datetime
import fractions
import time

from dataclasses import dataclass, asdict

from keri import kering
from keri.help import (isign, sceil, extractValues, dictify, datify, klasify,
                        intToB64, intToB64b, b64ToInt, B64_CHARS, fromIso8601,
                        codeB64ToB2, codeB2ToB64, Reb64, nabSextets,
                        isNamedtuple,
                        nowIso8601, toIso8601, Reld, Reatt, Repath)

def test_utilities():
    """
    Test utility functions
    """
    assert isign(1) == 1
    assert isign(-1) == -1
    assert isign(0) == 0
    assert isign(2) == 1
    assert isign(-1) == -1

    assert isign(1.0) == 1
    assert isign(-1.0) == -1
    assert isign(0.0) == 0

    assert isign(1.5) == 1
    assert isign(-1.5) == -1
    assert isign(0.5) == 1
    assert isign(-0.5) == -1


    assert sceil(0.5) == 1
    assert sceil(-0.5) == -1
    assert sceil(1) == 1
    assert sceil(-1) == -1
    assert sceil(0) == 0
    assert sceil(0.0) == 0

    assert sceil(1.1) == 2
    assert sceil(-1.1) == -2
    assert sceil(2.8) == 3
    assert sceil(-2.8) == -3

    assert sceil(fractions.Fraction(3, 2)) == 2
    assert sceil(fractions.Fraction(-3, 2)) == -2
    assert sceil(fractions.Fraction(0)) == 0


def test_instancetypes():
    """Test functions and classes for determining if obj is a type"""

    Testage = namedtuple("Testage", "x y")
    test = Testage(x=1, y='b')
    assert isNamedtuple(test)

    test = (1, 'b')
    assert isinstance(test, tuple)
    assert not isNamedtuple(test)
    """Done Test"""


def test_datify():
    """
    Test convert dict to dataclass

    dataclass, astuple, asdict, fields,
    """
    @dataclass
    class Point:
        x: float
        y: float

    @dataclass
    class Line:
        a: Point
        b: Point

    line = Line(Point(1,2), Point(3,4))
    assert line == datify(Line, asdict(line))

    assert asdict(line) == {'a': {'x': 1, 'y': 2}, 'b': {'x': 3, 'y': 4}}

    pdict = dict(x=3, y=4)
    pdata = datify(Point, pdict)
    assert isinstance(pdata, Point)

    @dataclass
    class Circle:
        radius: float

        @staticmethod
        def _der(d):
            p = d["perimeter"]
            r = p / 2 / 3.14

            return Circle(radius=r)

    d = {'area': 50.24, 'perimeter': 25.12}
    c = datify(Circle, d)
    assert c.radius == 4

    """End Test"""


def test_dictify():
    """
    Test convert dataclass to dict
    """

    @dataclass
    class Point:
        x: float
        y: float

    @dataclass
    class Line:
        a: Point
        b: Point

    line = Line(Point(1, 2), Point(3, 4))
    assert dictify(line) == {'a': {'x': 1, 'y': 2}, 'b': {'x': 3, 'y': 4}}

    @dataclass
    class Circle:
        radius: float

        def _ser(self):
            d = dict(
                area=self.radius**2*3.14,
                perimeter=2*self.radius*3.14
            )

            return d

    c = Circle(radius=4)
    assert dictify(c) == {'area': 50.24, 'perimeter': 25.12}


def test_klasify():
    """
    Test klasify utility function
    """
    from keri.core import Dater, Seqner, Diger

    dater = Dater(dts="2021-01-01T00:00:00.000000+00:00")
    assert dater.qb64 == '1AAG2021-01-01T00c00c00d000000p00c00'

    seqner = Seqner(sn=20)
    assert seqner.qb64 == '0AAAAAAAAAAAAAAAAAAAAAAU'

    diger = Diger(ser=b"Hello Me Maties.")
    assert diger.qb64 == 'ELq6uSA62FaWKAQf2rclt4D1wRAeVwQ7hBucDG43GrsJ'

    sers = (dater.qb64, seqner.qb64, diger.qb64)
    klases = (Dater, Seqner, Diger)
    triple = klasify(sers=sers, klases=klases)
    results = tuple(val.qb64 for val in triple)
    assert sers == results

    args = ("qb64", "snh", "qb64")
    sers = (dater.qb64, seqner.snh, diger.qb64)
    triple = klasify(sers=sers, klases=klases, args=args)
    results = tuple(val.qb64 for val in triple)
    assert results == (dater.qb64, seqner.qb64, diger.qb64)

    klases = (str, Seqner, Diger)
    args = (None, "snh", "qb64")
    sers = (25, f"{seqner.sn:032x}", diger.qb64)
    assert sers == (25,
                    '00000000000000000000000000000014',
                    'ELq6uSA62FaWKAQf2rclt4D1wRAeVwQ7hBucDG43GrsJ')
    t, s, d = klasify(sers=sers, klases=klases, args=args)
    assert t == "25"
    assert s.sn == 20
    assert d.qb64 == diger.qb64


    klases = (None, Seqner, Diger)
    args = (None, "snh", "qb64")
    sers = ("hello", f"{seqner.sn:032x}", diger.qb64)
    t, s, d = klasify(sers=sers, klases=klases, args=args)
    assert t == "hello"
    assert s.sn == 20
    assert d.qb64 == diger.qb64

    """Done Test"""


def test_extractvalues():
    """
    Test function extractValues
    """

    ked = dict(vs="KERI10JSON0000fb_",
               pre="DAuhyBcPZEZLK-fcw5tzHn2N46wRCG_ZOoeKtWTOunRA",
               sn="0",
               ilk="icp",
               sith="1",
               keys=["DAuhyBcPZEZLK-fcw5tzHn2N46wRCG_ZOoeKtWTOunRA"],
               nxt="EGAPkzNZMtX-QiVgbRbyAIZGoXvbGv9IPb0foWTZvI_4",
               toad="0",
               wits=[],  # list of qb64 may be empty
               cnfg=["EO"],
               )

    labels = ["vs", "ilk", "sith", "keys", "nxt", "toad", "wits", "cnfg"]

    values = extractValues(ked=ked, labels=labels)

    assert values == [  'KERI10JSON0000fb_',
                        'icp',
                        '1',
                        'DAuhyBcPZEZLK-fcw5tzHn2N46wRCG_ZOoeKtWTOunRA',
                        'EGAPkzNZMtX-QiVgbRbyAIZGoXvbGv9IPb0foWTZvI_4',
                        '0',
                        'EO'
                    ]


    ser = "".join(values)

    assert ser == ('KERI10JSON0000fb_icp1DAuhyBcPZEZLK-fcw5tzHn2N46wRCG_ZOoeKtW'
                   'TOunRAEGAPkzNZMtX-QiVgbRbyAIZGoXvbGv9IPb0foWTZvI_40EO')
    """End Test"""


def test_iso8601():
    """
    Test datetime ISO 8601 helpers
    """
    # dts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    dts = '2020-08-22T20:34:41.687702+00:00'
    dt = fromIso8601(dts)
    assert dt.year == 2020
    assert dt.month == 8
    assert dt.day == 22

    dtb = b'2020-08-22T20:34:41.687702+00:00'
    dt = fromIso8601(dts)
    assert dt.year == 2020
    assert dt.month == 8
    assert dt.day == 22


    dts1 = nowIso8601()
    dt1 = fromIso8601(dts1)

    # Add a small delay to ensure timestamps are different
    time.sleep(0.001)

    dts2 = nowIso8601()
    dt2 = fromIso8601(dts2)

    assert dt2 > dt1

    assert dts1 == toIso8601(dt1)
    assert dts2 == toIso8601(dt2)

    time.sleep(0.001)

    dts3 = toIso8601()
    dt3 = fromIso8601(dts3)

    assert dt3 > dt2

    td = dt3 - dt2  # timedelta
    assert td.microseconds > 0.0

    dt4 = dt + datetime.timedelta(seconds=25.0)
    dts4 = toIso8601(dt4)
    assert dts4 == '2020-08-22T20:35:06.687702+00:00'
    dt4 = fromIso8601(dts4)
    assert (dt4 - dt).seconds == 25.0

    # test for microseconds zero
    dts = "2021-01-01T00:00:00.000000+00:00"
    dt = fromIso8601(dts)
    dts1 = toIso8601(dt)
    assert dts1 == dts
    """ End Test """


def test_legaldate_regex():
    """Test using the Reld legal date regex

    Statutory Legal Date
    LDREX0 = (rb'(?P<year0>[0-9]{4})-(?P<month0>[0-9]{2})-(?P<day0>[0-9]{2})\Z')
    LDREX1 = (rb'__(?P<year1>[0-9]{4})(?P<month1>[0-9]{2})(?P<day1>[0-9]{2})\Z')
    LDREX2 = (rb'(?P<year2>[0-9]{4})(?P<month2>[0-9]{2})(?P<day2>[0-9]{2})\Z')
    LDREX = LDREX0 + rb'|' + LDREX1 + rb'|' + LDREX2
    Reld = re.compile(LDREX)
    three formats  2026-12-01, __20261201, 20261201
    match = Reld.prefixmatch(b"20261201")
    match.groupdict()
    """
    match = Reld.match("2026-12-01")
    assert match
    assert match.groupdict() == \
    {
        'year0': '2026',
        'month0': '12',
        'day0': '01',
        'year1': None,
        'month1': None,
        'day1': None,
        'year2': None,
        'month2': None,
        'day2': None
    }
    match = Reld.match("__20261201")
    assert match
    assert match.groupdict() == \
    {
        'year0': None,
        'month0': None,
        'day0': None,
        'year1': '2026',
        'month1': '12',
        'day1': '01',
        'year2': None,
        'month2': None,
        'day2': None
    }
    match = Reld.match("20261201")
    assert match
    assert match.groupdict() == \
    {
        'year0': None,
        'month0': None,
        'day0': None,
        'year1': None,
        'month1': None,
        'day1': None,
        'year2': '2026',
        'month2': '12',
        'day2': '01'
    }
    match = Reld.match("05160621")
    assert match
    assert match.groupdict() == \
    {
        'year0': None,
        'month0': None,
        'day0': None,
        'year1': None,
        'month1': None,
        'day1': None,
        'year2': '0516',
        'month2': '06',
        'day2': '21'
    }

    assert not Reld.match("020261201")
    assert not Reld.match("_20261201")
    assert not Reld.match("2026-12-1")
    assert not Reld.match("2026-1-01")
    assert not Reld.match("26-12-01")
    """Done Test"""


def test_b64_conversions():
    """
    Test Base64 conversion utility routines
    """

    cs = intToB64(0)
    assert cs == "A"
    i = b64ToInt(cs)
    assert i == 0

    cs = intToB64(0, l=0)
    assert cs == ""
    with pytest.raises(kering.ConversionError):
        i = b64ToInt(cs)

    cs = intToB64(None, l=0)
    assert cs == ""
    with pytest.raises(kering.ConversionError):
        i = b64ToInt(cs)

    cs = intToB64b(0)
    assert cs == b"A"
    i = b64ToInt(cs)
    assert i == 0

    cs = intToB64(27)
    assert cs == "b"
    i = b64ToInt(cs)
    assert i == 27

    cs = intToB64b(27)
    assert cs == b"b"
    i = b64ToInt(cs)
    assert i == 27

    cs = intToB64(27, l=2)
    assert cs == "Ab"
    i = b64ToInt(cs)
    assert i == 27

    cs = intToB64b(27, l=2)
    assert cs == b"Ab"
    i = b64ToInt(cs)
    assert i == 27

    cs = intToB64(80)
    assert cs == "BQ"
    i = b64ToInt(cs)
    assert i == 80

    cs = intToB64b(80)
    assert cs == b"BQ"
    i = b64ToInt(cs)
    assert i == 80

    cs = intToB64(4095)
    assert cs == '__'
    i = b64ToInt(cs)
    assert i == 4095

    cs = intToB64b(4095)
    assert cs == b'__'
    i = b64ToInt(cs)
    assert i == 4095

    cs = intToB64(4096)
    assert cs == 'BAA'
    i = b64ToInt(cs)
    assert i == 4096

    cs = intToB64b(4096)
    assert cs == b'BAA'
    i = b64ToInt(cs)
    assert i == 4096

    cs = intToB64(6011)
    assert cs == "Bd7"
    i = b64ToInt(cs)
    assert i == 6011

    cs = intToB64b(6011)
    assert cs == b"Bd7"
    i = b64ToInt(cs)
    assert i == 6011

    s = "-BAC"
    b = codeB64ToB2(s[:])
    assert len(b) == 3
    assert b == b'\xf8\x10\x02'
    t = codeB2ToB64(b, 4)
    assert t == s[:]
    i = int.from_bytes(b, 'big')
    assert i == 0o76010002
    i >>= 2 * (len(s) % 4)
    assert i == 0o76010002
    p = nabSextets(b, 4)
    assert p == b'\xf8\x10\x02'

    b = codeB64ToB2(s[:3])
    assert len(b) == 3
    assert b == b'\xf8\x10\x00'
    t = codeB2ToB64(b, 3)
    assert t == s[:3]
    i = int.from_bytes(b, 'big')
    assert i == 0o76010000
    i >>= 2 * (len(s[:3]) % 4)
    assert i == 0o760100
    p = nabSextets(b, 3)
    assert p == b'\xf8\x10\x00'

    b = codeB64ToB2(s[:2])
    assert len(b) == 2
    assert b == b'\xf8\x10'
    t = codeB2ToB64(b, 2)
    assert t == s[:2]
    i = int.from_bytes(b, 'big')
    assert i == 0o174020
    i >>= 2 * (len(s[:2]) % 4)
    assert i == 0o7601
    p = nabSextets(b, 2)
    assert p == b'\xf8\x10'

    b = codeB64ToB2(s[:1])
    assert len(b) == 1
    assert b == b'\xf8'
    t = codeB2ToB64(b, 1)
    assert t == s[:1]
    i = int.from_bytes(b, 'big')
    assert i == 0o370
    i >>= 2 * (len(s[:1]) % 4)
    assert i == 0o76
    p = nabSextets(b, 1)
    assert p == b'\xf8'

    assert B64_CHARS == ('A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N',
                         'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z',
                         'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n',
                         'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
                         '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '-', '_')
    assert '@' not in B64_CHARS
    assert 'A' in B64_CHARS

    text = b"-A-Bg-1-3-cd"
    match = Reb64.match(text)
    assert match
    assert match is not None

    text = b''
    match = Reb64.match(text)
    assert match
    assert match is not None

    text = b'123#$'
    match = Reb64.match(text)
    assert not match
    assert match is None

    """End Test"""




def test_reatt():
    """Test regular expression Reatt for attribute name """
    name = b""  # empty not match requires at least one non-empty char
    assert not Reatt.match(name)

    name = b"hello"
    assert Reatt.match(name)

    name = b"_hello"
    assert Reatt.match(name)

    name = b"hell1"
    assert Reatt.match(name)

    name = b"1hello"
    assert not Reatt.match(name)

    name = b"hello.hello"
    assert not Reatt.match(name)
    """Done Test"""


def test_repath():
    """Test regular expression Repath for path part"""

    name = b""  # empty matches
    assert Repath.match(name)

    name = b"hello"
    assert Repath.match(name)

    name = b"_hello"
    assert Repath.match(name)

    name = b"hell1"
    assert Repath.match(name)

    name = b"1hello"
    assert Repath.match(name)

    name = b"hello.hello"
    assert not Repath.match(name)

    name = b"hello-hello"
    assert not Repath.match(name)

    name = b"-hello"
    assert not Repath.match(name)

    name = b"hello-"
    assert not Repath.match(name)
    """Done Test"""


if __name__ == "__main__":
    test_utilities()
    test_instancetypes()
    test_datify()
    test_dictify()
    test_klasify()
    test_extractvalues()
    test_iso8601()
    test_legaldate_regex()
    test_b64_conversions()
    test_reatt()
    test_repath()
