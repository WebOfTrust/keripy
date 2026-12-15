# -*- encoding: utf-8 -*-
"""
tests.core.test_indexing module

"""
from base64 import urlsafe_b64decode as decodeB64
import blake3
import pysodium
import pytest

from keri.kering import (ShortageError, EmptyMaterialError, RawMaterialError,
                         InvalidCodeError, InvalidSizeError)
from keri.core import (Texter, Counter, Indexer, Matter, Cigar,
                       Verfer, Prefixer, Signer, Salter, Cipher,
                       Encrypter, Decrypter, Streamer,
                       Codens, CiXDex, MtrDex, IdrDex, Tiers, CtrDex_2_0)


def test_signer():
    """
    Test Signer instance
    """
    signer = Signer()  # defaults provide Ed25519 signer Ed25519 verfer
    assert signer.code == MtrDex.Ed25519_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.verfer.code == MtrDex.Ed25519
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    # create something to sign and verify
    ser = b'abcdefghijklmnopqrstuvwxyz0123456789'

    cigar = signer.sign(ser)
    assert cigar.code == MtrDex.Ed25519_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    result = signer.verfer.verify(cigar.raw, ser)
    assert result == True

    index = 0
    siger = signer.sign(ser, index=index)
    assert siger.code == IdrDex.Ed25519_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == index
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True
    result = signer.verfer.verify(siger.raw, ser + b'ABCDEFG')
    assert result == False

    assert cigar.raw == siger.raw

    with pytest.raises(ValueError):  # use invalid code not SEED type code
        signer = Signer(code=MtrDex.Ed25519N)

    # Non transferable defaults
    signer = Signer(transferable=False)  # Ed25519N verifier
    assert signer.code == MtrDex.Ed25519_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.verfer.code == MtrDex.Ed25519N
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    cigar = signer.sign(ser)
    assert cigar.code == MtrDex.Ed25519_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    result = signer.verfer.verify(cigar.raw, ser)
    assert result == True

    siger = signer.sign(ser, index=0)
    assert siger.code == IdrDex.Ed25519_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == index
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True
    result = signer.verfer.verify(siger.raw, ser + b'ABCDEFG')
    assert result == False


    # non default seed
    seed = pysodium.randombytes(pysodium.crypto_sign_SEEDBYTES)
    signer = Signer(raw=seed, code=MtrDex.Ed25519_Seed)
    assert signer.code == MtrDex.Ed25519_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.raw == seed
    assert signer.verfer.code == MtrDex.Ed25519
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    cigar = signer.sign(ser)
    assert cigar.code == MtrDex.Ed25519_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    result = signer.verfer.verify(cigar.raw, ser)
    assert result == True

    index = 1
    siger = signer.sign(ser, index=index)
    assert siger.code == IdrDex.Ed25519_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == index
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True

    assert cigar.raw == siger.raw

    # different both so Big
    ondex = 3
    siger = signer.sign(ser, index=index, ondex=ondex)
    assert siger.code == IdrDex.Ed25519_Big_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == ondex
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True

    # same but Big
    index = 67
    siger = signer.sign(ser, index=index)
    assert siger.code == IdrDex.Ed25519_Big_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == index
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True

    # different both so Big
    ondex = 67
    siger = signer.sign(ser, index=index, ondex=ondex)
    assert siger.code == IdrDex.Ed25519_Big_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == ondex
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True

    # current only
    index = 4
    siger = signer.sign(ser, index=index, only=True)
    assert siger.code == IdrDex.Ed25519_Crt_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == None
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True

    # ignores ondex if only
    siger = signer.sign(ser, index=index, only=True, ondex=index+2)
    assert siger.code == IdrDex.Ed25519_Crt_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == None
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True

    # big current only
    index = 65
    siger = signer.sign(ser, index=index, only=True)
    assert siger.code == IdrDex.Ed25519_Big_Crt_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == None
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True

    # ignores ondex if only
    siger = signer.sign(ser, index=index, only=True, ondex=index+2)
    assert siger.code == IdrDex.Ed25519_Big_Crt_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == None
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True

    with pytest.raises(ValueError):  # use invalid code not SEED type code
        signer = Signer(raw=seed, code=MtrDex.Ed25519N)

    # Test Secp256r1, default seed
    signer = Signer(code=MtrDex.ECDSA_256r1_Seed)
    assert signer.code == MtrDex.ECDSA_256r1_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.verfer.code == MtrDex.ECDSA_256r1
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    cigar = signer.sign(ser)
    assert cigar.code == MtrDex.ECDSA_256r1_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    result = signer.verfer.verify(cigar.raw, ser)
    assert result is True

    # Test non-default seed
    seed = pysodium.randombytes(pysodium.crypto_sign_SEEDBYTES)
    signer = Signer(raw=seed, code=MtrDex.ECDSA_256r1_Seed)
    assert signer.code == MtrDex.ECDSA_256r1_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.raw == seed
    assert signer.verfer.code == MtrDex.ECDSA_256r1
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    # Test hardcoded seed
    seed = (b'\x9f{\xa8\xa7\xa8C9\x96&\xfa\xb1\x99\xeb\xaa \xc4\x1bG\x11\xc4\xaeSAR\xc9\xbd\x04\x9d\x85)~\x93')
    signer = Signer(raw=seed, code=MtrDex.ECDSA_256r1_Seed)
    assert signer.code == MtrDex.ECDSA_256r1_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.raw == seed
    assert signer.verfer.code == MtrDex.ECDSA_256r1
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)
    assert signer.qb64 == "QJ97qKeoQzmWJvqxmeuqIMQbRxHErlNBUsm9BJ2FKX6T"
    assert signer.verfer.qb64 == "1AAJA3cK_P2CDlh-_EMFPvyqTPI1POkw-dr14DANx5JEXDCZ"

    # Test vectors from CERSide
    seed = (b'\x35\x86\xc9\xa0\x4d\x33\x67\x85\xd5\xe4\x6a\xda\x62\xf0\x54\xc5\xa5\xf4\x32\x3f\x46\xcb\x92\x23\x07'
            b'\xe0\xe2\x79\xb7\xe5\xf5\x0a')
    verkey = (b"\x03\x16\x99\xbc\xa0\x51\x8f\xa6\x6c\xb3\x5d\x6b\x0a\x92\xf6\x84\x96\x28\x7b\xb6\x64\xe8\xe8\x57\x69"
              b"\x15\xb8\xea\x9a\x02\x06\x2a\xff")
    sig = (b'\x8c\xfa\xb4\x40\x01\xd2\xab\x4a\xbc\xc5\x96\x8b\xa2\x65\x76\xcd\x51\x9d\x3b\x40\xc3\x35\x21\x73\x9a\x1b'
           b'\xe8\x2f\xe1\x30\x28\xe1\x07\x90\x08\xa6\x42\xd7\x3f\x36\x8c\x96\x32\xff\x01\x64\x03\x18\x08\x85\xb8\xa4'
           b'\x97\x76\xbe\x9c\xe4\xd7\xc5\xe7\x05\xda\x51\x23')

    signerqb64 = "QDWGyaBNM2eF1eRq2mLwVMWl9DI_RsuSIwfg4nm35fUK"
    verferqb64 = "1AAJAxaZvKBRj6Zss11rCpL2hJYoe7Zk6OhXaRW46poCBir_"
    cigarqb64 = "0ICM-rRAAdKrSrzFlouiZXbNUZ07QMM1IXOaG-gv4TAo4QeQCKZC1z82jJYy_wFkAxgIhbikl3a-nOTXxecF2lEj"

    ser = b'abc'
    signer = Signer(raw=seed, code=MtrDex.ECDSA_256r1_Seed)
    cigar = signer.sign(ser)
    assert signer.code == MtrDex.ECDSA_256r1_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.raw == seed
    assert signer.qb64 == signerqb64

    assert signer.verfer.code == MtrDex.ECDSA_256r1
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)
    assert signer.verfer.raw == verkey
    assert signer.verfer.qb64 == verferqb64

    assert cigar.code == MtrDex.ECDSA_256r1_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    assert signer.verfer.verify(cigar.raw, ser)
    assert signer.verfer.verify(sig, ser)

    cigar = Cigar(raw=sig, code=MtrDex.ECDSA_256r1_Sig)
    assert cigar.qb64 == cigarqb64


    # Test Secp256k1, default seed
    signer = Signer(code=MtrDex.ECDSA_256k1_Seed)
    assert signer.code == MtrDex.ECDSA_256k1_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.verfer.code == MtrDex.ECDSA_256k1
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    # create something to sign and verify
    ser = b'abcdefghijklmnopqrstuvwxyz0123456789'

    cigar = signer.sign(ser)
    assert cigar.code == MtrDex.ECDSA_256k1_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    result = signer.verfer.verify(cigar.raw, ser)
    assert result is True

    index = 0
    siger = signer.sign(ser, index=index)
    assert siger.code == IdrDex.ECDSA_256k1_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == index
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True
    result = signer.verfer.verify(siger.raw, ser + b'ABCDEFG')
    assert result == False

    # Non transferable
    signer = Signer(code=MtrDex.ECDSA_256k1_Seed, transferable=False)  # ECDSA_256k1N verifier
    assert signer.code == MtrDex.ECDSA_256k1_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.verfer.code == MtrDex.ECDSA_256k1N
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    cigar = signer.sign(ser)
    assert cigar.code == MtrDex.ECDSA_256k1_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    result = signer.verfer.verify(cigar.raw, ser)
    assert result == True

    siger = signer.sign(ser, index=0)
    assert siger.code == IdrDex.ECDSA_256k1_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == index
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True
    result = signer.verfer.verify(siger.raw, ser + b'ABCDEFG')
    assert result == False

    # Test non-default seed
    seed = pysodium.randombytes(pysodium.crypto_sign_SEEDBYTES)
    signer = Signer(raw=seed, code=MtrDex.ECDSA_256k1_Seed)
    assert signer.code == MtrDex.ECDSA_256k1_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.raw == seed
    assert signer.verfer.code == MtrDex.ECDSA_256k1
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    cigar = signer.sign(ser)
    assert cigar.code == MtrDex.ECDSA_256k1_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    result = signer.verfer.verify(cigar.raw, ser)
    assert result == True

    index = 1
    siger = signer.sign(ser, index=index)
    assert siger.code == IdrDex.ECDSA_256k1_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == index
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True
    result = signer.verfer.verify(siger.raw, ser + b'ABCDEFG')
    assert result == False

    # different both so Big
    ondex = 3
    siger = signer.sign(ser, index=index, ondex=ondex)
    assert siger.code == IdrDex.ECDSA_256k1_Big_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == ondex
    result = signer.verfer.verify(siger.raw, ser)
    assert result == True

    # Test hardcoded seed from CERSide
    seed = (b'\x9f{\xa8\xa7\xa8C9\x96&\xfa\xb1\x99\xeb\xaa \xc4\x1bG\x11\xc4\xaeSAR\xc9\xbd\x04\x9d\x85)~\x93')
    signer = Signer(raw=seed, code=MtrDex.ECDSA_256k1_Seed)
    assert signer.code == MtrDex.ECDSA_256k1_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.raw == seed
    assert signer.verfer.code == MtrDex.ECDSA_256k1
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)
    assert signer.qb64 == "JJ97qKeoQzmWJvqxmeuqIMQbRxHErlNBUsm9BJ2FKX6T"
    assert signer.verfer.qb64 == "1AABAg299p5IMvuw71HW_TlbzGq5cVOQ7bRbeDuhheF-DPYk"

    # Test vectors from CERSide
    seed = (b'\x7f\x98\x0a\x3b\xe4\x45\xd7\x8c\xc9\x79\xa1\xee\x26\x20\x9c\x17\x71\x16\xab\xa6\xd6\xf1\x6a\x01\xe7\xb3\xce\xfe\xe2\x6c\x06\x08')
    verkey = (b"\x02\xdb\x98\x33\x85\xa8\x0e\xbb\x7c\x15\x5d\xdd\xc6\x47\x6a\x24\x07\x9a\x7c\x96\x5f\x05\x0f\x62\xde\x2d\x47\x56\x9b\x54\x29\x16\x79")
    sig = (b'\x5f\x80\xc0\x5a\xe4\x71\x32\x5d\xf7\xcb\xdb\x1b\xc2\xf4\x11\xc3\x05\xaf\xf4\xbe\x3b\x7e\xac\x3e\x8c\x15'
           b'\x3a\x9f\xa5\x0a\x3d\x69\x75\x45\x93\x34\xc8\x96\x2b\xfe\x79\x8d\xd1\x4e\x9c\x1f\x6c\xa7\xc8\x12\xd6'
           b'\x7a\x6c\xc5\x74\x9f\xef\x8d\xa7\x25\xa2\x95\x47\xcc')

    signerqb64 = "JH-YCjvkRdeMyXmh7iYgnBdxFqum1vFqAeezzv7ibAYI"
    verferqb64 = "1AABAtuYM4WoDrt8FV3dxkdqJAeafJZfBQ9i3i1HVptUKRZ5"
    cigarqb64 = "0CBfgMBa5HEyXffL2xvC9BHDBa_0vjt-rD6MFTqfpQo9aXVFkzTIliv-eY3RTpwfbKfIEtZ6bMV0n--NpyWilUfM"

    ser = b'abc'
    signer = Signer(raw=seed, code=MtrDex.ECDSA_256k1_Seed)
    cigar = signer.sign(ser)
    assert signer.code == MtrDex.ECDSA_256k1_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.raw == seed
    assert signer.qb64 == signerqb64

    assert signer.verfer.code == MtrDex.ECDSA_256k1
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)
    assert signer.verfer.raw == verkey
    assert signer.verfer.qb64 == verferqb64

    assert cigar.code == MtrDex.ECDSA_256k1_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    assert signer.verfer.verify(cigar.raw, ser)
    assert signer.verfer.verify(sig, ser)

    cigar = Cigar(raw=sig, code=MtrDex.ECDSA_256k1_Sig)
    assert cigar.qb64 == cigarqb64

    # test ed448
    seed = blake3.blake3(b"fakesalt", derive_key_context="test").digest(length=57)
    assert len(seed) == 57  # 24 bit aligned so no pad characters when B64
    ser = b'abc'
    signer = Signer(raw=seed, code=MtrDex.Ed448_Seed)
    assert signer.code == MtrDex.Ed448_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.raw == seed
    assert signer.verfer.code == MtrDex.Ed448
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    cigar = signer.sign(ser)
    assert cigar.code == MtrDex.Ed448_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    assert signer.verfer.verify(cigar.raw, ser)
    assert not signer.verfer.verify(cigar.raw, ser + b'1234')

    index = 1
    siger = signer.sign(ser, index=index, code=MtrDex.Ed448_Seed)
    assert siger.code == IdrDex.Ed448_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == index
    assert signer.verfer.verify(siger.raw, ser)
    assert not signer.verfer.verify(siger.raw, ser + b'ABCDEFG')


    # test ecdsa_secp384r1
    seed = blake3.blake3(b"fakesalt", derive_key_context="test").digest(length=48)
    assert len(seed) == 48  # 24 bit aligned so no pad characters when B64
    ser = b'abc'
    signer = Signer(raw=seed, code=MtrDex.ECDSA_384r1_Seed)
    assert signer.code == MtrDex.ECDSA_384r1_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.raw == seed
    assert signer.verfer.code == MtrDex.ECDSA_384r1
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    cigar = signer.sign(ser)
    assert cigar.code == MtrDex.ECDSA_384r1_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    assert signer.verfer.verify(cigar.raw, ser)
    assert not signer.verfer.verify(cigar.raw, ser + b'1234')

    index = 1
    siger = signer.sign(ser, index=index, code=MtrDex.ECDSA_384r1_Seed)
    assert siger.code == IdrDex.ECDSA_384r1_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == index
    assert signer.verfer.verify(siger.raw, ser)
    assert not signer.verfer.verify(siger.raw, ser + b'ABCDEFG')

    # test ecdsa_secp521r1
    seed = blake3.blake3(b"fakesalt", derive_key_context="test").digest(length=66)
    assert len(seed) == 66  # 24 bit aligned so no pad characters when B64
    d = int.from_bytes(seed, byteorder="big")
    d = (d & ((1 << 521) - 1))  # mask off 7 MSbs
    seed = d.to_bytes(66, byteorder='big')

    ser = b'abc'
    signer = Signer(raw=seed, code=MtrDex.ECDSA_521r1_Seed)
    assert signer.code == MtrDex.ECDSA_521r1_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.raw == seed
    assert signer.verfer.code == MtrDex.ECDSA_521r1
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    cigar = signer.sign(ser)
    assert cigar.code == MtrDex.ECDSA_521r1_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    assert signer.verfer.verify(cigar.raw, ser)
    assert not signer.verfer.verify(cigar.raw, ser + b'1234')

    index = 1
    siger = signer.sign(ser, index=index, code=MtrDex.ECDSA_521r1_Seed)
    assert siger.code == IdrDex.ECDSA_521r1_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == index
    assert signer.verfer.verify(siger.raw, ser)
    assert not signer.verfer.verify(siger.raw, ser + b'ABCDEFG')

    # test mldsa_44
    seed = blake3.blake3(b"fakesalt", derive_key_context="test").digest(length=32)
    assert len(seed) == 32  # 1pad when Base64
    ser = b'abc'
    signer = Signer(raw=seed, code=MtrDex.MLDSA_44_Seed)
    assert signer.code == MtrDex.MLDSA_44_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.raw == seed
    assert signer.verfer.code == MtrDex.MLDSA_44
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    cigar = signer.sign(ser)
    assert cigar.code == MtrDex.MLDSA_44_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    assert signer.verfer.verify(cigar.raw, ser)
    assert not signer.verfer.verify(cigar.raw, ser + b'1234')

    index = 1
    siger = signer.sign(ser, index=index, code=MtrDex.MLDSA_44_Seed)
    assert siger.code == IdrDex.MLDSA_44_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == index
    assert signer.verfer.verify(siger.raw, ser)
    assert not signer.verfer.verify(siger.raw, ser + b'ABCDEFG')

    # test mldsa_65
    seed = blake3.blake3(b"fakesalt", derive_key_context="test").digest(length=32)
    assert len(seed) == 32  # 1pad when Base64
    ser = b'abc'
    signer = Signer(raw=seed, code=MtrDex.MLDSA_65_Seed)
    assert signer.code == MtrDex.MLDSA_65_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.raw == seed
    assert signer.verfer.code == MtrDex.MLDSA_65
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    cigar = signer.sign(ser)
    assert cigar.code == MtrDex.MLDSA_65_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    assert signer.verfer.verify(cigar.raw, ser)
    assert not signer.verfer.verify(cigar.raw, ser + b'1234')

    index = 1
    siger = signer.sign(ser, index=index, code=MtrDex.MLDSA_65_Seed)
    assert siger.code == IdrDex.MLDSA_65_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == index
    assert signer.verfer.verify(siger.raw, ser)
    assert not signer.verfer.verify(siger.raw, ser + b'ABCDEFG')

    # test mldsa_87
    seed = blake3.blake3(b"fakesalt", derive_key_context="test").digest(length=32)
    assert len(seed) == 32  # 1pad when Base64
    ser = b'abc'
    signer = Signer(raw=seed, code=MtrDex.MLDSA_87_Seed)
    assert signer.code == MtrDex.MLDSA_87_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.raw == seed
    assert signer.verfer.code == MtrDex.MLDSA_87
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    cigar = signer.sign(ser)
    assert cigar.code == MtrDex.MLDSA_87_Sig
    assert len(cigar.raw) == Matter._rawSize(cigar.code)
    assert signer.verfer.verify(cigar.raw, ser)
    assert not signer.verfer.verify(cigar.raw, ser + b'1234')

    index = 1
    siger = signer.sign(ser, index=index, code=MtrDex.MLDSA_87_Seed)
    assert siger.code == IdrDex.MLDSA_87_Sig
    assert len(siger.raw) == Indexer._rawSize(siger.code)
    assert siger.index == index
    assert siger.ondex == index
    assert signer.verfer.verify(siger.raw, ser)
    assert not signer.verfer.verify(siger.raw, ser + b'ABCDEFG')


    # test with only and ondex parameters

    """ Done Test """


def test_salter():
    """
    Test the support functionality for salter subclass of crymat
    """
    salter = Salter()  # defaults to CryTwoDex.Salt_128
    assert salter.code == MtrDex.Salt_128
    assert len(salter.raw) == Matter._rawSize(salter.code) == 16

    raw = b'0123456789abcdef'
    salter = Salter(raw=raw)
    assert salter.raw == raw
    assert salter.qb64 == '0AAwMTIzNDU2Nzg5YWJjZGVm'  #'0ACDEyMzQ1Njc4OWFiY2RlZg'

    signer = salter.signer(path="01", temp=True)  # defaults to Ed25519
    assert signer.code == MtrDex.Ed25519_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.verfer.code == MtrDex.Ed25519
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)
    assert signer.qb64 == 'AMPsqBZxWdtYpBhrWnKYitwFa77s902Q-nX3sPTzqs0R'
    assert signer.verfer.qb64 == 'DFYFwZJOMNy3FknECL8tUaQZRBUyQ9xCv6F8ckG-UCrC'  #

    signer = salter.signer(path="01")  # defaults to Ed25519 temp = False level="low"
    assert signer.code == MtrDex.Ed25519_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.verfer.code == MtrDex.Ed25519
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)
    assert signer.qb64 == 'AEkqQiNTexWB9fTLpgJp_lXW63tFlT-Y0_mgQww4o-dC'
    assert signer.verfer.qb64 == 'DPJGyH9H1M_SUSf18RzX8OqdyhxEyZJpKm5Em0PnpsWd'

    salter = Salter(qb64='0AAwMTIzNDU2Nzg5YWJjZGVm')
    assert salter.raw == raw
    assert salter.qb64 == '0AAwMTIzNDU2Nzg5YWJjZGVm'

    with pytest.raises(ShortageError):
        salter = Salter(qb64='')

    salter = Salter(raw=raw)
    assert salter.stretch(temp=True) == b'\xd4@\xeb\xa6x\x86\xdf\x93\xd6C\xdc\xb8\xa6\x9b\x02\xafh\xc1m(L\xd6\xf6\x86YU>$[\xf9\xef\xc0'
    assert salter.stretch(tier=Tiers.low) == b'\xf8e\x80\xbaX\x08\xb9\xba\xc6\x1e\x84\r\x1d\xac\xa7\\\x82Wc@`\x13\xfd\x024t\x8ct\xd3\x01\x19\xe9'
    assert salter.stretch(tier=Tiers.med) == b',\xf3\x8c\xbb\xe9)\nSQ\xec\xad\x8c9?\xaf\xb8\xb0\xb3\xcdB\xda\xd8\xb6\xf7\r\xf6D}Z\xb9Y\x16'
    assert salter.stretch(tier=Tiers.high) == b'(\xcd\xc4\xb85\xcd\xe8:\xfc\x00\x8b\xfd\xa6\tj.y\x98\x0b\x04\x1c\xe3hBc!I\xe49K\x16-'

    # test using slow=False for Blake3's KDF mode
    # slow does not affect salt only seeds from .stretch
    salter = Salter(slow=False)  # defaults to CryTwoDex.Salt_128
    assert salter.code == MtrDex.Salt_128
    assert len(salter.raw) == Matter._rawSize(salter.code) == 16
    assert salter.slow == False

    raw = b'0123456789abcdef'
    salter = Salter(raw=raw, slow=False)
    assert salter.raw == raw
    assert salter.qb64 == '0AAwMTIzNDU2Nzg5YWJjZGVm'  #'0ACDEyMzQ1Njc4OWFiY2RlZg'
    assert salter.slow == False

    seed0 = salter.stretch(path="/1/0")  # slow defaults to attribute .slow
    assert len(seed0) == 32

    seed1 = salter.stretch(size=16, path="/1/0")  # slow defaults to attribute .slow
    assert len(seed1) == 16
    assert seed1 == seed0[:16]  # same seed only truncated due to size

    seed2 = salter.stretch(size=64, path="/1/0")  # slow defaults to attribute .slow
    assert len(seed2) == 64
    assert seed2[:32] == seed0  # same seed only truncated due to size
    assert seed2[:16] == seed1  # same seed only truncated due to size

    signer = salter.signer(path="01")  # defaults to Ed25519
    assert signer.code == MtrDex.Ed25519_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.verfer.code == MtrDex.Ed25519
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)
    assert signer.qb64 == 'AMyZHII65Xw_FxCRWYhLA8H8DNj1mLQ7nliaJbLCkZFb'
    assert signer.verfer.qb64 == 'DHJWIabPP8Lh7Av5tRlxKfBYAUHfBUij-4JjqX8Uwex_'

    signers = salter.signers(count=2, path="01")  # defaults to Ed25519
    for signer in signers:
        assert signer.code == MtrDex.Ed25519_Seed
        assert len(signer.raw) == Matter._rawSize(signer.code)
        assert signer.verfer.code == MtrDex.Ed25519
        assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    assert signers[0].qb64 == 'APTou7RgpLcDjpRXBGWwSiOptJ-ZovTfFzVfuJitrjlq'
    assert signers[0].verfer.qb64 == 'DNp3Kf0RxJKb7JmTv_tvaN_Gdbmi_g3OuDNDDZsK3TYS'
    assert signers[1].qb64 == 'AHRxy4PEExmfPnEOc5xvU8DJwTmMXCiJTxZ9D7z8R_p5'
    assert signers[1].verfer.qb64 == 'DELcjhpgbuU_K22av8DT6wrvMIQUA3htTi3bjKN01KvQ'

    raw = b'0123456789abcdef'
    salter = Salter(raw=raw)
    assert salter.raw == raw
    assert salter.qb64 == '0AAwMTIzNDU2Nzg5YWJjZGVm'  #'0ACDEyMzQ1Njc4OWFiY2RlZg'
    assert salter.slow == True

    seed0 = salter.stretch(path="/1/0", slow=False)  # slow defaults to attribute .slow
    assert len(seed0) == 32

    seed1 = salter.stretch(size=16, path="/1/0", slow=False)  # slow defaults to attribute .slow
    assert len(seed1) == 16
    assert seed1 == seed0[:16]  # same seed only truncated due to size

    seed2 = salter.stretch(size=64, path="/1/0", slow=False)  # slow defaults to attribute .slow
    assert len(seed2) == 64
    assert seed2[:32] == seed0  # same seed only truncated due to size
    assert seed2[:16] == seed1  # same seed only truncated due to size

    signer = salter.signer(path="01", slow=False)  # defaults to Ed25519
    assert signer.code == MtrDex.Ed25519_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.verfer.code == MtrDex.Ed25519
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)
    assert signer.qb64 == 'AMyZHII65Xw_FxCRWYhLA8H8DNj1mLQ7nliaJbLCkZFb'
    assert signer.verfer.qb64 == 'DHJWIabPP8Lh7Av5tRlxKfBYAUHfBUij-4JjqX8Uwex_'

    signers = salter.signers(count=2, path="01", slow=False)  # defaults to Ed25519
    for signer in signers:
        assert signer.code == MtrDex.Ed25519_Seed
        assert len(signer.raw) == Matter._rawSize(signer.code)
        assert signer.verfer.code == MtrDex.Ed25519
        assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    assert signers[0].qb64 == 'APTou7RgpLcDjpRXBGWwSiOptJ-ZovTfFzVfuJitrjlq'
    assert signers[0].verfer.qb64 == 'DNp3Kf0RxJKb7JmTv_tvaN_Gdbmi_g3OuDNDDZsK3TYS'
    assert signers[1].qb64 == 'AHRxy4PEExmfPnEOc5xvU8DJwTmMXCiJTxZ9D7z8R_p5'
    assert signers[1].verfer.qb64 == 'DELcjhpgbuU_K22av8DT6wrvMIQUA3htTi3bjKN01KvQ'

    # Test ed448 for signers
    signer = salter.signer(path="01", slow=False, code=MtrDex.Ed448_Seed)
    assert signer.code == MtrDex.Ed448_Seed
    assert len(signer.raw) == Matter._rawSize(signer.code)
    assert signer.verfer.code == MtrDex.Ed448
    assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)
    assert signer.qb64 == '1AAQzJkcgjrlfD8XEJFZiEsDwfwM2PWYtDueWJolssKRkVu2kgM6fbGK6cr7TIKRUiBGr2MtPqLzUD1Q'
    assert signer.verfer.qb64 == '1AADYTKwY6r0GOkZfSoLB_h73IrydLPMPrrwdtoquCRnig69RdxbvawePQW5JPHjFkrR1T53ZQ_S3bKA'

    signers = salter.signers(count=2, path="01", slow=False,
                             code=MtrDex.Ed448_Seed, transferable=False)
    for signer in signers:
        assert signer.code == MtrDex.Ed448_Seed
        assert len(signer.raw) == Matter._rawSize(signer.code)
        assert signer.verfer.code == MtrDex.Ed448N
        assert len(signer.verfer.raw) == Matter._rawSize(signer.verfer.code)

    assert signers[0].qb64 == '1AAQ9Oi7tGCktwOOlFcEZbBKI6m0n5mi9N8XNV-4mK2uOWqvz90YXmiWTrAWqAOGM0O35Hzr6kQPNMlH'
    assert signers[0].verfer.qb64 == '1AACM2tQAu-MR6HXKmMGi--7qgceHKHpmniw8K_vbMf0oa7qGy-3Nf9qKb8rKxHqj9M20N2MAT-sTJ8A'
    assert signers[1].qb64 == '1AAQdHHLg8QTGZ8-cQ5znG9TwMnBOYxcKIlPFn0PvPxH-nkgUhuF0MGHRKJArPbS1Y8N_K5i_DKZDWVo'
    assert signers[1].verfer.qb64 == '1AACmsJgle066-JvYaNLLbue9lKpqopsBL6TAgW4F-HAHm9dFLtfWyvKHWRCYNSKfCUvm_Pv_8bPOBCA'


    """ Done Test """


def test_gensignerswithsalter():
    """
    Test generating a set of signers using Salter

    """
    signers = Salter().signers(count=2, temp=True, transferable=False)
    assert len(signers) == 2
    for signer in signers:
        assert signer.verfer.code == MtrDex.Ed25519N

    # raw = pysodium.randombytes(pysodium.crypto_pwhash_SALTBYTES)  # raw salt
    raw = b'g\x15\x89\x1a@\xa4\xa47\x07\xb9Q\xb8\x18\xcdJW'
    assert len(raw) == 16
    signers = Salter(raw=raw).signers(count=4)
    assert len(signers) == 4
    for signer in signers:
        assert signer.code == MtrDex.Ed25519_Seed
        assert signer.verfer.code == MtrDex.Ed25519

    sigkeys = [signer.qb64 for signer in signers]
    assert sigkeys == ['AK8F6AAiYDpXlWdj2O5F5-6wNCCNJh2A4XOlqwR_HwwH',
                       'AOs8-zNPPh0EhavdrCfCiTk9nGeO8e6VxUCzwdKXJAd0',
                       'AHMBU5PsIJN2U9m7j0SGyvs8YD8fkym2noELzxIrzfdG',
                       'AJZ7ZLd7unQ4IkMUwE69NXcvDO9rrmmRH_Xk3TPu9BpP']

    """ End Test """

def test_cipher_closs():
    """
    Test class attributes of Cipher
    """
    assert Cipher.Codex == CiXDex

    assert Cipher.Codes == \
    {
        'X25519_Cipher_L0': '4C',
        'X25519_Cipher_L1': '5C',
        'X25519_Cipher_L2': '6C',
        'X25519_Cipher_Big_L0': '7AAC',
        'X25519_Cipher_Big_L1': '8AAC',
        'X25519_Cipher_Big_L2': '9AAC',
        'X25519_Cipher_Seed': 'P',
        'X25519_Cipher_Salt': '1AAH',
        'X25519_Cipher_QB64_L0': '4D',
        'X25519_Cipher_QB64_L1': '5D',
        'X25519_Cipher_QB64_L2': '6D',
        'X25519_Cipher_QB64_Big_L0': '7AAD',
        'X25519_Cipher_QB64_Big_L1': '8AAD',
        'X25519_Cipher_QB64_Big_L2': '9AAD',
        'X25519_Cipher_QB2_L0': '4E',
        'X25519_Cipher_QB2_L1': '5E',
        'X25519_Cipher_QB2_L2': '6E',
        'X25519_Cipher_QB2_Big_L0': '7AAE',
        'X25519_Cipher_QB2_Big_L1': '8AAE',
        'X25519_Cipher_QB2_Big_L2': '9AAE'
    }

    """End Test"""


def test_cipher():
    """
    Test Cipher subclass of Matter
    """
    # conclusion never use box_seed_keypair always use sign_seed_keypair and
    # then use crypto_sign_xk_to_box_xk to generate x25519 keys so the prikey
    # is always the same.

    assert pysodium.crypto_box_SEEDBYTES == pysodium.crypto_sign_SEEDBYTES == 32

    # preseed = pysodium.randombytes(pysodium.crypto_sign_SEEDBYTES)
    seed = (b'\x18;0\xc4\x0f*vF\xfa\xe3\xa2Eee\x1f\x96o\xce)G\x85\xe3X\x86\xda\x04\xf0\xdc'
            b'\xde\x06\xc0+')
    seedqb64b = Matter(raw=seed, code=MtrDex.Ed25519_Seed).qb64b
    assert seedqb64b == b'ABg7MMQPKnZG-uOiRWVlH5ZvzilHheNYhtoE8NzeBsAr'
    #b'AGDswxA8qdkb646JFZWUflm_OKUeF41iG2gTw3N4GwCs'

    # salt = pysodium.randombytes(pysodium.crypto_pwhash_SALTBYTES)
    salt = b'6\x08d\r\xa1\xbb9\x8dp\x8d\xa0\xc0\x13J\x87r'
    saltqb64b = Matter(raw=salt, code=MtrDex.Salt_128).qb64b
    assert saltqb64b == b'0AA2CGQNobs5jXCNoMATSody'

    # seed = pysodium.randombytes(pysodium.crypto_box_SEEDBYTES)
    cryptseed = b'h,#|\x8ap"\x12\xc43t2\xa6\xe1\x18\x19\xf0f2,y\xc4\xc21@\xf5@\x15.\xa2\x1a\xcf'
    verkey, sigkey = pysodium.crypto_sign_seed_keypair(cryptseed)
    pubkey = pysodium.crypto_sign_pk_to_box_pk(verkey)
    prikey = pysodium.crypto_sign_sk_to_box_sk(sigkey)

    with pytest.raises(EmptyMaterialError):
        cipher = Cipher()

    raw = pysodium.crypto_box_seal(seedqb64b, pubkey)  # uses nonce so different everytime
    cipher = Cipher(raw=raw)
    assert cipher.code == MtrDex.X25519_Cipher_Seed
    uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)
    assert uncb == seedqb64b

    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_Seed)
    assert cipher.code == MtrDex.X25519_Cipher_Seed
    uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)
    assert uncb == seedqb64b

    # test .decrypt method needs qb64
    prikeyqb64 = Matter(raw=prikey, code=MtrDex.X25519_Private).qb64b
    assert cipher.decrypt(prikey=prikeyqb64).qb64b == seedqb64b
    assert cipher.decrypt(prikey=prikeyqb64, bare=True) == seedqb64b

    cryptseedqb64 = Matter(raw=cryptseed, code=MtrDex.Ed25519_Seed).qb64b
    assert cipher.decrypt(seed=cryptseedqb64).qb64b == seedqb64b
    assert cipher.decrypt(seed=cryptseedqb64, bare=True) == seedqb64b

    # wrong but shorter code so instance creation succeeds
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_Salt)
    assert cipher.code == MtrDex.X25519_Cipher_Salt
    with pytest.raises(ValueError):  # but decryption fails
        uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)


    raw = pysodium.crypto_box_seal(saltqb64b, pubkey)  # uses nonce so different everytime
    cipher = Cipher(raw=raw)
    assert cipher.code == MtrDex.X25519_Cipher_Salt
    uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)
    assert uncb == saltqb64b

    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_Salt)
    assert cipher.code == MtrDex.X25519_Cipher_Salt
    uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)
    assert uncb == saltqb64b

    with pytest.raises(RawMaterialError):  # wrong code to big for raw bytes
        cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_Seed)

    # test .decrypt method needs qb64
    prikeyqb64 = Matter(raw=prikey, code=MtrDex.X25519_Private).qb64b
    assert cipher.decrypt(prikey=prikeyqb64).qb64b == saltqb64b
    assert cipher.decrypt(prikey=prikeyqb64, bare=True) == saltqb64b

    cryptseedqb64 = Matter(raw=cryptseed, code=MtrDex.Ed25519_Seed).qb64b
    assert cipher.decrypt(seed=cryptseedqb64).qb64b == saltqb64b
    assert cipher.decrypt(seed=cryptseedqb64, bare=True) == saltqb64b

    with pytest.raises(InvalidCodeError):  # bad code
        cipher = Cipher(raw=raw, code=MtrDex.Ed25519N)

    # Test bad raw size
    raw = pysodium.crypto_box_seal(seedqb64b, pubkey)  # uses nonce so different everytime
    with pytest.raises(InvalidSizeError):
        cipher = Cipher(raw=raw[:len(raw)-1])  # make raw too small
    with pytest.raises(InvalidSizeError):
        cipher = Cipher(raw=raw + b'_')  # make raw too big

    raw = pysodium.crypto_box_seal(saltqb64b, pubkey)  # uses nonce so different everytime
    with pytest.raises(InvalidSizeError):
        cipher = Cipher(raw=raw[:len(raw)-1])  # make raw too small
    with pytest.raises(InvalidSizeError):
        cipher = Cipher(raw=raw + b'_')  # make raw too big

    # variable sized ciphers
    # Always init with L0 code and let Matter auto correct the code for the
    # actual lead size of raw

    # qb64 lead 0
    plain = "The quick brown fox jumps over the lazy "
    texter = Texter(text=plain)
    assert texter.text == plain
    raw = pysodium.crypto_box_seal(texter.qb64b, pubkey)  # uses nonce so different everytime
    assert len(raw) == 108
    assert (3 - (len(raw) % 3)) % 3  == 0
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_QB64_L0)
    assert cipher.code == CiXDex.X25519_Cipher_QB64_L0
    uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)
    assert uncb == texter.qb64b
    texter = Texter(qb64b=uncb)
    assert texter.text == plain

    # qb64 lead 1
    plain = "The quick brown fox jumps over the lazy dogcats"
    texter = Texter(text=plain)
    assert texter.text == plain
    raw = pysodium.crypto_box_seal(texter.qb64b, pubkey)  # uses nonce so different everytime
    assert len(raw) == 116
    assert (3 - (len(raw) % 3)) % 3  == 1
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_QB64_L0)
    assert cipher.code == CiXDex.X25519_Cipher_QB64_L1
    uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)
    assert uncb == texter.qb64b
    texter = Texter(qb64b=uncb)
    assert texter.text == plain

    # qb64 lead 2
    plain = "The quick brown fox jumps over the lazy dog"
    texter = Texter(text=plain)
    assert texter.text == plain
    raw = pysodium.crypto_box_seal(texter.qb64b, pubkey)  # uses nonce so different everytime
    assert len(raw) == 112
    assert (3 - (len(raw) % 3)) % 3  == 2
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_QB64_L0)
    assert cipher.code == CiXDex.X25519_Cipher_QB64_L2
    uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)
    assert uncb == texter.qb64b
    texter = Texter(qb64b=uncb)
    assert texter.text == plain

    # qb2 lead 0  (always lead 0 when qb2 from texter)
    plain = "The quick brown fox jumps over the lazy dog"
    texter = Texter(text=plain)
    assert texter.text == plain
    raw = pysodium.crypto_box_seal(texter.qb2, pubkey)  # uses nonce so different everytime
    assert len(raw) == 96
    assert (3 - (len(raw) % 3)) % 3  == 0
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_QB2_L0)
    assert cipher.code == CiXDex.X25519_Cipher_QB2_L0
    uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)
    assert uncb == texter.qb2
    texter = Texter(qb2=uncb)
    assert texter.text == plain

    # sniffable qb64 lead 0
    plain = "The quick brown fox jumps over the lazy"
    texter = Texter(text=plain)
    assert texter.text == plain
    counter = Counter(Codens.GenericGroup, count=texter.size)
    strm = counter.qb64b + texter.qb64b
    raw = pysodium.crypto_box_seal(strm, pubkey)  # uses nonce so different everytime
    assert len(raw) == 108
    assert (3 - (len(raw) % 3)) % 3  == 0
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_L0
    uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)
    assert uncb == strm
    strm = bytearray(strm)
    counter = Counter(qb64b=strm, strip=True)
    assert counter.code == CtrDex_2_0.GenericGroup
    texter = Texter(qb64b=strm, strip=True)
    assert texter.text == plain

    # sniffable qb64 lead 1
    plain = "The quick brown fox jumps over the lazy dog"
    texter = Texter(text=plain)
    assert texter.text == plain
    counter = Counter(Codens.GenericGroup, count=texter.size)
    strm = counter.qb64b + texter.qb64b
    raw = pysodium.crypto_box_seal(strm, pubkey)  # uses nonce so different everytime
    assert len(raw) == 116
    assert (3 - (len(raw) % 3)) % 3  == 1
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_L1
    uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)
    assert uncb == strm
    strm = bytearray(strm)
    counter = Counter(qb64b=strm, strip=True)
    assert counter.code == CtrDex_2_0.GenericGroup
    texter = Texter(qb64b=strm, strip=True)
    assert texter.text == plain

    # sniffable qb64 lead 2
    plain = "The quick brown fox jumps over the lazy "
    texter = Texter(text=plain)
    assert texter.text == plain
    counter = Counter(Codens.GenericGroup, count=texter.size)
    strm = counter.qb64b + texter.qb64b
    raw = pysodium.crypto_box_seal(strm, pubkey)  # uses nonce so different everytime
    assert len(raw) == 112
    assert (3 - (len(raw) % 3)) % 3  == 2
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_L2
    uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)
    assert uncb == strm
    strm = bytearray(strm)
    counter = Counter(qb64b=strm, strip=True)
    assert counter.code == CtrDex_2_0.GenericGroup
    texter = Texter(qb64b=strm, strip=True)
    assert texter.text == plain

    # sniffable qb2 lead 0
    plain = "The quick brown fox jumps over the lazy"
    texter = Texter(text=plain)
    assert texter.text == plain
    counter = Counter(Codens.GenericGroup, count=texter.size)
    assert counter.code == CtrDex_2_0.GenericGroup
    strm = counter.qb64b + texter.qb64b
    strmb2 = decodeB64(strm)
    raw = pysodium.crypto_box_seal(strmb2, pubkey)  # uses nonce so different everytime
    assert len(raw) == 93
    assert (3 - (len(raw) % 3)) % 3  == 0
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_L0
    uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)
    assert uncb == strmb2
    strmb2 = bytearray(strmb2)
    counter = Counter(qb2=strmb2, strip=True)
    assert counter.code == CtrDex_2_0.GenericGroup
    texter = Texter(qb2=strmb2, strip=True)
    assert texter.text == plain


    # sniffable qb2 lead 0 Big

    plain = "The quick brown fox jumps over the lazy" * 324
    texter = Texter(text=plain)
    assert texter.text == plain
    counter = Counter(Codens.GenericGroup, count=texter.size)
    assert counter.code == CtrDex_2_0.BigGenericGroup
    strm = counter.qb64b + texter.qb64b
    strmb2 = decodeB64(strm)
    raw = pysodium.crypto_box_seal(strmb2, pubkey)  # uses nonce so different everytime
    assert len(raw) == 12696
    assert (3 - (len(raw) % 3)) % 3  == 0
    assert (len(raw) // 3 ) > (64 ** 2 - 1)  # triplets
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_Big_L0
    uncb = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)
    assert uncb == strmb2
    strmb2 = bytearray(strmb2)
    counter = Counter(qb2=strmb2, strip=True)
    assert counter.code == CtrDex_2_0.BigGenericGroup
    texter = Texter(qb2=strmb2, strip=True)
    assert texter.text == plain

    # test .decrypt method with variable sized qb64 coded ciphers
    # qb64 lead 0
    plain = "The quick brown fox jumps over the lazy "
    texter = Texter(text=plain)
    assert texter.text == plain
    raw = pysodium.crypto_box_seal(texter.qb64b, pubkey)  # uses nonce so different everytime
    assert len(raw) == 108
    assert (3 - (len(raw) % 3)) % 3  == 0
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_QB64_L0)
    assert cipher.code == CiXDex.X25519_Cipher_QB64_L0
    # test using prikey
    with pytest.raises(InvalidCodeError):  # needs klas when var len qb64
        result = cipher.decrypt(prikey=prikeyqb64)
    texter = cipher.decrypt(prikey=prikeyqb64, klas=Texter)
    assert texter.text == plain
    # test with bare
    assert cipher.decrypt(prikey=prikeyqb64, bare=True) == texter.qb64b
    # test using seed
    with pytest.raises(InvalidCodeError):  # needs klas when var len qb64
        result = cipher.decrypt(seed=cryptseedqb64)
    texter = cipher.decrypt(seed=cryptseedqb64, klas=Texter)
    assert texter.text == plain
    # test with bare
    texter = cipher.decrypt(seed=cryptseedqb64, bare=True) == texter.qb64b


    # qb64 lead 1
    plain = "The quick brown fox jumps over the lazy dogcats"
    texter = Texter(text=plain)
    assert texter.text == plain
    raw = pysodium.crypto_box_seal(texter.qb64b, pubkey)  # uses nonce so different everytime
    assert len(raw) == 116
    assert (3 - (len(raw) % 3)) % 3  == 1
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_QB64_L0)
    assert cipher.code == CiXDex.X25519_Cipher_QB64_L1
    # test using prikey
    with pytest.raises(InvalidCodeError):  # needs klas when var len qb64
        result = cipher.decrypt(prikey=prikeyqb64)
    texter = cipher.decrypt(prikey=prikeyqb64, klas=Texter)
    assert texter.text == plain
    # test with bare
    assert cipher.decrypt(prikey=prikeyqb64, bare=True) == texter.qb64b
     # test using seed
    with pytest.raises(InvalidCodeError):  # needs klas when var len qb64
        result = cipher.decrypt(seed=cryptseedqb64)
    texter = cipher.decrypt(seed=cryptseedqb64, klas=Texter)
    assert texter.text == plain
    # test with bare
    texter = cipher.decrypt(seed=cryptseedqb64, bare=True) == texter.qb64b


    # qb64 lead 2
    plain = "The quick brown fox jumps over the lazy dog"
    texter = Texter(text=plain)
    assert texter.text == plain
    raw = pysodium.crypto_box_seal(texter.qb64b, pubkey)  # uses nonce so different everytime
    assert len(raw) == 112
    assert (3 - (len(raw) % 3)) % 3  == 2
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_QB64_L0)
    assert cipher.code == CiXDex.X25519_Cipher_QB64_L2
    # test using prikey
    with pytest.raises(InvalidCodeError):  # needs klas when var len qb64
        result = cipher.decrypt(prikey=prikeyqb64)
    texter = cipher.decrypt(prikey=prikeyqb64, klas=Texter)
    assert texter.text == plain
    # test with bare
    assert cipher.decrypt(prikey=prikeyqb64, bare=True) == texter.qb64b
     # test using seed
    with pytest.raises(InvalidCodeError):  # needs klas when var len qb64
        result = cipher.decrypt(seed=cryptseedqb64)
    texter = cipher.decrypt(seed=cryptseedqb64, klas=Texter)
    assert texter.text == plain
    # test with bare
    texter = cipher.decrypt(seed=cryptseedqb64, bare=True) == texter.qb64b

    # test .decrypt method with variable sized qb2 coded ciphers
    # qb2 lead 0  (always lead 0 when qb2 from texter)
    plain = "The quick brown fox jumps over the lazy dog"
    texter = Texter(text=plain)
    assert texter.text == plain
    raw = pysodium.crypto_box_seal(texter.qb2, pubkey)  # uses nonce so different everytime
    assert len(raw) == 96
    assert (3 - (len(raw) % 3)) % 3  == 0
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_QB2_L0)
    assert cipher.code == CiXDex.X25519_Cipher_QB2_L0
    # test using prikey
    with pytest.raises(InvalidCodeError):  # needs klas when var len qb64
        result = cipher.decrypt(prikey=prikeyqb64)
    texter = cipher.decrypt(prikey=prikeyqb64, klas=Texter)
    assert texter.text == plain
    # test with bare
    assert cipher.decrypt(prikey=prikeyqb64, bare=True) == texter.qb2
        # test using seed
    with pytest.raises(InvalidCodeError):  # needs klas when var len qb64
        result = cipher.decrypt(seed=cryptseedqb64)
    texter = cipher.decrypt(seed=cryptseedqb64, klas=Texter)
    assert texter.text == plain
    # test with bare
    texter = cipher.decrypt(seed=cryptseedqb64, bare=True) == texter.qb2

    # sniffable qb64 lead 0
    plain = "The quick brown fox jumps over the lazy"
    texter = Texter(text=plain)
    assert texter.text == plain
    counter = Counter(Codens.GenericGroup, count=texter.size)
    strm = counter.qb64b + texter.qb64b  # sniffable stream
    raw = pysodium.crypto_box_seal(strm, pubkey)  # uses nonce so different everytime
    assert len(raw) == 108
    assert (3 - (len(raw) % 3)) % 3  == 0
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_L0
    # test using prikey
    streamer = cipher.decrypt(prikey=prikeyqb64)  # default klas is streamer
    assert streamer.stream == strm
    streamer = cipher.decrypt(prikey=prikeyqb64, klas=Streamer)
    assert streamer.stream == strm
    # test with bare
    assert cipher.decrypt(prikey=prikeyqb64, bare=True) == streamer.stream
    # test using seed
    streamer = cipher.decrypt(seed=cryptseedqb64)
    assert streamer.stream == strm
    streamer = cipher.decrypt(seed=cryptseedqb64, klas=Streamer)
    assert streamer.stream == strm
    # test with bare
    assert cipher.decrypt(seed=cryptseedqb64, bare=True) == streamer.stream
    strm = bytearray(strm)
    counter = Counter(qb64b=strm, strip=True)
    assert counter.code == CtrDex_2_0.GenericGroup
    texter = Texter(qb64b=strm, strip=True)
    assert texter.text == plain


    # sniffable qb64 lead 1
    plain = "The quick brown fox jumps over the lazy dog"
    texter = Texter(text=plain)
    assert texter.text == plain
    counter = Counter(Codens.GenericGroup, count=texter.size)
    strm = counter.qb64b + texter.qb64b
    raw = pysodium.crypto_box_seal(strm, pubkey)  # uses nonce so different everytime
    assert len(raw) == 116
    assert (3 - (len(raw) % 3)) % 3  == 1
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_L1
    # test using prikey
    streamer = cipher.decrypt(prikey=prikeyqb64)  # default klas is streamer
    assert streamer.stream == strm
    streamer = cipher.decrypt(prikey=prikeyqb64, klas=Streamer)
    assert streamer.stream == strm
    # test with bare
    assert cipher.decrypt(prikey=prikeyqb64, bare=True) == streamer.stream
    # test using seed
    streamer = cipher.decrypt(seed=cryptseedqb64)
    assert streamer.stream == strm
    streamer = cipher.decrypt(seed=cryptseedqb64, klas=Streamer)
    assert streamer.stream == strm
    # test with bare
    assert cipher.decrypt(seed=cryptseedqb64, bare=True) == streamer.stream
    strm = bytearray(strm)
    counter = Counter(qb64b=strm, strip=True)
    assert counter.code == CtrDex_2_0.GenericGroup
    texter = Texter(qb64b=strm, strip=True)
    assert texter.text == plain

    # sniffable qb64 lead 2
    plain = "The quick brown fox jumps over the lazy "
    texter = Texter(text=plain)
    assert texter.text == plain
    counter = Counter(Codens.GenericGroup, count=texter.size)
    strm = counter.qb64b + texter.qb64b
    raw = pysodium.crypto_box_seal(strm, pubkey)  # uses nonce so different everytime
    assert len(raw) == 112
    assert (3 - (len(raw) % 3)) % 3  == 2
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_L2
    # test using prikey
    streamer = cipher.decrypt(prikey=prikeyqb64)  # default klas is streamer
    assert streamer.stream == strm
    streamer = cipher.decrypt(prikey=prikeyqb64, klas=Streamer)
    assert streamer.stream == strm
    # test with bare
    assert cipher.decrypt(prikey=prikeyqb64, bare=True) == streamer.stream
    # test using seed
    streamer = cipher.decrypt(seed=cryptseedqb64)
    assert streamer.stream == strm
    streamer = cipher.decrypt(seed=cryptseedqb64, klas=Streamer)
    assert streamer.stream == strm
    # test with bare
    assert cipher.decrypt(seed=cryptseedqb64, bare=True) == streamer.stream
    strm = bytearray(strm)
    counter = Counter(qb64b=strm, strip=True)
    assert counter.code == CtrDex_2_0.GenericGroup
    texter = Texter(qb64b=strm, strip=True)
    assert texter.text == plain

    # sniffable qb2 lead 0
    plain = "The quick brown fox jumps over the lazy"
    texter = Texter(text=plain)
    assert texter.text == plain
    counter = Counter(Codens.GenericGroup, count=texter.size)
    assert counter.code == CtrDex_2_0.GenericGroup
    strm = counter.qb64b + texter.qb64b
    strmb2 = decodeB64(strm)
    raw = pysodium.crypto_box_seal(strmb2, pubkey)  # uses nonce so different everytime
    assert len(raw) == 93
    assert (3 - (len(raw) % 3)) % 3  == 0
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_L0
    # test using prikey
    streamer = cipher.decrypt(prikey=prikeyqb64)  # default klas is streamer
    assert streamer.stream == strmb2
    streamer = cipher.decrypt(prikey=prikeyqb64, klas=Streamer)
    assert streamer.stream == strmb2
    # test with bare
    assert cipher.decrypt(prikey=prikeyqb64, bare=True) == streamer.stream
    # test using seed
    streamer = cipher.decrypt(seed=cryptseedqb64)
    assert streamer.stream == strmb2
    streamer = cipher.decrypt(seed=cryptseedqb64, klas=Streamer)
    assert streamer.stream == strmb2
    # test with bare
    assert cipher.decrypt(seed=cryptseedqb64, bare=True) == streamer.stream
    strmb2 = bytearray(strmb2)
    counter = Counter(qb2=strmb2, strip=True)
    assert counter.code == CtrDex_2_0.GenericGroup
    texter = Texter(qb2=strmb2, strip=True)
    assert texter.text == plain

    # sniffable qb2 lead 0 Big

    plain = "The quick brown fox jumps over the lazy" * 324
    texter = Texter(text=plain)
    assert texter.text == plain
    counter = Counter(Codens.GenericGroup, count=texter.size)
    assert counter.code == CtrDex_2_0.BigGenericGroup
    strm = counter.qb64b + texter.qb64b
    strmb2 = decodeB64(strm)
    raw = pysodium.crypto_box_seal(strmb2, pubkey)  # uses nonce so different everytime
    assert len(raw) == 12696
    assert (3 - (len(raw) % 3)) % 3  == 0
    assert (len(raw) // 3 ) > (64 ** 2 - 1)  # triplets
    cipher = Cipher(raw=raw, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_Big_L0
    # test using prikey
    streamer = cipher.decrypt(prikey=prikeyqb64)  # default klas is streamer
    assert streamer.stream == strmb2
    streamer = cipher.decrypt(prikey=prikeyqb64, klas=Streamer)
    assert streamer.stream == strmb2
    # test with bare
    assert cipher.decrypt(prikey=prikeyqb64, bare=True) == streamer.stream
    # test using seed
    streamer = cipher.decrypt(seed=cryptseedqb64)
    assert streamer.stream == strmb2
    streamer = cipher.decrypt(seed=cryptseedqb64, klas=Streamer)
    assert streamer.stream == strmb2
    # test with bare
    assert cipher.decrypt(seed=cryptseedqb64, bare=True) == streamer.stream
    strmb2 = bytearray(strmb2)
    counter = Counter(qb2=strmb2, strip=True)
    assert counter.code == CtrDex_2_0.BigGenericGroup
    texter = Texter(qb2=strmb2, strip=True)
    assert texter.text == plain

    """ Done Test """


def test_encrypter():
    """
    Test Encrypter subclass of Matter
    """
    # conclusion never use box_seed_keypair always use sign_seed_keypair and
    # then use crypto_sign_xk_to_box_xk to generate x25519 keys so the prikey
    # is always the same.

    assert pysodium.crypto_box_SEEDBYTES == pysodium.crypto_sign_SEEDBYTES == 32

    # preseed = pysodium.randombytes(pysodium.crypto_sign_SEEDBYTES)
    seed = (b'\x18;0\xc4\x0f*vF\xfa\xe3\xa2Eee\x1f\x96o\xce)G\x85\xe3X\x86\xda\x04\xf0\xdc'
            b'\xde\x06\xc0+')
    seedqb64b = Matter(raw=seed, code=MtrDex.Ed25519_Seed).qb64b
    assert seedqb64b == b'ABg7MMQPKnZG-uOiRWVlH5ZvzilHheNYhtoE8NzeBsAr'

    # salt = pysodium.randombytes(pysodium.crypto_pwhash_SALTBYTES)
    salt = b'6\x08d\r\xa1\xbb9\x8dp\x8d\xa0\xc0\x13J\x87r'
    saltqb64b = Matter(raw=salt, code=MtrDex.Salt_128).qb64b
    assert saltqb64b == b'0AA2CGQNobs5jXCNoMATSody'

    # seed = pysodium.randombytes(pysodium.crypto_box_SEEDBYTES)
    cryptseed = b'h,#|\x8ap"\x12\xc43t2\xa6\xe1\x18\x19\xf0f2,y\xc4\xc21@\xf5@\x15.\xa2\x1a\xcf'
    cryptsigner = Signer(raw=cryptseed, code=MtrDex.Ed25519_Seed, transferable=True)
    verkey, sigkey = pysodium.crypto_sign_seed_keypair(cryptseed)  # raw
    pubkey = pysodium.crypto_sign_pk_to_box_pk(verkey)
    prikey = pysodium.crypto_sign_sk_to_box_sk(sigkey)

    with pytest.raises(EmptyMaterialError):
        encrypter = Encrypter()

    encrypter = Encrypter(raw=pubkey)
    assert encrypter.code == MtrDex.X25519
    assert encrypter.qb64 == 'CAF7Wr3XNq5hArcOuBJzaY6Nd23jgtUVI6KDfb3VngkR'
    assert encrypter.raw == pubkey
    assert encrypter.verifySeed(seed=cryptsigner.qb64)

    verfer = Verfer(raw=verkey, code=MtrDex.Ed25519)

    encrypter = Encrypter(verkey=verfer.qb64)
    assert encrypter.code == MtrDex.X25519
    assert encrypter.qb64 == 'CAF7Wr3XNq5hArcOuBJzaY6Nd23jgtUVI6KDfb3VngkR'
    assert encrypter.raw == pubkey

    encrypter = Encrypter(verkey=verfer.qb64b)
    assert encrypter.code == MtrDex.X25519
    assert encrypter.qb64 == 'CAF7Wr3XNq5hArcOuBJzaY6Nd23jgtUVI6KDfb3VngkR'
    assert encrypter.raw == pubkey

    # user Prefixer to generate original verkey
    prefixer = Prefixer(qb64=verfer.qb64)
    encrypter = Encrypter(verkey=prefixer.qb64b)
    assert encrypter.code == MtrDex.X25519
    assert encrypter.qb64 == 'CAF7Wr3XNq5hArcOuBJzaY6Nd23jgtUVI6KDfb3VngkR'
    assert encrypter.raw == pubkey

    # Test encrypt method
    encrypter = Encrypter(raw=pubkey)
    assert encrypter.code == MtrDex.X25519
    assert encrypter.qb64 == 'CAF7Wr3XNq5hArcOuBJzaY6Nd23jgtUVI6KDfb3VngkR'
    assert encrypter.raw == pubkey
    assert encrypter.verifySeed(seed=cryptsigner.qb64)

    cipher = encrypter.encrypt(ser=seedqb64b, code=MtrDex.X25519_Cipher_Seed)
    assert cipher.code == MtrDex.X25519_Cipher_Seed
    uncb = pysodium.crypto_box_seal_open(cipher.raw, encrypter.raw, prikey)
    assert uncb == seedqb64b

    cipher = encrypter.encrypt(ser=saltqb64b, code=MtrDex.X25519_Cipher_Salt)
    assert cipher.code == MtrDex.X25519_Cipher_Salt
    uncb = pysodium.crypto_box_seal_open(cipher.raw, encrypter.raw, prikey)
    assert uncb == saltqb64b

    # needs tests of encrypter with prim param instead of ser (see roundtrip)


    """ Done Test """


def test_decrypter():
    """
    Test Decrypter subclass of Matter
    """
    # conclusion never use box_seed_keypair always use sign_seed_keypair and
    # then use crypto_sign_xk_to_box_xk to generate x25519 keys so the prikey
    # is always the same.

    assert pysodium.crypto_box_SEEDBYTES == pysodium.crypto_sign_SEEDBYTES == 32

    # preseed = pysodium.randombytes(pysodium.crypto_sign_SEEDBYTES)
    seed = (b'\x18;0\xc4\x0f*vF\xfa\xe3\xa2Eee\x1f\x96o\xce)G\x85\xe3X\x86\xda\x04\xf0\xdc'
            b'\xde\x06\xc0+')
    signer = Signer(raw=seed, code=MtrDex.Ed25519_Seed)
    assert signer.verfer.code == MtrDex.Ed25519
    assert signer.verfer.transferable  # default
    seedqb64b = signer.qb64b
    assert seedqb64b == b'ABg7MMQPKnZG-uOiRWVlH5ZvzilHheNYhtoE8NzeBsAr'
    # also works for Matter
    assert seedqb64b == Matter(raw=seed, code=MtrDex.Ed25519_Seed).qb64b

    # raw = pysodium.randombytes(pysodium.crypto_pwhash_SALTBYTES)
    raw = b'6\x08d\r\xa1\xbb9\x8dp\x8d\xa0\xc0\x13J\x87r'
    salter = Salter(raw=raw, code=MtrDex.Salt_128)
    assert salter.code == MtrDex.Salt_128
    saltqb64b = salter.qb64b
    assert saltqb64b == b'0AA2CGQNobs5jXCNoMATSody'
    # also works for Matter
    assert saltqb64b == Matter(raw=raw, code=MtrDex.Salt_128).qb64b  #

    # cryptseed = pysodium.randombytes(pysodium.crypto_box_SEEDBYTES)
    cryptseed = b'h,#|\x8ap"\x12\xc43t2\xa6\xe1\x18\x19\xf0f2,y\xc4\xc21@\xf5@\x15.\xa2\x1a\xcf'
    cryptsigner = Signer(raw=cryptseed, code=MtrDex.Ed25519_Seed, transferable=True)
    verkey, sigkey = pysodium.crypto_sign_seed_keypair(cryptseed)  # raw
    pubkey = pysodium.crypto_sign_pk_to_box_pk(verkey)
    prikey = pysodium.crypto_sign_sk_to_box_sk(sigkey)

    with pytest.raises(EmptyMaterialError):
        decrypter = Decrypter()

    # create encrypter
    encrypter = Encrypter(raw=pubkey)
    assert encrypter.code == MtrDex.X25519
    assert encrypter.qb64 == 'CAF7Wr3XNq5hArcOuBJzaY6Nd23jgtUVI6KDfb3VngkR'
    assert encrypter.raw == pubkey

    # create cipher of seed
    seedcipher = encrypter.encrypt(ser=seedqb64b, code=MtrDex.X25519_Cipher_Seed)
    assert seedcipher.code == MtrDex.X25519_Cipher_Seed
    # each encryption uses a nonce so not a stable representation for testing

    # create decrypter from prikey
    decrypter = Decrypter(raw=prikey)
    assert decrypter.code == MtrDex.X25519_Private
    assert decrypter.qb64 == 'OLCFxqMz1z1UUS0TEJnvZP_zXHcuYdQsSGBWdOZeY5VQ'
    assert decrypter.raw == prikey

    # decrypt seed cipher using ser
    designer = decrypter.decrypt(qb64=seedcipher.qb64b, transferable=signer.verfer.transferable)
    assert designer.qb64b == seedqb64b
    assert designer.code == MtrDex.Ed25519_Seed
    assert designer.verfer.code == MtrDex.Ed25519
    assert signer.verfer.transferable

    # test bare decryption returns plain not instance
    plain = decrypter.decrypt(qb64=seedcipher.qb64b,
                              transferable=signer.verfer.transferable,
                              bare=True)
    assert plain == seedqb64b

    # decrypt seed cipher using cipher
    designer = decrypter.decrypt(cipher=seedcipher, transferable=signer.verfer.transferable)
    assert designer.qb64b == seedqb64b
    assert designer.code == MtrDex.Ed25519_Seed
    assert designer.verfer.code == MtrDex.Ed25519
    assert signer.verfer.transferable

    # create cipher of salt
    saltcipher = encrypter.encrypt(ser=saltqb64b, code=MtrDex.X25519_Cipher_Salt)
    assert saltcipher.code == MtrDex.X25519_Cipher_Salt
    # each encryption uses a nonce so not a stable representation for testing

    # decrypt salt cipher using ser
    desalter = decrypter.decrypt(qb64=saltcipher.qb64b)
    assert desalter.qb64b == saltqb64b
    assert desalter.code == MtrDex.Salt_128

    # test bare decryption returns plain not instance
    plain = decrypter.decrypt(qb64=saltcipher.qb64b, bare=True)
    assert plain == saltqb64b

    # decrypt salt cipher using cipher
    desalter = decrypter.decrypt(cipher=saltcipher)
    assert desalter.qb64b == saltqb64b
    assert desalter.code == MtrDex.Salt_128

    # use previously stored fully qualified seed cipher with different nonce
    # get from seedcipher above
    cipherseed = ('PM9jOGWNYfjM_oLXJNaQ8UlFSAV5ACjsUY7J16xfzrlpc9Ve3A5WYrZ4o_'
                  'NHtP5lhp78Usspl9fyFdnCdItNd5JyqZ6dt8SXOt6TOqOCs-gy0obrwFkPPqBvVkEw')
    designer = decrypter.decrypt(qb64=cipherseed, transferable=signer.verfer.transferable)
    assert designer.qb64b == seedqb64b
    assert designer.code == MtrDex.Ed25519_Seed
    assert designer.verfer.code == MtrDex.Ed25519

    # use previously stored fully qualified salt cipher with different nonce
    # get from saltcipher above
    ciphersalt = ('1AAHjlR2QR9J5Et67Wy-ZaVdTryN6T6ohg44r73GLRPnHw-5S3ABFkhWy'
                  'IwLOI6TXUB_5CT13S8JvknxLxBaF8ANPK9FSOPD8tYu')
    desalter = decrypter.decrypt(qb64=ciphersalt)
    assert desalter.qb64b == saltqb64b
    assert desalter.code == MtrDex.Salt_128

    # Create new decrypter but use seed parameter to init prikey
    decrypter = Decrypter(seed=cryptsigner.qb64b)
    assert decrypter.code == MtrDex.X25519_Private
    assert decrypter.qb64 == 'OLCFxqMz1z1UUS0TEJnvZP_zXHcuYdQsSGBWdOZeY5VQ'
    assert decrypter.raw == prikey

    # decrypt ciphersalt
    desalter = decrypter.decrypt(qb64=saltcipher.qb64b)
    assert desalter.qb64b == saltqb64b
    assert desalter.code == MtrDex.Salt_128

    """ Done Test """

def test_roundtrip():
    """Test round trip encrypt decrypt with variable sized ciphers"""

    # cryptseed = pysodium.randombytes(pysodium.crypto_box_SEEDBYTES)
    cryptseed = b'h,#|\x8ap"\x12\xc43t2\xa6\xe1\x18\x19\xf0f2,y\xc4\xc21@\xf5@\x15.\xa2\x1a\xcf'
    verkey, sigkey = pysodium.crypto_sign_seed_keypair(cryptseed)  # raw
    pubkey = pysodium.crypto_sign_pk_to_box_pk(verkey)
    prikey = pysodium.crypto_sign_sk_to_box_sk(sigkey)

    # create decrypter from prikey
    decrypter = Decrypter(raw=prikey)
    assert decrypter.code == MtrDex.X25519_Private
    assert decrypter.qb64 == 'OLCFxqMz1z1UUS0TEJnvZP_zXHcuYdQsSGBWdOZeY5VQ'
    assert decrypter.raw == prikey

    # create encrypter from pubkey
    encrypter = Encrypter(raw=pubkey)
    assert encrypter.code == MtrDex.X25519
    assert encrypter.qb64 == 'CAF7Wr3XNq5hArcOuBJzaY6Nd23jgtUVI6KDfb3VngkR'
    assert encrypter.raw == pubkey


    # Test cipher qb64 lead 0
    plain = "The quick brown fox jumps over the lazy "
    tin = Texter(text=plain)  # texter in
    # create cipher using Encrypter
    cipher = encrypter.encrypt(prim=tin, code=CiXDex.X25519_Cipher_QB64_L0)
    assert cipher.code == CiXDex.X25519_Cipher_QB64_L0
    # decrypt cipher using Decrypter
    tout = decrypter.decrypt(cipher=cipher, klas=Texter) # texter out
    assert tout.text == tin.text

    # Test cipher qb64 lead 1
    plain = "The quick brown fox jumps over the lazy dogcats"
    tin = Texter(text=plain)  # texter in
    # create cipher using Encrypter
    cipher = encrypter.encrypt(prim=tin, code=CiXDex.X25519_Cipher_QB64_L0)
    assert cipher.code == CiXDex.X25519_Cipher_QB64_L1
    # decrypt cipher using Decrypter
    tout = decrypter.decrypt(cipher=cipher, klas=Texter) # texter out
    assert tout.text == tin.text

    # Test cipher qb64 lead 2
    plain = "The quick brown fox jumps over the lazy dog"
    tin = Texter(text=plain)  # texter in
    # create cipher using Encrypter
    cipher = encrypter.encrypt(prim=tin, code=CiXDex.X25519_Cipher_QB64_L0)
    assert cipher.code == CiXDex.X25519_Cipher_QB64_L2
    # decrypt cipher using Decrypter
    tout = decrypter.decrypt(cipher=cipher, klas=Texter) # texter out
    assert tout.text == tin.text


    # Test cipher qb2 (always L0 when qb2)
    plain = "The quick brown fox jumps over the lazy dog"
    tin = Texter(text=plain)  # texter in
    # create cipher using Encrypter
    cipher = encrypter.encrypt(prim=tin, code=CiXDex.X25519_Cipher_QB2_L0)
    assert cipher.code == CiXDex.X25519_Cipher_QB2_L0
    # decrypt cipher using Decrypter
    tout = decrypter.decrypt(cipher=cipher, klas=Texter) # texter out
    assert tout.text == tin.text


    # sniffable qb64 lead 0
    plain = "The quick brown fox jumps over the lazy"
    texter = Texter(text=plain)
    counter = Counter(Codens.GenericGroup, count=texter.size)
    # sniffable streamer in
    sin = Streamer(stream=counter.qb64b + texter.qb64b)
    # create cipher using Encrypter
    cipher = encrypter.encrypt(prim=sin, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_L0
    # decrypt cipher using Decrypter
    # sniffable stream out
    sout = decrypter.decrypt(cipher=cipher, klas=Streamer)
    assert sin.stream == sout.stream


    # sniffable qb64 lead 1
    plain = "The quick brown fox jumps over the lazy dog"
    texter = Texter(text=plain)
    counter = Counter(Codens.GenericGroup, count=texter.size)
    # sniffable streamer in
    sin = Streamer(stream=counter.qb64b + texter.qb64b)
    # create cipher using Encrypter
    cipher = encrypter.encrypt(prim=sin, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_L1
    # decrypt cipher using Decrypter
    # sniffable stream out
    sout = decrypter.decrypt(cipher=cipher, klas=Streamer)
    assert sin.stream == sout.stream


    # sniffable qb64 lead 2
    plain = "The quick brown fox jumps over the lazy "
    texter = Texter(text=plain)
    counter = Counter(Codens.GenericGroup, count=texter.size)
    # sniffable streamer in
    sin = Streamer(stream=counter.qb64b + texter.qb64b)
    # create cipher using Encrypter
    cipher = encrypter.encrypt(prim=sin, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_L2
    # decrypt cipher using Decrypter
    # sniffable stream out
    sout = decrypter.decrypt(cipher=cipher, klas=Streamer)
    assert sin.stream == sout.stream


    # sniffable qb2 lead 0
    plain = "The quick brown fox jumps over the lazy"
    texter = Texter(text=plain)
    counter = Counter(Codens.GenericGroup, count=texter.size)
    # sniffable streamer in
    sin = Streamer(stream=counter.qb2 + texter.qb2)
    # create cipher using Encrypter
    cipher = encrypter.encrypt(prim=sin, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_L0
    # decrypt cipher using Decrypter
    # sniffable stream out
    sout = decrypter.decrypt(cipher=cipher, klas=Streamer)
    assert sin.stream == sout.stream

    # sniffable qb2 lead 0 Big
    plain = "The quick brown fox jumps over the lazy" * 324
    texter = Texter(text=plain)
    counter = Counter(Codens.GenericGroup, count=texter.size)
    assert counter.code == CtrDex_2_0.BigGenericGroup
    # sniffable streamer in
    sin = Streamer(stream=counter.qb2 + texter.qb2)
    # create cipher using Encrypter
    cipher = encrypter.encrypt(prim=sin, code=CiXDex.X25519_Cipher_L0)
    assert cipher.code == CiXDex.X25519_Cipher_Big_L0
    # decrypt cipher using Decrypter
    # sniffable stream out
    sout = decrypter.decrypt(cipher=cipher, klas=Streamer)
    assert sin.stream == sout.stream

    """End Test"""


def test_streamer():
    """Test streamer instance"""
    pass

    """End Test"""


def test_encrypter_wraps_every_seed_algorithm_signer_supports():
    """An encrypted key store must be able to hold any key Signer can make.

    Encrypter.encrypt picked its cipher code from a two-branch check that named Ed25519_Seed
    and nothing else, so a P-256 identifier could be incepted into a plain key store and not
    into an encrypted one -- and heti's lockbox, like any passcode-protected store, is
    encrypted. The sealed box is over the seed's fully qualified qb64, so the algorithm
    travels inside the cipher and one cipher code covers them all.
    """
    from keri.core.signing import Encrypter, Decrypter, SeedCodes, Signer, CiXVarQB64Dex
    from keri.core.coring import MtrDex

    seed = Signer(code=MtrDex.Ed25519_Seed)  # the decryption key pair is always Ed25519
    encrypter = Encrypter(verkey=seed.verfer.qb64b)
    decrypter = Decrypter(seed=seed.qb64b)

    assert MtrDex.ECDSA_256r1_Seed in SeedCodes, "P-256 must be wrappable, not just Ed25519"

    # Ed448, P-384, P-521 and ML-DSA seeds are longer than the fixed seed cipher code holds
    for seed_code in (MtrDex.Ed448_Seed, MtrDex.ECDSA_384r1_Seed, MtrDex.ECDSA_521r1_Seed,
                      MtrDex.MLDSA_44_Seed, MtrDex.MLDSA_65_Seed, MtrDex.MLDSA_87_Seed):
        assert seed_code in SeedCodes

    for seed_code in sorted(SeedCodes):
        signer = Signer(code=seed_code, transferable=True)
        cipher = encrypter.encrypt(prim=signer)
        if len(signer.qb64b) == 44:
            assert cipher.code == MtrDex.X25519_Cipher_Seed
        else:
            assert cipher.code in CiXVarQB64Dex

        recovered = decrypter.decrypt(cipher=cipher, transferable=True)
        assert recovered.code == seed_code, "the algorithm must survive the round trip"
        assert recovered.qb64 == signer.qb64
        assert recovered.verfer.qb64 == signer.verfer.qb64


def test_encrypter_refuses_a_cipher_code_too_small_for_the_cipher_text():
    """A fixed size cipher code that cannot hold the sealed box is an error, not a truncation.

    Cipher keeps only as many raw bytes as a fixed size code holds. Encrypting a seed longer
    than 44 qb64 chars under X25519_Cipher_Seed used to succeed and return a cipher that could
    never be decrypted, so a key store would have held an unrecoverable key without saying so.
    """
    from keri.core.signing import Encrypter, Signer
    from keri.core.coring import MtrDex
    from keri.kering import InvalidSizeError

    seed = Signer(code=MtrDex.Ed25519_Seed)
    encrypter = Encrypter(verkey=seed.verfer.qb64b)

    signer = Signer(code=MtrDex.ECDSA_384r1_Seed, transferable=True)  # 68 char qb64
    assert len(signer.qb64b) > 44
    with pytest.raises(InvalidSizeError):
        encrypter.encrypt(prim=signer, code=MtrDex.X25519_Cipher_Seed)

    # a seed that fits is unaffected
    signer = Signer(code=MtrDex.Ed25519_Seed, transferable=True)
    assert encrypter.encrypt(prim=signer).code == MtrDex.X25519_Cipher_Seed


def test_signer_generates_a_random_seed_for_every_algorithm():
    """Signer with a code and no raw makes a fresh key pair for every algorithm it supports.

    The P-521 branch repeated the P-384 condition, so it never ran and a random P-521 Signer
    raised ValueError. Salter.signer passes raw, which is why derived P-521 keys still worked.
    """
    from keri.core.signing import Signer
    from keri.core.coring import MtrDex

    ser = b'signed by a freshly generated key'
    for code in (MtrDex.Ed25519_Seed, MtrDex.ECDSA_256r1_Seed, MtrDex.ECDSA_256k1_Seed,
                 MtrDex.Ed448_Seed, MtrDex.ECDSA_384r1_Seed, MtrDex.ECDSA_521r1_Seed,
                 MtrDex.MLDSA_44_Seed, MtrDex.MLDSA_65_Seed, MtrDex.MLDSA_87_Seed):
        signer = Signer(code=code, transferable=True)
        assert signer.code == code
        assert signer.verfer.verify(signer.sign(ser).raw, ser)
        assert Signer(code=code).raw != signer.raw


def test_decrypter_infers_only_a_whole_seed_from_var_qb64_plain_text():
    """Without klas, a variable size QB64 cipher is decrypted as a Signer only when the whole
    plain text is one seed.

    An indexed Ed25519 signature begins with 'A', which is also the Ed25519 seed code, so its
    first 44 chars parse as a seed. Inferring from that prefix would hand back a Signer built
    from signature bytes.
    """
    from keri.core.signing import Encrypter, Decrypter, Signer, Salter, CiXVarQB64Dex
    from keri.core.coring import MtrDex
    from keri.core.indexing import Siger, IdrDex
    from keri.kering import InvalidCodeError

    seed = Signer(code=MtrDex.Ed25519_Seed)
    encrypter = Encrypter(verkey=seed.verfer.qb64b)
    decrypter = Decrypter(seed=seed.qb64b)
    code = CiXVarQB64Dex.X25519_Cipher_QB64_L0

    siger = seed.sign(b'not a seed', index=0)
    assert siger.code == IdrDex.Ed25519_Sig and siger.qb64.startswith(MtrDex.Ed25519_Seed)
    cipher = encrypter.encrypt(prim=siger, code=code)
    with pytest.raises(InvalidCodeError):
        decrypter.decrypt(cipher=cipher)
    assert decrypter.decrypt(cipher=cipher, klas=Siger).qb64 == siger.qb64

    cipher = encrypter.encrypt(ser=b'not CESR at all', code=code)
    with pytest.raises(InvalidCodeError):
        decrypter.decrypt(cipher=cipher)

    signer = Signer(code=MtrDex.MLDSA_65_Seed, transferable=True)
    assert decrypter.decrypt(cipher=encrypter.encrypt(prim=signer)).qb64 == signer.qb64

    # a salt is not inferred from this code, since Encrypter gives it X25519_Cipher_Salt
    salter = Salter(raw=b'0123456789abcdef')
    assert encrypter.encrypt(prim=salter).code == MtrDex.X25519_Cipher_Salt
    cipher = encrypter.encrypt(prim=salter, code=code)
    with pytest.raises(InvalidCodeError):
        decrypter.decrypt(cipher=cipher)
    assert decrypter.decrypt(cipher=cipher, klas=Salter).qb64 == salter.qb64


if __name__ == "__main__":
    test_signer()
    test_salter()
    test_gensignerswithsalter()
    test_cipher_closs()
    test_cipher()
    test_encrypter()
    test_decrypter()
    test_roundtrip()
    test_streamer()
    test_encrypter_wraps_every_seed_algorithm_signer_supports()
    test_encrypter_refuses_a_cipher_code_too_small_for_the_cipher_text()
    test_signer_generates_a_random_seed_for_every_algorithm()
    test_decrypter_infers_only_a_whole_seed_from_var_qb64_plain_text()
