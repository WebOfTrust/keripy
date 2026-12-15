# -*- coding: utf-8 -*-
"""
keri.core.signing module

Provides support Signer class
"""
from dataclasses import dataclass, astuple, asdict
from collections import namedtuple

import pysodium
from blake3 import blake3

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.asymmetric import ed448
from cryptography.hazmat.primitives.asymmetric import mldsa

from ..kering import (EmptyMaterialError, InvalidCodeError, InvalidSizeError,
                      InvalidValueError, InvalidTypeError, KeriError)

from .coring import Matter, MtrDex, Verfer, Cigar
from .indexing import IdrDex, Siger


DSS_SIG_MODE = "fips-186-3"
ECDSA_256r1_SEEDBYTES = 32
ECDSA_256k1_SEEDBYTES = 32
ECDSA_384r1_SEEDBYTES = 48
ECDSA_521r1_SEEDBYTES = 66
CurveOrderP521 = 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
MLDSA_44_SEEDBYTES = MLDSA_65_SEEDBYTES = MLDSA_87_SEEDBYTES = 32

# secret derivation security tier
Tierage = namedtuple("Tierage", 'low med high')

Tiers = Tierage(low='low', med='med', high='high')

# Inverse of the seed-code -> verfer-code derivation Signer.__init__ performs below.
#
# Rotation has to carry an identifier's signing algorithm forward, and on an identifier that
# already exists the only record of that algorithm is the code of its current public key: the
# key store keeps public keys and seeds, not the code they were made with. Mapping back is
# therefore how a rotation stays on the curve the inception chose, rather than silently
# reverting to the Ed25519 default.
#
# Both the transferable and non-transferable public codes map to the same seed code, because
# transferability is a property of how the public key is encoded and not of the algorithm.
SeedCodeByVerferCode = \
{
    MtrDex.Ed25519: MtrDex.Ed25519_Seed,
    MtrDex.Ed25519N: MtrDex.Ed25519_Seed,
    MtrDex.ECDSA_256r1: MtrDex.ECDSA_256r1_Seed,
    MtrDex.ECDSA_256r1N: MtrDex.ECDSA_256r1_Seed,
    MtrDex.ECDSA_256k1: MtrDex.ECDSA_256k1_Seed,
    MtrDex.ECDSA_256k1N: MtrDex.ECDSA_256k1_Seed,
    MtrDex.Ed448: MtrDex.Ed448_Seed,
    MtrDex.Ed448N: MtrDex.Ed448_Seed,
    MtrDex.ECDSA_384r1: MtrDex.ECDSA_384r1_Seed,
    MtrDex.ECDSA_384r1N: MtrDex.ECDSA_384r1_Seed,
    MtrDex.ECDSA_521r1: MtrDex.ECDSA_521r1_Seed,
    MtrDex.ECDSA_521r1N: MtrDex.ECDSA_521r1_Seed,
    MtrDex.MLDSA_44: MtrDex.MLDSA_44_Seed,
    MtrDex.MLDSA_44N: MtrDex.MLDSA_44_Seed,
    MtrDex.MLDSA_65: MtrDex.MLDSA_65_Seed,
    MtrDex.MLDSA_65N: MtrDex.MLDSA_65_Seed,
    MtrDex.MLDSA_87: MtrDex.MLDSA_87_Seed,
    MtrDex.MLDSA_87N: MtrDex.MLDSA_87_Seed,
}

# Every private key seed Signer can be built from. Derived from the mapping above rather than
# written out again, so the two cannot disagree about which algorithms exist.
SeedCodes = frozenset(SeedCodeByVerferCode.values())

# Length of the qb64 seed that the fixed size cipher code X25519_Cipher_Seed holds.
FixedSeedQB64Size = 44


class Signer(Matter):
    """Signer is Matter subclass with method to create signature of serialization
    using:

    - .raw as signing (private) key seed,
    - .code as cipher suite for signing
    - .verfer whose property .raw is public key for signing.

    If not provided .verfer is generated from private key seed using .code
    as cipher suite for creating key-pair.


    See Matter for inherited attributes and properties:

        Inherited Properties:

        - code (str): hard part of derivation code to indicate cypher suite
        - both (int): hard and soft parts of full text code
        - size (int): Number of triplets of bytes including lead bytes
            (quadlets of chars) of variable sized material. Value of soft size,
            ss, part of full text code.
            Otherwise None.
        - rize (int): number of bytes of raw material not including lead bytes
        - raw (bytes): private signing key crypto material only without code
        - qb64 (str): private signing key Base64 fully qualified with
            derivation code + crypto mat
        - qb64b (bytes): private signing keyBase64 fully qualified with
            derivation code + crypto mat
        - qb2  (bytes): private signing key binary with derivation code +
            crypto material
        - transferable (bool): True means transferable derivation code False otherwise
        - digestive (bool): True means digest derivation code False otherwise

    Properties:

        - .verfer is Verfer object instance of public key derived from private key
        seed which is .raw

    Methods:

        - sign: create signature
    """

    def __init__(self, raw=None, code=MtrDex.Ed25519_Seed, transferable=True, **kwa):
        """Assign signing cipher suite function to ._sign

        Parameters:
            See Matter for inherted parameters.

            raw (bytes): crypto material for signing seed from which to generate
                private key
            code (str): derivation code of signing seed
            transferable (bool):  True means make verifier code transferable
                False make non-transferable"""
        try:
            super(Signer, self).__init__(raw=raw, code=code, **kwa)
        except EmptyMaterialError as ex:
            if code == MtrDex.Ed25519_Seed:
                raw = pysodium.randombytes(pysodium.crypto_sign_SEEDBYTES)
                super(Signer, self).__init__(raw=raw, code=code, **kwa)
            elif code == MtrDex.ECDSA_256k1_Seed:
                raw = pysodium.randombytes(ECDSA_256k1_SEEDBYTES)
                super(Signer, self).__init__(raw=bytes(raw), code=code, **kwa)
            elif code == MtrDex.ECDSA_256r1_Seed:
                raw = pysodium.randombytes(ECDSA_256r1_SEEDBYTES)
                super(Signer, self).__init__(raw=bytes(raw), code=code, **kwa)
            elif code == MtrDex.Ed448_Seed:
                raw =  ed448.Ed448PrivateKey.generate().private_bytes_raw()
                super(Signer, self).__init__(raw=bytes(raw), code=code, **kwa)
            elif code == MtrDex.ECDSA_384r1_Seed:
                raw = pysodium.randombytes(ECDSA_384r1_SEEDBYTES)
                super(Signer, self).__init__(raw=bytes(raw), code=code, **kwa)
            elif code == MtrDex.ECDSA_521r1_Seed:
                while True:  # have to mask off 7 MSbs of 66 byte random seed
                    raw = pysodium.randombytes(ECDSA_521r1_SEEDBYTES)
                    d = int.from_bytes(raw, byteorder="big")
                    d = (d & ((1 << 521) - 1))  # mask off 7 MSbs
                    if 0 < d < CurveOrderP521:  # must be in range
                        raw = d.to_bytes(ECDSA_521r1_SEEDBYTES, byteorder='big')
                        break
                super(Signer, self).__init__(raw=bytes(raw), code=code, **kwa)
            elif code == MtrDex.MLDSA_44_Seed:
                raw = pysodium.randombytes(MLDSA_44_SEEDBYTES)
                super(Signer, self).__init__(raw=bytes(raw), code=code, **kwa)
            elif code == MtrDex.MLDSA_65_Seed:
                raw = pysodium.randombytes(MLDSA_65_SEEDBYTES)
                super(Signer, self).__init__(raw=bytes(raw), code=code, **kwa)
            elif code == MtrDex.MLDSA_87_Seed:
                raw = pysodium.randombytes(MLDSA_87_SEEDBYTES)
                super(Signer, self).__init__(raw=bytes(raw), code=code, **kwa)
            else:
                raise ValueError(f"Unsupported signer {code=}")

        if self.code == MtrDex.Ed25519_Seed:
            self._sign = self._ed25519
            verkey, sigkey = pysodium.crypto_sign_seed_keypair(self.raw)
            verfer = Verfer(raw=verkey,
                            code=MtrDex.Ed25519 if transferable
                            else MtrDex.Ed25519N)
        elif self.code == MtrDex.ECDSA_256k1_Seed:
            self._sign = self._secp256k1
            d = int.from_bytes(self.raw, byteorder="big")
            sigkey = ec.derive_private_key(d, ec.SECP256K1())
            verkey = sigkey.public_key().public_bytes(encoding=Encoding.X962,
                                                      format=PublicFormat.CompressedPoint)
            verfer = Verfer(raw=verkey,
                            code=MtrDex.ECDSA_256k1 if transferable
                            else MtrDex.ECDSA_256k1N)
        elif self.code == MtrDex.ECDSA_256r1_Seed:
            self._sign = self._secp256r1
            d = int.from_bytes(self.raw, byteorder="big")
            sigkey = ec.derive_private_key(d, ec.SECP256R1())
            verkey = sigkey.public_key().public_bytes(encoding=Encoding.X962,
                                                      format=PublicFormat.CompressedPoint)
            verfer = Verfer(raw=verkey,
                            code=MtrDex.ECDSA_256r1 if transferable
                            else MtrDex.ECDSA_256r1N)
        elif self.code == MtrDex.Ed448_Seed:
            self._sign = self._ed448
            sigkey = ed448.Ed448PrivateKey.from_private_bytes(self.raw)  # instance of Ed448PrivateKey
            verkey = sigkey.public_key().public_bytes_raw()
            verfer = Verfer(raw=verkey,
                            code=MtrDex.Ed448 if transferable
                            else MtrDex.Ed448N)
        elif self.code == MtrDex.ECDSA_384r1_Seed:
            self._sign = self._secp384r1
            d = int.from_bytes(self.raw, byteorder="big")
            sigkey = ec.derive_private_key(d, ec.SECP384R1())
            verkey = sigkey.public_key().public_bytes(encoding=Encoding.X962,
                                                      format=PublicFormat.CompressedPoint)
            verfer = Verfer(raw=verkey,
                            code=MtrDex.ECDSA_384r1 if transferable
                            else MtrDex.ECDSA_384r1N)
        elif self.code == MtrDex.ECDSA_521r1_Seed:
            self._sign = self._secp521r1
            d = int.from_bytes(self.raw, byteorder="big")
            sigkey = ec.derive_private_key(d, ec.SECP521R1())
            verkey = sigkey.public_key().public_bytes(encoding=Encoding.X962,
                                                      format=PublicFormat.CompressedPoint)
            verfer = Verfer(raw=verkey,
                            code=MtrDex.ECDSA_521r1 if transferable
                            else MtrDex.ECDSA_521r1N)
        elif self.code == MtrDex.MLDSA_44_Seed:
            self._sign = self._mldsa44
            sigkey = mldsa.MLDSA44PrivateKey.from_seed_bytes(self.raw)  # instance of MLDSA44PrivateKey
            verkey = sigkey.public_key().public_bytes_raw()
            verfer = Verfer(raw=verkey,
                            code=MtrDex.MLDSA_44 if transferable
                            else MtrDex.MLDSA_44N)
        elif self.code == MtrDex.MLDSA_65_Seed:
            self._sign = self._mldsa65
            sigkey = mldsa.MLDSA65PrivateKey.from_seed_bytes(self.raw)  # instance of MLDSA65PrivateKey
            verkey = sigkey.public_key().public_bytes_raw()
            verfer = Verfer(raw=verkey,
                            code=MtrDex.MLDSA_65 if transferable
                            else MtrDex.MLDSA_65N)
        elif self.code == MtrDex.MLDSA_87_Seed:
            self._sign = self._mldsa87
            sigkey = mldsa.MLDSA87PrivateKey.from_seed_bytes(self.raw)  # instance of MLDSA=87PrivateKey
            verkey = sigkey.public_key().public_bytes_raw()
            verfer = Verfer(raw=verkey,
                            code=MtrDex.MLDSA_87 if transferable
                            else MtrDex.MLDSA_87N)
        else:
            raise ValueError(f"Unsupported signer {code=}")

        self._verfer = verfer


    @property
    def verfer(self):
        """Property verfer:
        Returns Verfer instance
        Assumes ._verfer is correctly assigned"""
        return self._verfer


    def sign(self, ser, index=None, only=False, ondex=None, **kwa):
        """Returns either Cigar or Siger (indexed) instance of cryptographic
        signature material on bytes serialization ser

        If index is None
            return Cigar instance
        Else
            return Siger instance

        Parameters:
            ser (bytes): serialization to be signed
            index (int):  main index of associated verifier key in event keys
            only (bool): True means main index only list, ondex ignored
                False means both index lists (default), ondex used
            ondex (int | None): other index offset into list such as prior next"""
        return (self._sign(ser=ser,
                           seed=self.raw,
                           verfer=self.verfer,
                           index=index,
                           only=only,
                           ondex=ondex,
                           **kwa))


    @staticmethod
    def _ed25519(ser, seed, verfer, index, only=False, ondex=None, **kwa):
        """Returns signature as either Cigar or Siger instance as appropriate for
        Ed25519 digital signatures given index and ondex values

        The seed's code determins the crypto key-pair algorithm and signing suite
        The signature type, Cigar or Siger, and when indexed the Siger code
        may be completely determined by the seed and index values (index, ondex)
        by assuming that the index values are intentional.
        Without the seed code its more difficult for Siger to
        determine when for the Indexer code value should be changed from the
        than the provided value with respect to provided but incompatible index
        values versus error conditions.

        Parameters:
            ser (bytes): serialization to be signed
            seed (bytes):  raw binary seed (private key)
            verfer (Verfer): instance. verfer.raw is public key
            index (int |None): main index offset into list such as current signing
                None means return non-indexed Cigar
                Not None means return indexed Siger with Indexer code derived
                    from index, conly, and ondex values
            only (bool): True means main index only list, ondex ignored
                False means both index lists (default), ondex used
            ondex (int | None): other index offset into list such as prior next
        """
        # compute raw signature sig using seed on serialization ser
        sig = pysodium.crypto_sign_detached(ser, seed + verfer.raw)

        if index is None:  # Must be Cigar i.e. non-indexed signature
            return Cigar(raw=sig, code=MtrDex.Ed25519_Sig, verfer=verfer)
        else:  # Must be Siger i.e. indexed signature
            # should add Indexer class method to get ms main index size for given code
            if only:  # only main index ondex not used
                ondex = None
                if index <= 63: # (64 ** ms - 1) where ms is main index size
                    code = IdrDex.Ed25519_Crt_Sig  # use small current only
                else:
                    code = IdrDex.Ed25519_Big_Crt_Sig  # use big current only
            else:  # both
                if ondex == None:
                    ondex = index  # enable default to be same
                if ondex == index and index <= 63:  # both same and small
                    code = IdrDex.Ed25519_Sig  # use  small both same
                else:  # otherwise big or both not same so use big both
                    code = IdrDex.Ed25519_Big_Sig  # use use big both

            return Siger(raw=sig, code=code, index=index, ondex=ondex, verfer=verfer)


    @staticmethod
    def _secp256k1(ser, seed, verfer, index, only=False, ondex=None, **kwa):
        """Returns signature as either Cigar or Siger instance as appropriate for
        ECDSA secp256k1 digital signatures given index and ondex values

        The seed's code determins the crypto key-pair algorithm and signing suite
        The signature type, Cigar or Siger, and when indexed the Siger code
        may be completely determined by the seed and index values (index, ondex)
        by assuming that the index values are intentional.
        Without the seed code its more difficult for Siger to
        determine when for the Indexer code value should be changed from the
        than the provided value with respect to provided but incompatible index
        values versus error conditions.

        Parameters:
            ser (bytes): serialization to be signed
            seed (bytes):  raw binary seed (private key)
            verfer (Verfer): instance. verfer.raw is public key
            index (int |None): main index offset into list such as current signing
                None means return non-indexed Cigar
                Not None means return indexed Siger with Indexer code derived
                    from index, conly, and ondex values
            only (bool): True means main index only list, ondex ignored
                False means both index lists (default), ondex used
            ondex (int | None): other index offset into list such as prior next
        """
        # compute raw signature sig using seed on serialization ser
        d = int.from_bytes(seed, byteorder="big")
        sigkey = ec.derive_private_key(d, ec.SECP256K1())
        der = sigkey.sign(ser, ec.ECDSA(hashes.SHA256()))
        (r, s) = utils.decode_dss_signature(der)
        sig = bytearray(r.to_bytes(32, "big"))
        sig.extend(s.to_bytes(32, "big"))

        if index is None:  # Must be Cigar i.e. non-indexed signature
            return Cigar(raw=sig, code=MtrDex.ECDSA_256k1_Sig, verfer=verfer)
        else:  # Must be Siger i.e. indexed signature
            # should add Indexer class method to get ms main index size for given code
            if only:  # only main index ondex not used
                ondex = None
                if index <= 63: # (64 ** ms - 1) where ms is main index size
                    code = IdrDex.ECDSA_256k1_Crt_Sig  # use small current only
                else:
                    code = IdrDex.ECDSA_256k1_Big_Crt_Sig  # use big current only
            else:  # both
                if ondex == None:
                    ondex = index  # enable default to be same
                if ondex == index and index <= 63:  # both same and small
                    code = IdrDex.ECDSA_256k1_Sig  # use  small both same
                else:  # otherwise big or both not same so use big both
                    code = IdrDex.ECDSA_256k1_Big_Sig  # use use big both

            return Siger(raw=sig, code=code, index=index, ondex=ondex, verfer=verfer,)


    @staticmethod
    def _secp256r1(ser, seed, verfer, index, only=False, ondex=None, **kwa):
        """Returns signature as either Cigar or Siger instance as appropriate for
        ECDSA secp256r1 digital signatures given index and ondex values

        The seed's code determins the crypto key-pair algorithm and signing suite
        The signature type, Cigar or Siger, and when indexed the Siger code
        may be completely determined by the seed and index values (index, ondex)
        by assuming that the index values are intentional.
        Without the seed code its more difficult for Siger to
        determine when for the Indexer code value should be changed from the
        than the provided value with respect to provided but incompatible index
        values versus error conditions.

        Parameters:
            ser (bytes): serialization to be signed
            seed (bytes):  raw binary seed (private key)
            verfer (Verfer): instance. verfer.raw is public key
            index (int |None): main index offset into list such as current signing
                None means return non-indexed Cigar
                Not None means return indexed Siger with Indexer code derived
                    from index, conly, and ondex values
            only (bool): True means main index only list, ondex ignored
                False means both index lists (default), ondex used
            ondex (int | None): other index offset into list such as prior next
        """
        # compute raw signature sig using seed on serialization ser
        d = int.from_bytes(seed, byteorder="big")
        sigkey = ec.derive_private_key(d, ec.SECP256R1())
        der = sigkey.sign(ser, ec.ECDSA(hashes.SHA256()))
        (r, s) = utils.decode_dss_signature(der)
        sig = bytearray(r.to_bytes(32, "big"))
        sig.extend(s.to_bytes(32, "big"))

        if index is None:  # Must be Cigar i.e. non-indexed signature
            return Cigar(raw=sig, code=MtrDex.ECDSA_256r1_Sig, verfer=verfer)
        else:  # Must be Siger i.e. indexed signature
            # should add Indexer class method to get ms main index size for given code
            if only:  # only main index ondex not used
                ondex = None
                if index <= 63: # (64 ** ms - 1) where ms is main index size
                    code = IdrDex.ECDSA_256r1_Crt_Sig  # use small current only
                else:
                    code = IdrDex.ECDSA_256r1_Big_Crt_Sig  # use big current only
            else:  # both
                if ondex == None:
                    ondex = index  # enable default to be same
                if ondex == index and index <= 63:  # both same and small
                    code = IdrDex.ECDSA_256r1_Sig  # use  small both same
                else:  # otherwise big or both not same so use big both
                    code = IdrDex.ECDSA_256r1_Big_Sig  # use use big both

            return Siger(raw=sig, code=code, index=index, ondex=ondex, verfer=verfer,)


    @staticmethod
    def _ed448(ser, seed, verfer, index, only=False, ondex=None, **kwa):
        """Returns signature as either Cigar or Siger instance as appropriate for
        Ed448 digital signatures given index and ondex values

        The seed's code determins the crypto key-pair algorithm and signing suite
        The signature type, Cigar or Siger, and when indexed the Siger code
        may be completely determined by the seed and index values (index, ondex)
        by assuming that the index values are intentional.
        Without the seed code its more difficult for Siger to
        determine when for the Indexer code value should be changed from the
        than the provided value with respect to provided but incompatible index
        values versus error conditions.

        Parameters:
            ser (bytes): serialization to be signed
            seed (bytes):  raw binary seed (private key)
            verfer (Verfer): instance. verfer.raw is public key
            index (int |None): main index offset into list such as current signing
                None means return non-indexed Cigar
                Not None means return indexed Siger with Indexer code derived
                    from index, conly, and ondex values
            only (bool): True means main index only list, ondex ignored
                False means both index lists (default), ondex used
            ondex (int | None): other index offset into list such as prior next
        """
        sigkey = ed448.Ed448PrivateKey.from_private_bytes(seed)
        sig = sigkey.sign(ser)  # compute sig raw using seed on ser

        if index is None:  # Must be Cigar i.e. non-indexed signature
            return Cigar(raw=sig, code=MtrDex.Ed448_Sig, verfer=verfer)
        else:  # Must be Siger i.e. indexed signature
            # should add Indexer class method to get ms main index size for given code
            if only:  # only main index ondex not used
                ondex = None
                if index <= 63: # (64 ** ms - 1) where ms is main index size
                    code = IdrDex.Ed448_Crt_Sig  # use small current only
                else:
                    code = IdrDex.Ed448_Big_Crt_Sig  # use big current only
            else:  # both
                if ondex == None:
                    ondex = index  # enable default to be same
                if ondex == index and index <= 63:  # both same and small
                    code = IdrDex.Ed448_Sig  # use  small both same
                else:  # otherwise big or both not same so use big both
                    code = IdrDex.Ed448_Big_Sig  # use use big both

            return Siger(raw=sig, code=code, index=index, ondex=ondex, verfer=verfer)


    @staticmethod
    def _secp384r1(ser, seed, verfer, index, only=False, ondex=None, **kwa):
        """Returns signature as either Cigar or Siger instance as appropriate for
        ECDSA secp384r1 digital signatures given index and ondex values

        The seed's code determins the crypto key-pair algorithm and signing suite
        The signature type, Cigar or Siger, and when indexed the Siger code
        may be completely determined by the seed and index values (index, ondex)
        by assuming that the index values are intentional.
        Without the seed code its more difficult for Siger to
        determine when for the Indexer code value should be changed from the
        than the provided value with respect to provided but incompatible index
        values versus error conditions.

        Parameters:
            ser (bytes): serialization to be signed
            seed (bytes):  raw binary seed (private key)
            verfer (Verfer): instance. verfer.raw is public key
            index (int |None): main index offset into list such as current signing
                None means return non-indexed Cigar
                Not None means return indexed Siger with Indexer code derived
                    from index, conly, and ondex values
            only (bool): True means main index only list, ondex ignored
                False means both index lists (default), ondex used
            ondex (int | None): other index offset into list such as prior next
        """
        # compute raw signature sig using seed on serialization ser
        d = int.from_bytes(seed, byteorder="big")
        #if d < 1:
            #raise ValueError(f"Invalid seed={d} for ECDSA secp384r1")
        sigkey = ec.derive_private_key(d, ec.SECP384R1())
        der = sigkey.sign(ser, ec.ECDSA(hashes.SHA384()))
        (r, s) = utils.decode_dss_signature(der)
        sig = bytearray(r.to_bytes(48, "big"))
        sig.extend(s.to_bytes(48, "big"))

        if index is None:  # Must be Cigar i.e. non-indexed signature
            return Cigar(raw=sig, code=MtrDex.ECDSA_384r1_Sig, verfer=verfer)
        else:  # Must be Siger i.e. indexed signature
            # should add Indexer class method to get ms main index size for given code
            if only:  # only main index ondex not used
                ondex = None
                if index <= 63: # (64 ** ms - 1) where ms is main index size
                    code = IdrDex.ECDSA_384r1_Crt_Sig  # use small current only
                else:
                    code = IdrDex.ECDSA_384r1_Big_Crt_Sig  # use big current only
            else:  # both
                if ondex == None:
                    ondex = index  # enable default to be same
                if ondex == index and index <= 63:  # both same and small
                    code = IdrDex.ECDSA_384r1_Sig  # use  small both same
                else:  # otherwise big or both not same so use big both
                    code = IdrDex.ECDSA_384r1_Big_Sig  # use use big both

            return Siger(raw=sig, code=code, index=index, ondex=ondex, verfer=verfer,)


    @staticmethod
    def _secp521r1(ser, seed, verfer, index, only=False, ondex=None, **kwa):
        """Returns signature as either Cigar or Siger instance as appropriate for
        ECDSA secp521r1 digital signatures given index and ondex values

        The seed's code determins the crypto key-pair algorithm and signing suite
        The signature type, Cigar or Siger, and when indexed the Siger code
        may be completely determined by the seed and index values (index, ondex)
        by assuming that the index values are intentional.
        Without the seed code its more difficult for Siger to
        determine when for the Indexer code value should be changed from the
        than the provided value with respect to provided but incompatible index
        values versus error conditions.

        Parameters:
            ser (bytes): serialization to be signed
            seed (bytes):  raw binary seed (private key)
            verfer (Verfer): instance. verfer.raw is public key
            index (int |None): main index offset into list such as current signing
                None means return non-indexed Cigar
                Not None means return indexed Siger with Indexer code derived
                    from index, conly, and ondex values
            only (bool): True means main index only list, ondex ignored
                False means both index lists (default), ondex used
            ondex (int | None): other index offset into list such as prior next
        """
        # compute raw signature sig using seed on serialization ser
        d = int.from_bytes(seed, byteorder="big")
        #if not 0< d < CurveOrderP521:
            #raise ValueError(f"Invalid seed={d} for ECDSA secp521r1")
        sigkey = ec.derive_private_key(d, ec.SECP521R1())
        der = sigkey.sign(ser, ec.ECDSA(hashes.SHA512()))
        (r, s) = utils.decode_dss_signature(der)
        sig = bytearray(r.to_bytes(66, "big"))
        sig.extend(s.to_bytes(66, "big"))

        if index is None:  # Must be Cigar i.e. non-indexed signature
            return Cigar(raw=sig, code=MtrDex.ECDSA_521r1_Sig, verfer=verfer)
        else:  # Must be Siger i.e. indexed signature
            # should add Indexer class method to get ms main index size for given code
            if only:  # only main index ondex not used
                ondex = None
                if index <= 63: # (64 ** ms - 1) where ms is main index size
                    code = IdrDex.ECDSA_521r1_Crt_Sig  # use small current only
                else:
                    code = IdrDex.ECDSA_521r1_Big_Crt_Sig  # use big current only
            else:  # both
                if ondex == None:
                    ondex = index  # enable default to be same
                if ondex == index and index <= 63:  # both same and small
                    code = IdrDex.ECDSA_521r1_Sig  # use  small both same
                else:  # otherwise big or both not same so use big both
                    code = IdrDex.ECDSA_521r1_Big_Sig  # use use big both

            return Siger(raw=sig, code=code, index=index, ondex=ondex, verfer=verfer,)


    @staticmethod
    def _mldsa44(ser, seed, verfer, index, only=False, ondex=None, **kwa):
        """Returns signature as either Cigar or Siger instance as appropriate for
        MLDSA_44 digital signatures given index and ondex values

        The seed's code determins the crypto key-pair algorithm and signing suite
        The signature type, Cigar or Siger, and when indexed the Siger code
        may be completely determined by the seed and index values (index, ondex)
        by assuming that the index values are intentional.
        Without the seed code its more difficult for Siger to
        determine when for the Indexer code value should be changed from the
        than the provided value with respect to provided but incompatible index
        values versus error conditions.

        Parameters:
            ser (bytes): serialization to be signed
            seed (bytes):  raw binary seed (private key)
            verfer (Verfer): instance. verfer.raw is public key
            index (int |None): main index offset into list such as current signing
                None means return non-indexed Cigar
                Not None means return indexed Siger with Indexer code derived
                    from index, conly, and ondex values
            only (bool): True means main index only list, ondex ignored
                False means both index lists (default), ondex used
            ondex (int | None): other index offset into list such as prior next
        """
        sigkey = mldsa.MLDSA44PrivateKey.from_seed_bytes(seed)
        sig = sigkey.sign(ser)  # compute sig raw using seed on ser

        if index is None:  # Must be Cigar i.e. non-indexed signature
            return Cigar(raw=sig, code=MtrDex.MLDSA_44_Sig, verfer=verfer)
        else:  # Must be Siger i.e. indexed signature
            # should add Indexer class method to get ms main index size for given code
            if only:  # only main index ondex not used
                ondex = None
                if index <= 63: # (64 ** ms - 1) where ms is main index size
                    code = IdrDex.MLDSA_44_Crt_Sig  # use small current only
                else:
                    code = IdrDex.MLDSA_44_Big_Crt_Sig  # use big current only
            else:  # both
                if ondex == None:
                    ondex = index  # enable default to be same
                if ondex == index and index <= 63:  # both same and small
                    code = IdrDex.MLDSA_44_Sig  # use  small both same
                else:  # otherwise big or both not same so use big both
                    code = IdrDex.MLDSA_44_Big_Sig  # use use big both

            return Siger(raw=sig, code=code, index=index, ondex=ondex, verfer=verfer)


    @staticmethod
    def _mldsa65(ser, seed, verfer, index, only=False, ondex=None, **kwa):
        """Returns signature as either Cigar or Siger instance as appropriate for
        MLDSA_65 digital signatures given index and ondex values

        The seed's code determins the crypto key-pair algorithm and signing suite
        The signature type, Cigar or Siger, and when indexed the Siger code
        may be completely determined by the seed and index values (index, ondex)
        by assuming that the index values are intentional.
        Without the seed code its more difficult for Siger to
        determine when for the Indexer code value should be changed from the
        than the provided value with respect to provided but incompatible index
        values versus error conditions.

        Parameters:
            ser (bytes): serialization to be signed
            seed (bytes):  raw binary seed (private key)
            verfer (Verfer): instance. verfer.raw is public key
            index (int |None): main index offset into list such as current signing
                None means return non-indexed Cigar
                Not None means return indexed Siger with Indexer code derived
                    from index, conly, and ondex values
            only (bool): True means main index only list, ondex ignored
                False means both index lists (default), ondex used
            ondex (int | None): other index offset into list such as prior next
        """
        sigkey = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
        sig = sigkey.sign(ser)  # compute sig raw using seed on ser

        if index is None:  # Must be Cigar i.e. non-indexed signature
            return Cigar(raw=sig, code=MtrDex.MLDSA_65_Sig, verfer=verfer)
        else:  # Must be Siger i.e. indexed signature
            # should add Indexer class method to get ms main index size for given code
            if only:  # only main index ondex not used
                ondex = None
                if index <= 63: # (64 ** ms - 1) where ms is main index size
                    code = IdrDex.MLDSA_65_Crt_Sig  # use small current only
                else:
                    code = IdrDex.MLDSA_65_Big_Crt_Sig  # use big current only
            else:  # both
                if ondex == None:
                    ondex = index  # enable default to be same
                if ondex == index and index <= 63:  # both same and small
                    code = IdrDex.MLDSA_65_Sig  # use  small both same
                else:  # otherwise big or both not same so use big both
                    code = IdrDex.MLDSA_65_Big_Sig  # use use big both

            return Siger(raw=sig, code=code, index=index, ondex=ondex, verfer=verfer)

    @staticmethod
    def _mldsa87(ser, seed, verfer, index, only=False, ondex=None, **kwa):
        """Returns signature as either Cigar or Siger instance as appropriate for
        MLDSA_87 digital signatures given index and ondex values

        The seed's code determins the crypto key-pair algorithm and signing suite
        The signature type, Cigar or Siger, and when indexed the Siger code
        may be completely determined by the seed and index values (index, ondex)
        by assuming that the index values are intentional.
        Without the seed code its more difficult for Siger to
        determine when for the Indexer code value should be changed from the
        than the provided value with respect to provided but incompatible index
        values versus error conditions.

        Parameters:
            ser (bytes): serialization to be signed
            seed (bytes):  raw binary seed (private key)
            verfer (Verfer): instance. verfer.raw is public key
            index (int |None): main index offset into list such as current signing
                None means return non-indexed Cigar
                Not None means return indexed Siger with Indexer code derived
                    from index, conly, and ondex values
            only (bool): True means main index only list, ondex ignored
                False means both index lists (default), ondex used
            ondex (int | None): other index offset into list such as prior next
        """
        sigkey = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)
        sig = sigkey.sign(ser)  # compute sig raw using seed on ser

        if index is None:  # Must be Cigar i.e. non-indexed signature
            return Cigar(raw=sig, code=MtrDex.MLDSA_87_Sig, verfer=verfer)
        else:  # Must be Siger i.e. indexed signature
            # should add Indexer class method to get ms main index size for given code
            if only:  # only main index ondex not used
                ondex = None
                if index <= 63: # (64 ** ms - 1) where ms is main index size
                    code = IdrDex.MLDSA_87_Crt_Sig  # use small current only
                else:
                    code = IdrDex.MLDSA_87_Big_Crt_Sig  # use big current only
            else:  # both
                if ondex == None:
                    ondex = index  # enable default to be same
                if ondex == index and index <= 63:  # both same and small
                    code = IdrDex.MLDSA_87_Sig  # use  small both same
                else:  # otherwise big or both not same so use big both
                    code = IdrDex.MLDSA_87_Big_Sig  # use use big both

            return Siger(raw=sig, code=code, index=index, ondex=ondex, verfer=verfer)



class Salter(Matter):
    """Salter is Matter subclass to maintain a salt as its (.raw, .code), for
    other secrets (private keys) derived from its salt via its .stretch method.
    The default derivation used by .stretch is the Argo2 slow hash. Using a slow
    hash makes a brute force attack on a derived secret from a low entropy salt
    more difficult by increasing the computation requirements for each guess.
    Argon2 has different levels of difficulty (memory hardness) indicated by the
    tier. When the .salt is high enough entropy then Blake3's KDF mode can be
    used to derive  secrets via .stretch. Blake3's KDF mode is much more
    performant than Argon2 and maintains collision domain separation from Blake3's
    other modes (Default, HDKey)

    Its .raw is random salt, .code as cipher suite for salt

    To initialize with deterministic salt pass in 16 bytes for raw:
        salter = Salter(raw=b'0123456789abcdef')

    To create a deterministic secret, seed, or private key from salt
    call .signer::

        signer = salter.signer(code=MtrDex.Ed25519_Seed,
                               transferable=True,
                               path="",
                               tier=None,
                               temp=False)

    To create a deterministic set of secrets or seeds or private keys from salt
    call signers::

        signers = salter.signers(count=1,
                                 start=0,
                                 path="",
                                 code=MtrDex.Ed25519_Seed,
                                 transferable=True,
                                 tier=None,
                                 temp=False)

    Class Attributes:
        Tier (str): Tiers namedtuple field value from Tierage, indicates Argon2
                    hardness. Higher tiers are harder (i.e. slower). Default is
                    Tiers.low
        Slow (bool): True means use Argon2 slow hash derivation at tier
                     False means use Blake3 KDF mode. Default is True

    Attributes:
        tier (str):  Tiers namedtuple field value, indicates Argon2 hardness.
                            Higher tiers are harder (i.e. slower). Default is
                            Tiers.low. Only applies when using slow mode (Argon2)
                    Provides default value for stretch.
        slow (bool): True means use Argon2 slow hash derivation at tier
                     False means use Blake3 KDF mode
                     Provides default value for stretch

    Inherited Properties
        .pad  is int number of pad chars given raw
        .code is  str derivation code to indicate cypher suite
        .raw is bytes crypto material only without code
        .index is int count of attached crypto material by context (receipts)
        .qb64 is str in Base64 fully qualified with derivation code + crypto mat
        .qb64b is bytes in Base64 fully qualified with derivation code + crypto mat
        .qb2  is bytes in binary with derivation code + crypto material
        .transferable is Boolean, True when transferable derivation code False otherwise

    Properties:

    Methods:

    Hidden:
        ._pad is method to compute  .pad property
        ._code is str value for .code property
        ._raw is bytes value for .raw property
        ._index is int value for .index property
        ._infil is method to compute fully qualified Base64 from .raw and .code
        ._exfil is method to extract .code and .raw from fully qualified Base64
    """
    Tier = Tiers.low
    Slow = True

    def __init__(self, raw=None, code=MtrDex.Salt_128, tier=None, slow=None, **kwa):
        """
        Initialize salter's raw and code

        Inherited Parameters::
            raw: bytes of unqualified crypto material usable for crypto operations
            qb64b: bytes of fully qualified crypto material
            qb64: str or bytes  of fully qualified crypto material
            qb2: bytes of fully qualified crypto material
            code: str of derivation code
            index: int of count of attached receipts for CryCntDex codes

        Parameters::
            tier (str|None): Tiers namedtuple field value from Tierage, indicates
                            Argon2 hardness. Higher tiers are harder (i.e. slower).
                            When None then uses class var .Tier which defaults
                            to Tiers.low
            slow (bool|None): True means use Argon2 slow hash derivation at tier
                              False means use Blake3 KDF mode where key is .raw
                              and context is path.
                              When None then use class var .Slow, which defaults
                              to True

        """
        try:
            super(Salter, self).__init__(raw=raw, code=code, **kwa)
        except EmptyMaterialError as ex:
            if code == MtrDex.Salt_128:
                raw = pysodium.randombytes(pysodium.crypto_pwhash_SALTBYTES)
                super(Salter, self).__init__(raw=raw, code=code, **kwa)
            else:
                raise ValueError(f"Unsupported salter {code=}")

        if self.code not in (MtrDex.Salt_128,):
            raise ValueError(f"Unsupported salter {code=}")

        self.tier = tier if tier is not None else self.Tier
        self.slow = slow if slow is not None else self.Slow


    def stretch(self, *, size=32, path="", tier=None, slow=None, temp=False):
        """Generates raw (bytes) seed

        Returns:
            seed (bytes): raw binary seed (secret) of size derived from path
                          and salt given by .raw. Seed is derived and stretched
                          from .raw (salt) to size using stretching/key derivation
                          algorithm indicated by slow.
                          If slow: Argon2d at tier/temp
                          Else: Blake3 KDF mode


        Parameters:
            size (int): number of bytes in stretched seed
            path (str|bytes): unique chars used in derivation of seed (secret)
            tier (str|None): Tiers namedtuple field value from Tierage, indicates
                            Argon2 hardness. Higher tiers are harder (i.e. slower).
                            When None then uses class var .Tier whose default
                            is Tiers.low
            slow (bool|None): True means use Argon2 slow hash derivation at tier
                              False means use Blake3 KDF mode with key as .raw and
                                context is path
            temp: Boolean, True means use quick method to stretch salt even when
                           slow for testing only, Otherwise use tier to stretch
                           when slow.
        """
        tier = tier if tier is not None else self.tier
        slow = slow if slow is not None else self.slow

        if slow:  # use Argo2 slow hash
            if temp:
                opslimit = 1  # pysodium.crypto_pwhash_OPSLIMIT_MIN
                memlimit = 8192  # pysodium.crypto_pwhash_MEMLIMIT_MIN
            else:
                if tier == Tiers.low:
                    opslimit = 2  # pysodium.crypto_pwhash_OPSLIMIT_INTERACTIVE
                    memlimit = 67108864  # pysodium.crypto_pwhash_MEMLIMIT_INTERACTIVE
                elif tier == Tiers.med:
                    opslimit = 3  # pysodium.crypto_pwhash_OPSLIMIT_MODERATE
                    memlimit = 268435456  # pysodium.crypto_pwhash_MEMLIMIT_MODERATE
                elif tier == Tiers.high:
                    opslimit = 4  # pysodium.crypto_pwhash_OPSLIMIT_SENSITIVE
                    memlimit = 1073741824  # pysodium.crypto_pwhash_MEMLIMIT_SENSITIVE
                else:
                    raise ValueError(f"Unsupported security {tier=}")

            # stretch algorithm is argon2id
            seed = pysodium.crypto_pwhash(outlen=size,
                                          passwd=path,
                                          salt=self.raw,
                                          opslimit=opslimit,
                                          memlimit=memlimit,
                                          alg=pysodium.crypto_pwhash_ALG_ARGON2ID13)
        else:  # use Blake3 KDF mode
            if hasattr(path, "decode"):  # path is bytes
                path = path.decode()  # convert to str
            seed = blake3(self.raw, derive_key_context=path).digest(length=size)
        return (seed)


    def signer(self, *, code=MtrDex.Ed25519_Seed, transferable=True, path="",
               tier=None, slow=None, temp=False):
        """Returns Signer instance whose .raw secret is derived from path and
        salter's .raw and stretched to size given by code. The signers public key
        for its .verfer is derived from code and transferable.

        Parameters:
            code: str code of secret crypto suite
            transferable: Boolean, True means use transferace code for public key
            path (str|bytes): unique chars used in derivation of seed (private key)
                              for signer
            tier (str|None): Tiers namedtuple field value from Tierage, indicates
                            Argon2 hardness. Higher tiers are harder (i.e. slower).
                            When None then uses class var .Tier whose default
                            is Tiers.low
            slow (bool|None): True means use Argon2 slow hash derivation at tier
                              False means use Blake3 KDF mode with key as .raw
                                and context is path
            temp: Boolean, True means use quick method to stretch salt even when
                           slow for testing only, Otherwise use tier to stretch
                           when slow.
        """
        seed = self.stretch(size=Matter._rawSize(code), path=path, tier=tier,
                                slow=slow, temp=temp)

        if code == MtrDex.ECDSA_521r1_Seed:  # must mask off 7 MSbits
            d = int.from_bytes(seed, byteorder="big")
            d = (d & ((1 << 521) - 1))  # mask off 7 MSbs
            if not (0 < d < CurveOrderP521):  # must be in range
                raise ValueError(f"Bad {seed=} for salter {code=}")
            seed = d.to_bytes(ECDSA_521r1_SEEDBYTES, byteorder='big')

        return (Signer(raw=seed, code=code, transferable=transferable))


    def signers(self, count=1, start=0, path="",  **kwa):
        """Returns list of count number of Signer instances with unique derivation
        path made from path prefix and suffix of start plus offset for each count
        value from 0 to count - 1.

        Parameters:
            count (int): number of signers to generate
            start (int): where to start creating signers with same path, start
                         is used to comput base path as an offset
            path (str|bytes): base path, unique chars used in derivation of
                              seed (private key) for signer.
                              full path == f"{path}{(i+start):x}"
            code: str code of secret crypto suite
            transferable: Boolean, True means use transferace code for public key

            tier (str|None): Tiers namedtuple field value from Tierage, indicates
                            Argon2 hardness. Higher tiers are harder (i.e. slower).
                            When None then uses class var .Tier whose default
                            is Tiers.low
            slow (bool|None): True means use Argon2 slow hash derivation at tier
                              False means use Blake3 KDF mode with key as .raw
                                and context is path
            temp: Boolean, True means use quick method to stretch salt even when
                           slow for testing only, Otherwise use tier to stretch
                           when slow.
        """
        return [self.signer(path=f"{path}{(i+start):x}", **kwa) for i in range(count)]


# Codes for for ciphers of variable sized sniffable QB2 or QB64 plain text
@dataclass(frozen=True)
class CipherX25519VarStrmCodex:
    """
    CipherX25519VarCodex is codex all variable sized cipher bytes derivation codes
    for sealed box encryped ciphertext. Plaintext is Sniffable CESR Stream.
    Only provide defined codes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works."""
    X25519_Cipher_L0:     str = '4C'  # X25519 sealed box cipher bytes of sniffable stream plaintext lead size 0
    X25519_Cipher_L1:     str = '5C'  # X25519 sealed box cipher bytes of sniffable stream plaintext lead size 1
    X25519_Cipher_L2:     str = '6C'  # X25519 sealed box cipher bytes of sniffable stream plaintext lead size 2
    X25519_Cipher_Big_L0: str = '7AAC'  # X25519 sealed box cipher bytes of sniffable stream plaintext big lead size 0
    X25519_Cipher_Big_L1: str = '8AAC'  # X25519 sealed box cipher bytes of sniffable stream plaintext big lead size 1
    X25519_Cipher_Big_L2: str = '9AAC'  # X25519 sealed box cipher bytes of sniffable stream plaintext big lead size 2

    def __iter__(self):
        return iter(astuple(self))

CiXVarStrmDex = CipherX25519VarStrmCodex()  # Make instance

# Codes for for ciphers of variable sized QB64 plain text
@dataclass(frozen=True)
class CipherX25519VarQB64Codex:
    """
    CipherX25519VarQB64Codex is codex all variable sized cipher bytes derivation codes
    for sealed box encryped ciphertext. Plaintext is QB64.
    Only provide defined codes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works."""
    X25519_Cipher_QB64_L0:     str = '4D'  # X25519 sealed box cipher bytes of QB64 plaintext lead size 0
    X25519_Cipher_QB64_L1:     str = '5D'  # X25519 sealed box cipher bytes of QB64 plaintext lead size 1
    X25519_Cipher_QB64_L2:     str = '6D'  # X25519 sealed box cipher bytes of QB64 plaintext lead size 2
    X25519_Cipher_QB64_Big_L0: str = '7AAD'  # X25519 sealed box cipher bytes of QB64 plaintext big lead size 0
    X25519_Cipher_QB64_Big_L1: str = '8AAD'  # X25519 sealed box cipher bytes of QB64 plaintext big lead size 1
    X25519_Cipher_QB64_Big_L2: str = '9AAD'  # X25519 sealed box cipher bytes of QB64 plaintext big lead size 2

    def __iter__(self):
        return iter(astuple(self))

CiXVarQB64Dex = CipherX25519VarQB64Codex()  # Make instance

# Codes for for ciphers of fixed sized QB64 plain text
@dataclass(frozen=True)
class CipherX25519FixQB64Codex:
    """
    CipherX25519FixQB64Codex is codex all fixed sized cipher bytes derivation codes
    for sealed box encryped ciphertext. Plaintext is B64.
    Only provide defined codes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works."""
    X25519_Cipher_Seed:   str = 'P'  # X25519 sealed box 124 char qb64 Cipher of 44 char qb64 Seed
    X25519_Cipher_Salt:   str = '1AAH'  # X25519 sealed box 100 char qb64 Cipher of 24 char qb64 Salt

    def __iter__(self):
        return iter(astuple(self))

CiXFixQB64Dex = CipherX25519FixQB64Codex()  # Make instance

# Codes for for ciphers of all sizes fixed and variable of QB64 plain text
@dataclass(frozen=True)
class CipherX25519AllQB64Codex:
    """
    CipherX25519AllQB64Codex is codex all both fixed and variable sized cipher bytes
    derivation codes for sealed box encryped ciphertext. Plaintext is B64.
    Only provide defined codes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works."""
    X25519_Cipher_Seed:   str = 'P'  # X25519 sealed box 124 char qb64 Cipher of 44 char qb64 Seed
    X25519_Cipher_Salt:   str = '1AAH'  # X25519 sealed box 100 char qb64 Cipher of 24 char qb64 Salt
    X25519_Cipher_QB64_L0:     str = '4D'  # X25519 sealed box cipher bytes of QB64 plaintext lead size 0
    X25519_Cipher_QB64_L1:     str = '5D'  # X25519 sealed box cipher bytes of QB64 plaintext lead size 1
    X25519_Cipher_QB64_L2:     str = '6D'  # X25519 sealed box cipher bytes of QB64 plaintext lead size 2
    X25519_Cipher_QB64_Big_L0: str = '7AAD'  # X25519 sealed box cipher bytes of QB64 plaintext big lead size 0
    X25519_Cipher_QB64_Big_L1: str = '8AAD'  # X25519 sealed box cipher bytes of QB64 plaintext big lead size 1
    X25519_Cipher_QB64_Big_L2: str = '9AAD'  # X25519 sealed box cipher bytes of QB64 plaintext big lead size 2

    def __iter__(self):
        return iter(astuple(self))

CiXAllQB64Dex = CipherX25519AllQB64Codex()  # Make instance

# Codes for for ciphers of variable sized QB2 plain text
@dataclass(frozen=True)
class CipherX25519QB2VarCodex:
    """
    CipherX25519QB2VarCodex is codex all variable sized cipher bytes derivation codes
    for sealed box encryped ciphertext. Plaintext is B2.
    Only provide defined codes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works."""
    X25519_Cipher_QB2_L0:     str = '4E'  # X25519 sealed box cipher bytes of QB2 plaintext lead size 0
    X25519_Cipher_QB2_L1:     str = '5E'  # X25519 sealed box cipher bytes of QB2 plaintext lead size 1
    X25519_Cipher_QB2_L2:     str = '6E'  # X25519 sealed box cipher bytes of QB2 plaintext lead size 2
    X25519_Cipher_QB2_Big_L0: str = '7AAE'  # X25519 sealed box cipher bytes of QB2 plaintext big lead size 0
    X25519_Cipher_QB2_Big_L1: str = '8AAE'  # X25519 sealed box cipher bytes of QB2 plaintext big lead size 1
    X25519_Cipher_QB2_Big_L2: str = '9AAE'  # X25519 sealed box cipher bytes of QB2 plaintext big lead size 2

    def __iter__(self):
        return iter(astuple(self))

CiXVarQB2Dex = CipherX25519QB2VarCodex()  # Make instance

# Codes for for ciphers of all varibale sizes and all types of plain text
@dataclass(frozen=True)
class CipherX25519AllVarCodex:
    """
    CipherX25519AllVarCodex is codex all variable size codes  of cipher bytes
    for sealed box encryped ciphertext. Plaintext maybe sniffable CESR stream or qb64 or qb2.
    Only provide defined codes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works."""
    X25519_Cipher_L0:     str = '4C'  # X25519 sealed box cipher bytes of sniffable stream plaintext lead size 0
    X25519_Cipher_L1:     str = '5C'  # X25519 sealed box cipher bytes of sniffable stream plaintext lead size 1
    X25519_Cipher_L2:     str = '6C'  # X25519 sealed box cipher bytes of sniffable stream plaintext lead size 2
    X25519_Cipher_Big_L0: str = '7AAC'  # X25519 sealed box cipher bytes of sniffable stream plaintext big lead size 0
    X25519_Cipher_Big_L1: str = '8AAC'  # X25519 sealed box cipher bytes of sniffable stream plaintext big lead size 1
    X25519_Cipher_Big_L2: str = '9AAC'  # X25519 sealed box cipher bytes of sniffable stream plaintext big lead size 2
    X25519_Cipher_QB64_L0:     str = '4D'  # X25519 sealed box cipher bytes of QB64 plaintext lead size 0
    X25519_Cipher_QB64_L1:     str = '5D'  # X25519 sealed box cipher bytes of QB64 plaintext lead size 1
    X25519_Cipher_QB64_L2:     str = '6D'  # X25519 sealed box cipher bytes of QB64 plaintext lead size 2
    X25519_Cipher_QB64_Big_L0: str = '7AAD'  # X25519 sealed box cipher bytes of QB64 plaintext big lead size 0
    X25519_Cipher_QB64_Big_L1: str = '8AAD'  # X25519 sealed box cipher bytes of QB64 plaintext big lead size 1
    X25519_Cipher_QB64_Big_L2: str = '9AAD'  # X25519 sealed box cipher bytes of QB64 plaintext big lead size 2
    X25519_Cipher_QB2_L0:     str = '4E'  # X25519 sealed box cipher bytes of QB2 plaintext lead size 0
    X25519_Cipher_QB2_L1:     str = '5E'  # X25519 sealed box cipher bytes of QB2 plaintext lead size 1
    X25519_Cipher_QB2_L2:     str = '6E'  # X25519 sealed box cipher bytes of QB2 plaintext lead size 2
    X25519_Cipher_QB2_Big_L0: str = '7AAE'  # X25519 sealed box cipher bytes of QB2 plaintext big lead size 0
    X25519_Cipher_QB2_Big_L1: str = '8AAE'  # X25519 sealed box cipher bytes of QB2 plaintext big lead size 1
    X25519_Cipher_QB2_Big_L2: str = '9AAE'  # X25519 sealed box cipher bytes of QB2 plaintext big lead size 2

    def __iter__(self):
        return iter(astuple(self))

CiXVarDex = CipherX25519AllVarCodex()  # Make instance

# Codes for for ciphers of all sizes and all types of plain text
@dataclass(frozen=True)
class CipherX25519AllCodex:
    """
    CipherX25519AllCodex is codex all codes and types of cipher bytes
    for sealed box encryped ciphertext. Plaintext maybe sniffable or qb64 or qb2.
    Only provide defined codes.
    Undefined are left out so that inclusion(exclusion) via 'in' operator works."""
    X25519_Cipher_L0:     str = '4C'  # X25519 sealed box cipher bytes of sniffable stream plaintext lead size 0
    X25519_Cipher_L1:     str = '5C'  # X25519 sealed box cipher bytes of sniffable stream plaintext lead size 1
    X25519_Cipher_L2:     str = '6C'  # X25519 sealed box cipher bytes of sniffable stream plaintext lead size 2
    X25519_Cipher_Big_L0: str = '7AAC'  # X25519 sealed box cipher bytes of sniffable stream plaintext big lead size 0
    X25519_Cipher_Big_L1: str = '8AAC'  # X25519 sealed box cipher bytes of sniffable stream plaintext big lead size 1
    X25519_Cipher_Big_L2: str = '9AAC'  # X25519 sealed box cipher bytes of sniffable stream plaintext big lead size 2
    X25519_Cipher_Seed:   str = 'P'  # X25519 sealed box 124 char qb64 Cipher of 44 char qb64 Seed
    X25519_Cipher_Salt:   str = '1AAH'  # X25519 sealed box 100 char qb64 Cipher of 24 char qb64 Salt
    X25519_Cipher_QB64_L0:     str = '4D'  # X25519 sealed box cipher bytes of QB64 plaintext lead size 0
    X25519_Cipher_QB64_L1:     str = '5D'  # X25519 sealed box cipher bytes of QB64 plaintext lead size 1
    X25519_Cipher_QB64_L2:     str = '6D'  # X25519 sealed box cipher bytes of QB64 plaintext lead size 2
    X25519_Cipher_QB64_Big_L0: str = '7AAD'  # X25519 sealed box cipher bytes of QB64 plaintext big lead size 0
    X25519_Cipher_QB64_Big_L1: str = '8AAD'  # X25519 sealed box cipher bytes of QB64 plaintext big lead size 1
    X25519_Cipher_QB64_Big_L2: str = '9AAD'  # X25519 sealed box cipher bytes of QB64 plaintext big lead size 2
    X25519_Cipher_QB2_L0:     str = '4E'  # X25519 sealed box cipher bytes of QB2 plaintext lead size 0
    X25519_Cipher_QB2_L1:     str = '5E'  # X25519 sealed box cipher bytes of QB2 plaintext lead size 1
    X25519_Cipher_QB2_L2:     str = '6E'  # X25519 sealed box cipher bytes of QB2 plaintext lead size 2
    X25519_Cipher_QB2_Big_L0: str = '7AAE'  # X25519 sealed box cipher bytes of QB2 plaintext big lead size 0
    X25519_Cipher_QB2_Big_L1: str = '8AAE'  # X25519 sealed box cipher bytes of QB2 plaintext big lead size 1
    X25519_Cipher_QB2_Big_L2: str = '9AAE'  # X25519 sealed box cipher bytes of QB2 plaintext big lead size 2

    def __iter__(self):
        return iter(astuple(self))

CiXDex = CipherX25519AllCodex()  # Make instance


class Cipher(Matter):
    """Cipher is Matter subclass holding a cipher text of a secret that may be
    either a secret seed (private key) or secret salt with appropriate CESR code
    to indicate which kind (which indicates size). The cipher text is created
    with assymetric encryption using an unrelated (public, private)
    encryption/decryption key pair. The public key is used for encryption the
    private key for decryption. The default is to use X25519 sealed box encryption.

    The Cipher instances .raw is the raw binary encrypted cipher text and its
    .code indicates what type of plain text has been encrypted. The cipher suite used
    for the encryption/decryption is implied by the context where the cipher is
    used.

    See Matter for inherited attributes and properties"""
    Codex = CiXDex
    Codes = asdict(CiXDex)  # map code name to code

    def __init__(self, raw=None, code=None, **kwa):
        """
        Inherited Parameters:
            (see Matter)

            Parmeters:
            raw (bytes | str): cipher text (not plain text)
            code (str): cipher suite"""
        # default when raw is not None and code is None  is to use fixed size
        # code given by raw size. Otherwise provided code fixed or variable size
        # is handled by Matter superclass.
        if raw is not None and code is None:
            if len(raw) == Matter._rawSize(MtrDex.X25519_Cipher_Salt):
                code = MtrDex.X25519_Cipher_Salt
            elif len(raw) == Matter._rawSize(MtrDex.X25519_Cipher_Seed):
                code = MtrDex.X25519_Cipher_Seed
            else:
                raise InvalidSizeError(f"Unsupported fixed raw size"
                                       f" {len(raw)} for {code=}.")

        if hasattr(raw, "encode"):
            raw = raw.encode("utf-8")  # ensure bytes not str

        super(Cipher, self).__init__(raw=raw, code=code, **kwa)

        if self.code not in CiXDex:
            raise InvalidCodeError(f"Unsupported cipher code = {self.code}.")


    def decrypt(self, prikey=None, seed=None, klas=None, transferable=False,
                bare=False, **kwa):
        """
        Returns plain text as klas instance (Matter, Indexer, Streamer).
        When klas is None then klas default is based on .code. Maybe Salter,
        Signer, or Streamer. Encrypted plain text is fully
        qualified (qb64) via self so derivaton code of plain text preserved through
        encryption/decryption round trip.

        The created Decrypter uses either decryption key given by prikey or
        when prikey missing derives prikey from signing key derived from private
        seed.

        Returns:
            decrypted (Matter | Indexer | Streamer): instance of decrypted
                cipher text of .raw which is encrypted qb64, qb2, or sniffable
                stream depending on .code when bare is False. Otherwise returns
                plaintext itself.

            Keyword Parameters:
                See Matter because created Decrypter is Matter subclass.

        Parameters:
            prikey (str | bytes): qb64 or qb64b serialization of private
                decryption key. Must be fully qualified with code.
            seed (str | bytes): qb64 or qb64b serialization of private
                signing key seed used to derive private decryption key. Must be
                fully qualified with code.
            klas (Matter | Indexer | Streamer): Class used to create instance from
                decrypted serialization.
            transferable (bool): Modifier of klas instance creation. When klas
                init (such as Signer) supports transferabe parm, True means
                verfer of returned signer is transferable. False means
                non-transferable.
            bare (bool): False (default) means returns instance holding
                plaintext. True means returns plaintext itself."""
        decrypter = Decrypter(qb64b=prikey, seed=seed, **kwa)
        return decrypter.decrypt(cipher=self,
                                 klas=klas,
                                 transferable=transferable,
                                 bare=bare)


class Encrypter(Matter):
    """Encrypter is Matter subclass with method to create a cipher text of a
    fully qualified (qb64) private key/seed where private key/seed is the plain
    text. Encrypter uses assymetric (public, private) key encryption of a
    serialization (plain text). Using its .raw as the encrypting (public) key and
    its .code to indicate the cipher suite for the encryption operation.

    For example .code == MtrDex.X25519 indicates that X25519 sealed box
    encyrption is used. The encryption key may be derived from an Ed25519
    signing public key that associated with a nontransferable or basic derivation
    self certifying identifier. This allows use of the self certifying identifier
    to track or manage the encryption/decryption key pair. And could be used to
    provide additional authentication operations for using the
    encryption/decryption key pair. Support for this is provided at init time
    with the verkey parameter which allows deriving the encryption public key from
    the fully qualified verkey (signature verification key).

    See Matter for inherited attributes and properties:

    Methods:
        encrypt: returns cipher text
    """

    def __init__(self, raw=None, code=MtrDex.X25519, verkey=None, **kwa):
        """
        Assign encrypting cipher suite function to ._encrypt

        Parameters:
            See Matter for inherted parameters such as qb64, qb64b
            raw (bytes): public encryption key
            qb64b (bytes): fully qualified public encryption key
            qb64 (str): fully qualified public encryption key
            code (str): derivation code for public encryption key
            verkey (Union[bytes, str]): qb64b or qb64 of verkey used to derive raw"""
        if not raw and verkey:
            verfer = Verfer(qb64b=verkey)
            if verfer.code not in (MtrDex.Ed25519N, MtrDex.Ed25519):
                raise InvalidValueError(f"Unsupported verkey derivation code ="
                                        f" {verfer.code}.")
            # convert signing public key to encryption public key
            raw = pysodium.crypto_sign_pk_to_box_pk(verfer.raw)

        super(Encrypter, self).__init__(raw=raw, code=code, **kwa)

        if self.code == MtrDex.X25519:
            self._encrypt = self._x25519
        else:
            raise InvalidValueError(f"Unsupported encrypter code = {self.code}.")

    def verifySeed(self, seed):
        """
        Returns:
            Boolean: True means private signing key seed corresponds to public
                signing key verkey used to derive encrypter's .raw public
                encryption key.

        Parameters:
            seed (Union(bytes,str)): qb64b or qb64 serialization of private
            signing key seed"""
        signer = Signer(qb64b=seed)
        verkey, sigkey = pysodium.crypto_sign_seed_keypair(signer.raw)
        pubkey = pysodium.crypto_sign_pk_to_box_pk(verkey)
        return (pubkey == self.raw)

    def encrypt(self, *, ser=None, prim=None, code=None):
        """
        Returns:
            Cipher instance of cipher text encryption of plain text serialization
            provided by either ser or prim as CESR primitive instance.

        Parameters:
            ser (str | bytes | bytearray | memoryview): qb64b or qb64 or sniffable
                stream serialization of plain text
            prim (Matter | Indexer | Streamer): CESR primitive instance whose
            serialization: qb64 or qb2 or sniffable stream and is to be
                encrypted based on code
            code (str): code of plain text type for resultant encrypted cipher"""
        if not ser:

            if not prim:
                raise EmptyMaterialError(f"Neither bar serialization or primitive "
                                         f"are provided.")

            if not code:
                if prim.code == MtrDex.Salt_128:  # future other salt codes
                    code = MtrDex.X25519_Cipher_Salt
                elif prim.code in SeedCodes:
                    # Every seed code takes the same cipher code. The sealed box is over the
                    # plain text's *fully qualified* qb64, so the seed's own derivation code
                    # travels inside the cipher and decryption reconstructs the right kind of
                    # Signer. The cipher code therefore says how the wrapping was done, not
                    # which algorithm was wrapped, and one value covers all of them.
                    #
                    # The fixed size code holds a 44 char qb64 seed and nothing longer. Longer
                    # seeds (Ed448, P-384, P-521 and ML-DSA) take the variable size code for QB64
                    # plain text, which Cipher resizes to fit.
                    if len(prim.qb64b) == FixedSeedQB64Size:
                        code = MtrDex.X25519_Cipher_Seed
                    else:
                        code = CiXVarQB64Dex.X25519_Cipher_QB64_L0
                else:
                    raise InvalidValueError(f"Unsupported primitive with code ="
                                            f" {prim.code} when cipher code is "
                                            f"missing.")

            if code in CiXAllQB64Dex:
                ser = prim.qb64b
            elif code in CiXVarQB2Dex:
                ser = prim.qb2
            elif code in CiXVarStrmDex:
                ser = prim.stream
            else:
                raise InvalidCodeError(f"Invalid primitive cipher {code=} not "
                                       f"qb64 or qb2.")

        if not code:  # assumes default is sniffable stream
            code = CiXDex.X25519_Cipher_L0

        if hasattr(ser, "encode"):
            ser = ser.encode()  # convert str to bytes
        if not isinstance(ser, bytes):
            ser = bytes(ser)  # convert bytearray and memoryview to bytes

        # encrypting cesr primitive qb64 or qb2 or cesr stream as plain
        # text with proper cipher code ensures primitive round trip through eventual
        # decryption.
        return (self._encrypt(ser=ser, pubkey=self.raw, code=code))

    @staticmethod
    def _x25519(ser, pubkey, code):
        """
        Returns cipher text as Cipher instance

        Parameters:
            ser (Union[bytes, str]): qb64b or qb64 serialization of seed or salt
                to be encrypted.
            pubkey (bytes): raw binary serialization of encryption public key
            code (str): cipher derivation code"""
        raw = pysodium.crypto_box_seal(ser, pubkey)
        cipher = Cipher(raw=raw, code=code)
        if cipher.raw != raw:  # a fixed size code keeps only as much as it holds
            raise InvalidSizeError(f"Cipher code = {code} cannot hold {len(raw)} bytes"
                                   f" of cipher text.")
        return cipher


class Decrypter(Matter):
    """Decrypter is Matter subclass with method to decrypt the plain text from a
    ciper text of a fully qualified (qb64) private key/seed where private
    key/seed is the plain text. Decrypter uses assymetric (public, private) key
    decryption of the cipher text using its .raw as the decrypting (private) key
    and its .code to indicate the cipher suite for the decryption operation.

    For example .code == MtrDex.X25519 indicates that X25519 sealed box
    decyrption is used. The decryption key may be derived from an Ed25519
    signing private key that is associated with a nontransferable or basic derivation
    self certifying identifier. This allows use of the self certifying identifier
    to track or manage the encryption/decryption key pair. And could be used to
    provide additional authentication operations for using the
    encryption/decryption key pair. Support for this is provided at init time
    with the sigkey parameter which allows deriving the decryption private key
    from the fully qualified sigkey (signing key).

    See Matter for inherited attributes and properties:

    Attributes:

    Properties:

    Methods:
        decrypt: create cipher text
    """

    def __init__(self, code=MtrDex.X25519_Private, seed=None, **kwa):
        """
        Assign decrypting cipher suite function to ._decrypt

        Inherited Parameters:
            (see Matter)

        Parameters:
            See Matter for inherited parameters.

            code (str): derivation code for private decryption key
            seed (str | bytes | bytearray | memoryview | None): qb64b or qb64
                of signing key seed used to derive raw which is private
                decryption key"""
        try:
            super(Decrypter, self).__init__(code=code, **kwa)
        except EmptyMaterialError as ex:
            if seed:
                signer = Signer(qb64b=seed)
                if signer.code not in (MtrDex.Ed25519_Seed,):
                    raise ValueError("Unsupported signing seed derivation code = {}."
                                     "".format(signer.code))
                # verkey, sigkey = pysodium.crypto_sign_seed_keypair(signer.raw)
                sigkey = signer.raw + signer.verfer.raw  # sigkey is raw seed + raw verkey
                raw = pysodium.crypto_sign_sk_to_box_sk(sigkey)  # raw private encrypt key
                super(Decrypter, self).__init__(raw=raw, code=code, **kwa)
            else:
                raise

        if self.code == MtrDex.X25519_Private:
            self._decrypt = self._x25519
        else:
            raise ValueError("Unsupported decrypter code = {}.".format(self.code))


    def decrypt(self, *, cipher=None, qb64=None, qb2=None, klas=None,
                transferable=False, bare=False, **kwa):
        """Returns plain text as klas instance (Matter, Indexer, Streamer).
        When klas is None then klas default is based on cipher.code or inferred
        from qb64 or qb2 code. Default maybe Salter, Signer, or Streamer.
        Cipher's encrypted plain text is fully qualified (qb64)
        so derivaton code of plain text preserved through encryption/decryption
        round trip.


        Returns:
            decrypted (Matter | Indexer | Streamer | bytes): When bare is False
                returns instance of decrypted cipher text of .raw which is
                encrypted qb64, qb2, or sniffable stream depending on .code
                hhen Bare is True. Otherwise returns decrypted serialization
                plaintext whatever that may be.

            Keyword Parameters:
                See Matter because created Decrypter is Matter subclass.

        Parameters:
            cipher (Cipher): instance. One of cipher, qb64, or qb2 required.
            qb64 (str | bytes | bytearray | memoryview | None ): serialization
                of cipher text as fully qualified base64. When str, encodes as
                utf-8. When bytearray and strip in kwa is True then strips.
            qb2 (bytes | bytearray | memoryview | None ): serialization
                of cipher text as fully qualified base2. Strips when bytearray
                and strip in kwa is True.
            klas (Matter | Indexer | Streamer): Class used to create instance from
                decrypted serialization.
            transferable (bool): Modifier of klas instance creation. When klas
                init (such as Signer) supports transferabe parm, True means
                verfer of returned signer is transferable. False means
                non-transferable.
            bare (bool): False (default) means returns instance holding
                plaintext. True means returns plaintext itself."""
        if not cipher:
            if qb64:  # create cipher from qb64
                cipher = Cipher(qb64b=qb64, **kwa)

            elif qb2:
                cipher = Cipher(qb2=qb2, **kwa)

            else:
                raise EmptyMaterialError(f"Need one of cipher, qb64, or qb2.")

        return (self._decrypt(cipher=cipher,
                              prikey=self.raw,
                              klas=klas,
                              transferable=transferable,
                              bare=bare))

    @staticmethod
    def _x25519(cipher, prikey, klas=None, transferable=False, bare=False):
        """Returns plain text as Salter or Signer instance depending on the cipher
            code and the embedded encrypted plain text derivation code.

        Parameters:
            cipher (Cipher): instance of encrypted seed or salt
            prikey (bytes): raw binary decryption private key derived from
                signing seed or sigkey
            klas (Matter, Indexer, Streamer | None): Class used to create instance from
                decrypted serialization. Default depends on cipher.code.
            transferable (bool): Modifier of Klas instance creation.
                When klas init (such as Signer) supports transferabe parm;
                    True means verfer of returned signer is transferable.
                    False means non-transferable
            bare (bool): False (default) means CESR instance holding plaintext
                True means plaintext"""
        # assumes raw plain text is qb64b or qb64 or sniffable stream
        # so it's round trippable
        pubkey = pysodium.crypto_scalarmult_curve25519_base(prikey)
        plain = pysodium.crypto_box_seal_open(cipher.raw, pubkey, prikey)  # qb64b

        if bare:
            return plain

        else:
            if not klas:
                if cipher.code == CiXFixQB64Dex.X25519_Cipher_Salt:
                    klas = Salter
                elif cipher.code == CiXFixQB64Dex.X25519_Cipher_Seed:
                    klas = Signer
                elif cipher.code in CiXVarStrmDex:
                    klas = Streamer
                elif cipher.code in CiXVarQB64Dex:
                    # The plain text is fully qualified, so its own code says what it is,
                    # but only if the whole plain text is that one primitive. A longer plain
                    # text could begin with something that merely parses as a seed. Only
                    # seeds and salts are inferred. Anything else needs klas.
                    try:
                        matter = Matter(qb64b=plain)
                    except KeriError as ex:
                        raise InvalidCodeError(f"Unsupported plain text for cipher code ="
                                               f" {cipher.code} when klas missing.") from ex
                    if matter.qb64b != bytes(plain):
                        raise InvalidCodeError(f"Plain text for cipher code ="
                                               f" {cipher.code} is not one primitive"
                                               f" when klas missing.")
                    pcode = matter.code
                    if pcode in SeedCodes:
                        klas = Signer
                    elif pcode == MtrDex.Salt_128:
                        klas = Salter
                    else:
                        raise InvalidCodeError(f"Unsupported plain text code = {pcode}"
                                               f" for cipher code = {cipher.code} when"
                                               f" klas missing.")
                else:
                    raise InvalidCodeError(f"Unsupported cipher code = {cipher.code}"
                                           f" when klas missing.")

            if cipher.code in CiXAllQB64Dex:
                return klas(qb64b=plain, transferable=transferable)
            elif cipher.code in CiXVarQB2Dex:
                return klas(qb2=plain)
            elif cipher.code in CiXVarStrmDex:
                return klas(stream=plain)
            else:
                raise InvalidCodeError(f"Unsupported cipher code = {cipher.code}.")


class Streamer:
    """
    Streamer is CESR sniffable stream class


    Has the following public properties:

    Properties:
        stream (bytearray): sniffable CESR stream

    Methods:

    Hidden:
        _verify() -> bool"""

    def __init__(self, stream, verify=False):
        """Initialize instance
        Holds sniffable CESR stream as byte like string
        either (bytes, bytearray, or memoryview)


        Parameters:
            stream (str | bytes | bytearray | memoryview): sniffable CESR stream
            verify (bool): When True raise error if .stream is not sniffable."""
        if hasattr(stream, "encode"):
            stream = bytearray(stream.encode())  # convert str to bytearray
        if not isinstance(stream, (bytes, bytearray, memoryview)):
            raise InvalidTypeError(f"Invalid stream type, not byteable.")

        self._stream = stream


    def _verify(self):
        """Returns True if .stream is sniffable, False otherwise

        Returns:
            sniffable (bool): True when .stream is sniffable.
                False otherwise.

        Only works for ver 2 CESR because need for all count codes to be
        pipelineable in order to simply parse stream"""
        return False


    @property
    def stream(self):
        """stream property getter"""
        return self._stream


    @property
    def text(self):
        """expanded stream where all primitives and groups in stream are
        individually expanded to qb64.
        Requires parsing full depth to ensure expanded consistently.

        Returns:
            stream (bytes): expanded text qb64 version of stream

        Only works for ver 2 CESR because need for all count codes to be
        pipelineable in order to simply parse and expand stream"""
        return self._stream

    @property
    def binary(self):
        """compacted stream where all primitives and groups in stream are
        individually compacted to qb2.
        Requires parsing full depth to ensure compacted consistently

        Returns:
            stream (bytes): compacted binary qb2 version of stream

        Only works for ver 2 CESR because need for all count codes to be
        pipelineable in order to simply parse and compact stream"""
        return self._stream

    @property
    def texter(self):
        """stream as Texter instance.

        Texter(text=self.stream)

        Returns:
            texter (Texter): Texter primitive of stream suitable wrapping"""
        return self._stream

    @property
    def bexter(self):
        """stream as Bexter instance.
        Bexter of expanded text version of stream.
        First expand  to text which requires parsing then create bexter::

            Bexter(bext=self.text)

        Because sniffable stream MUST NOT start with 'A' then there is no
        length ambiguity. The only tritet collison of 'A' is with '-' but the
        remaining 5 bits are guaranteed to always be different. So bexter must
        check not just the starting tritet but the full starting byte to ensure
        not 'A' as first byte.

        Requires parsing to ensure qb64

        Returns:
            bexter (Bexter): Bexter primitive of stream suitable wrapping"""
        return self._stream
