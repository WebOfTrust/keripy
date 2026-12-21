# -*- encoding: utf-8 -*-
"""
keri.end.httpsigning module

Canonical RFC 9421 HTTP Message Signatures under the KERI profile, with RFC
9530 Content-Digest, plus a verifier for the legacy KERI signed-header scheme
of keri.end.ending so a server can accept both while clients upgrade.

The profile itself (covered components, parameters, keyid resolution, mode
selection and the refusal codes) is specified in the "KERI profile of RFC 9421
HTTP Message Signatures", version 1.2.1, published at the commit tagged
keri-profile-v1.2.1:
https://github.com/bakobo/fiki/blob/add9b1e14b0fa2b13d82feb0820c72fcfd143d7d/docs/keri-profile.md
Section numbers in comments below refer to it where they say "profile", and to
RFC 9421 otherwise.

Canonical mode verifies with a key state's single effective signer
(effectiveVerfer, profile R4). Legacy mode accepts a signature that verifies
under any current key that alone satisfies the signing threshold (profile
section 8), and skips canonical mode's derivation-code rules.

This module takes plain values (method, scheme, authority, path, query,
headers, body) rather than a framework request object, so any server or client
can adapt to it. It depends on nothing that is not also present on the keripy
1.2.x line.

The legacy functions in keri.end.ending are deliberately left untouched.
"""


