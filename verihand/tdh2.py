"""TDH2 of Shoup and Gennaro with one decryption server, and Schnorr signatures.

Complaint answers are encrypted with TDH2: the label carries the context of the
answer and is hashed into the validity proof, anyone can check validity, and the
receiver can publish a decryption share with a proof that it is correct. With one
decryption server (k = n = 1), the receiver's channel key is the TDH2 public key.
Senders sign their answers with Schnorr signatures.

Both schemes run in the subgroup of prime order q (256 bits) of Z_p^* (p of 2048
bits) instead of the paper's G1, so that the simulation needs only the Python
standard library. generate_group() derives the group from a fixed seed; the
constants below are its output and check_group() verifies them. The simulations
draw every random value from a seeded random.Random, so runs are reproducible.
This is a test harness, not a secure implementation.
"""
import hashlib
from collections import namedtuple

_SEED = b"VeriHand TDH2 test group v1"
_P_HEX = (
    "d10507603c0c5b11451625ea55dffa2e288fc028991acdb24df827d18923b039"
    "c73ff76c3364c764a14ec86a5bc60925770411c59a5d369ef627419745fd702d"
    "3de026951e807d8cfe160d44c6cf23a083bcd706a4141aeb616397c20e31e67e"
    "7b9ec7e4cef4bfe6a1617eae3a23680df7dd89736f14a9fa42347163bc4cc8b7"
    "9105b7caac42a7d213a2a1adf9beee2cfa081e8f7684494f155525b835fd74e5"
    "6ad8dc6d69241985c8a48634cb979a693d47e0838f1db9d2fe30dbce96862d9d"
    "2d3c5508ee125262a523a977a2f3f5fdacab7b6428776c1e1d7057691487e228"
    "bc199cd2a1dd791645d61e6097741421a2cf5aa2bdba7b025a06ed285c1e57f7")
_Q_HEX = (
    "dcd848d23ad26b050b5eff6c5e2984815e49fef5e4b1d23a106790531c627c97")
_G_HEX = (
    "6d2c50991bab5aec970b0fe434d7420b3031111260bb3660dee6d1a15218c285"
    "125304bd3bccc5d5512d12ce385da162a3e98388b9a18aad345a1a1a2d162afe"
    "cf2d2a53956a7160df4dd038a7539b019951554a1c78b4be146e89d93174a5b7"
    "69724fa20141bc4b28694f6b106b9ac55827570ac81b932b6db87dff74c0d693"
    "a20ff3fb4e56ff96877f36eafaa59769c775908c811823148f5be455429fb72c"
    "e6d88b0e1e70992b7ea16c2f5562f5e752d96fd1f450141ee4b2a8b0d5813e7b"
    "a1e4267f1bc2df2bd0baf8a2919a7fb34375bd1e6b0a9a5e04c345d991dd7486"
    "180f313e4198e055039296b7f7c3dbc11a1e311b40a754eafb59ff64f1a2d0d")
_GBAR_HEX = (
    "3433ba257941f39cb9d53aad68c0d2e1382ac3e36bf22df354f2c1f896118e40"
    "0bd74c74dceccdaaeb95ff94b4ff3a33312857c40fc28430a5cee70cece67028"
    "1df597d37bc445e01b16602f58e31d33fd9251f09810c749a3100901f49127cb"
    "7b69d1eee42987c9c4daa650e594ad921360f38be2b9d9f81086bab4f6984389"
    "dbcd5595d01a41bb1472cbb2187f10218eea41cdce70b400cca066971b628545"
    "0c9eb364a32d6a1e632b9786fae70801e5e11a9201c8fcc4a82579700a7d53c3"
    "786194db89a5bd83ccc7907ea4c58b21161cd9234ea20168c9b939dbcd4c25e6"
    "973ddf6c7acb25d2af6eb2df15332f689423b6c557c2a2f76ce965bb3fb75aa8")
P = int(_P_HEX, 16)
Q = int(_Q_HEX, 16)
G = int(_G_HEX, 16)
GBAR = int(_GBAR_HEX, 16)
ELEM_BYTES = (P.bit_length() + 7) // 8

Ciphertext = namedtuple("Ciphertext", "c label u ubar e f")
Share = namedtuple("Share", "u_i e_i f_i")
Signature = namedtuple("Signature", "c s")


# ---------------------------------------------------------------- group set-up
_SMALL = [x for x in range(3, 20000) if all(x % d for d in range(2, int(x ** 0.5) + 1))]


def _xof(label, ctr, nbytes, seed=_SEED):
    data = seed + b"|" + label + b"|" + str(ctr).encode()
    return int.from_bytes(hashlib.shake_256(data).digest(nbytes), "big")


def _probable_prime(n, rounds):
    """Miller-Rabin with bases derived from n; trial division first."""
    if n < 2:
        return False
    for sp in _SMALL[:200]:
        if n == sp:
            return True
        if n % sp == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for i in range(rounds):
        a = 2 + _xof(b"mr-bases", i, 32, seed=str(n % (1 << 64)).encode()) % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_group(seed=_SEED, qbits=256, pbits=2048):
    """q: first prime of the seeded sequence; p = kq + 1 of pbits bits; two generators
    obtained by raising seeded elements to (p-1)/q, so no discrete log between them is known."""
    ctr = 0
    while True:
        q = _xof(b"q", ctr, qbits // 8, seed) | (1 << (qbits - 1)) | 1
        ctr += 1
        if _probable_prime(q, 40):
            break
    ctr = 0
    while True:
        k = _xof(b"k", ctr, pbits // 8, seed) >> qbits
        ctr += 1
        k = (k | (1 << (pbits - qbits - 1))) & ~1
        p = k * q + 1
        if p.bit_length() != pbits or any(p % sp == 0 for sp in _SMALL):
            continue
        if _probable_prime(p, 8) and _probable_prime(p, 40):
            break

    def elem(label):
        c = 0
        while True:
            x = pow(_xof(label, c, pbits // 8 + 16, seed) % p, (p - 1) // q, p)
            c += 1
            if x not in (0, 1):
                return x
    return p, q, elem(b"g"), elem(b"gbar")


def check_group(regenerate=False):
    """Primality of p and q, q | p-1, both generators of order q; optionally that the
    constants are the output of generate_group()."""
    ok = (_probable_prime(Q, 40) and _probable_prime(P, 20) and (P - 1) % Q == 0
          and all(1 < x < P and pow(x, Q, P) == 1 for x in (G, GBAR)) and G != GBAR)
    if regenerate:
        ok = ok and generate_group() == (P, Q, G, GBAR)
    return ok


# ---------------------------------------------------------------- encodings, hashes
def _enc(*items):
    """Unambiguous encoding: type tag, length, value."""
    out = bytearray()
    for it in items:
        if isinstance(it, bool):
            it = int(it)
        if isinstance(it, int):
            b = it.to_bytes(max(1, (it.bit_length() + 7) // 8), "big")
            out += b"i" + len(b).to_bytes(4, "big") + b
        elif isinstance(it, (bytes, bytearray)):
            out += b"b" + len(it).to_bytes(4, "big") + bytes(it)
        elif isinstance(it, str):
            b = it.encode()
            out += b"s" + len(b).to_bytes(4, "big") + b
        elif isinstance(it, (tuple, list)):
            inner = _enc(*it)
            out += b"t" + len(inner).to_bytes(4, "big") + inner
        else:
            raise TypeError(type(it))
    return bytes(out)


def _hq(tag, *items):
    """Hash to Z_q with 512 output bits (negligible bias)."""
    return int.from_bytes(hashlib.shake_256(_enc(tag, *items)).digest(64), "big") % Q


def _h1(u, nbytes):
    """Key stream of TDH2 from the group element u = h^r."""
    return hashlib.shake_256(_enc("TDH2-H1", u)).digest(nbytes)


def in_group(x):
    return isinstance(x, int) and 0 < x < P and pow(x, Q, P) == 1


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def encode_public(x):
    """Canonical bytes of a group element or public key (for signed messages)."""
    return _enc(x)


# ---------------------------------------------------------------- Schnorr signatures
def sig_keygen(rng):
    x = rng.randrange(1, Q)
    return x, pow(G, x, P)


def sign(rng, x, msg):
    X = pow(G, x, P)
    k = rng.randrange(1, Q)
    R = pow(G, k, P)
    c = _hq("SIG", R, X, msg)
    return Signature(c, (k + c * x) % Q)


def verify(X, msg, sig):
    if not (in_group(X) and isinstance(sig, Signature)):
        return False
    R = pow(G, sig.s, P) * pow(X, (Q - sig.c) % Q, P) % P
    return _hq("SIG", R, X, msg) == sig.c


# ---------------------------------------------------------------- TDH2, one server
def keygen(rng):
    x = rng.randrange(1, Q)
    return x, pow(G, x, P)


def encrypt(rng, h, m, label):
    """Encrypt the bytes m to the public key h under the label (bytes)."""
    r, s = rng.randrange(1, Q), rng.randrange(1, Q)
    c = _xor(m, _h1(pow(h, r, P), len(m)))
    u, w = pow(G, r, P), pow(G, s, P)
    ubar, wbar = pow(GBAR, r, P), pow(GBAR, s, P)
    e = _hq("TDH2-H2", c, label, u, w, ubar, wbar)
    return Ciphertext(c, label, u, ubar, e, (s + r * e) % Q)


def valid(ct):
    """Public validity check: u and ubar have the same discrete log to bases g and
    gbar, proven for this c and this label."""
    if not (isinstance(ct, Ciphertext) and in_group(ct.u) and in_group(ct.ubar)):
        return False
    w = pow(G, ct.f, P) * pow(ct.u, (Q - ct.e) % Q, P) % P
    wbar = pow(GBAR, ct.f, P) * pow(ct.ubar, (Q - ct.e) % Q, P) % P
    return _hq("TDH2-H2", ct.c, ct.label, ct.u, w, ct.ubar, wbar) == ct.e


def decrypt(x, ct):
    """Receiver's own decryption; None for an invalid ciphertext."""
    if not valid(ct):
        return None
    return _xor(ct.c, _h1(pow(ct.u, x, P), len(ct.c)))


def dec_share(rng, x, ct):
    """Decryption share u^x with a proof that log_u(u^x) = log_g(h)."""
    u_i = pow(ct.u, x, P)
    s = rng.randrange(1, Q)
    e_i = _hq("TDH2-H4", u_i, pow(ct.u, s, P), pow(G, s, P))
    return Share(u_i, e_i, (s + x * e_i) % Q)


def verify_share(h, ct, sh):
    if not (isinstance(sh, Share) and valid(ct) and in_group(sh.u_i) and in_group(h)):
        return False
    uhat = pow(ct.u, sh.f_i, P) * pow(sh.u_i, (Q - sh.e_i) % Q, P) % P
    hhat = pow(G, sh.f_i, P) * pow(h, (Q - sh.e_i) % Q, P) % P
    return _hq("TDH2-H4", sh.u_i, uhat, hhat) == sh.e_i


def open_with_share(ct, sh):
    """Decryption by anyone from a verified share (one server: no interpolation)."""
    return _xor(ct.c, _h1(sh.u_i, len(ct.c)))
