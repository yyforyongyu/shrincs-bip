# SHRINCS implementation
#
# WARNING: This implementation is for demonstration purposes only and _not_ to
# be used in production environments. It exists to generate test vectors and to
# serve as an executable specification to write independent implementations
# against. It is naive, highly inefficient, and non-constant-time. It does not
# sample or protect secret key material, and it performs no state management at
# all.

import hashlib
from dataclasses import dataclass
from functools import lru_cache
from typing import Annotated, Generic, Optional, TypeVar, Union

#  Helper functions

def ceildiv(a: int, b: int) -> int:
  """
  Requires `a >= 0` and `b > 0`. Divides `a` by `b`, rounding the quotient up.
  """
  assert a >= 0
  assert b > 0

  return (a + b - 1) // b

def replicate(b: int, n: int) -> bytes:
  assert 0 <= b < 256
  assert n >= 0

  return bytes([b]) * n

@lru_cache(maxsize=128)
def zeros(n: int) -> bytes:
  assert n >= 0

  return replicate(0, n)

def concat(array: list[bytes]) -> bytes:
  return b''.join(array)

def to_bytes(x: int, n: int) -> bytes:
  """
  Requires `0 <= x < 2**(8*n)`. Returns the `n`-byte big-endian encoding of
  the integer `x`.
  """
  assert 0 <= x < 2**(8*n)

  return x.to_bytes(n, "big")

def from_bytes(s: bytes) -> int:
  """
  Returns the integer whose big-endian encoding is the byte string `s`.
  """
  return int.from_bytes(s, "big")

def xor(s1: bytes, s2: bytes) -> bytes:
  """
  Requires `len(s1) == len(s2)`. Returns a byte string of the same length
  by applying `^` to the corresponding bytes of `s1` and `s2`.
  """
  assert len(s1) == len(s2)

  return bytes((b1 ^ b2 for (b1, b2) in zip(s1, s2)))

def base_2b(x: bytes, b: int, out_len: int) -> list[int]:
  """
  Decomposes the bytes `x` into `out_len` groups of `b` bits which are each
  parsed as an integer in the range `[0, 2**b)`. The leading `out_len * b` bits
  of `x` are parsed. If `x` is shorter than `out_len * b` bits, the missing
  trailing bits are treated as zero. Requires `b > 0` and `out_len > 0`.

  This version is equivalent to SLH-DSA Algorithm 4[^slhdsa] when `x`
  contains at least `out_len * b` bits.

  The FIPS `while` loop terminates because each byte adds eight bits.
  Computing the refill count up front lets us write it as a `for` loop with
  an explicit bound. We can then reason about every loop used by SHRINCS
  the same way.
  """
  assert b > 0
  assert out_len > 0

  baseb = [0] * out_len # output array
  j = 0                 # counts the bytes read from the input x.
  bits = 0              # counts the bits accumulated
  total = 0             # accumulator, collects bits from x

  for out in range(out_len):
    for _ in range(ceildiv(b - bits if b > bits else 0, 8)): # FIPS-205 DIVERGENCE
      total = (total << 8) + (x[j] if j < len(x) else 0) # FIPS-205 DIVERGENCE
      j = j + 1
      bits = bits + 8

    bits = bits - b
    baseb[out] = total >> bits
    total %= 2**bits # prevent accumulator from overflowing

  return baseb


#  Parameters
WOTS_C_CHAIN_BITS  = 4
SL_WOTS_C_CHAIN_BITS   = 5
SL_WOTS_C_CHAIN_COUNT  = 25
SL_WOTS_C_ZERO_BITS    = 3
SL_WOTS_C_COUNTER_SIZE = 3
SL_WOTS_C_VERIFY_SUM   = 275
SPHX_LAYER_HEIGHTS     = (9, 9, 9, 9, 8)
SPHX_LAYER_COUNT       = len(SPHX_LAYER_HEIGHTS)
SPHX_TOTAL_HEIGHT      = sum(SPHX_LAYER_HEIGHTS)
SPHX_BOTTOM_XMSS_HEIGHT = SPHX_LAYER_HEIGHTS[0]
SPHX_TOP_XMSS_HEIGHT   = SPHX_LAYER_HEIGHTS[-1]
WL_FORS_DIGITS         = 2
WL_FORS_CHAIN_BITS     = 5
WL_FORS_HEIGHT         = 9
WL_FORS_COUNT          = 8
FXMSS_HEIGHT       = 232
BXMSS_MAX_DEPTH    = 32
FXMSS_INDEX_BITS   = 32

assert BXMSS_MAX_DEPTH <= FXMSS_INDEX_BITS
assert SL_WOTS_C_ZERO_BITS + SL_WOTS_C_CHAIN_COUNT * SL_WOTS_C_CHAIN_BITS == 128

# Informational
STATELESS_SIGNATURE_BUDGET = 2**40
SHRINCS_SECURITY_BITS      = 128

#  Derived constants
SL_WOTS_C_CHAINS_SIZE         = SL_WOTS_C_CHAIN_COUNT * 16
SL_WOTS_C_CONSTANT_SUM        = (
  SL_WOTS_C_CHAIN_COUNT * (2**SL_WOTS_C_CHAIN_BITS - 1) - SL_WOTS_C_VERIFY_SUM
)
SL_WOTS_C_SIGNATURE_SIZE      = SL_WOTS_C_COUNTER_SIZE + SL_WOTS_C_CHAINS_SIZE
WOTS_C_CHAIN_COUNT            = ceildiv(128, WOTS_C_CHAIN_BITS)
WOTS_C_CHAINS_SIZE            = WOTS_C_CHAIN_COUNT * 16
WOTS_C_CONSTANT_SUM           = ceildiv(
  (WOTS_C_CHAIN_COUNT - 1) * (2**WOTS_C_CHAIN_BITS - 1)
  + 2**WOTS_C_CHAIN_BITS - 2**(WOTS_C_CHAIN_BITS * WOTS_C_CHAIN_COUNT - 128),
  2,
)
SPHX_XMSS_SIGNATURE_SIZE_MIN  = SL_WOTS_C_SIGNATURE_SIZE + 16 * min(SPHX_LAYER_HEIGHTS)
SPHX_XMSS_SIGNATURE_SIZE_MAX  = SL_WOTS_C_SIGNATURE_SIZE + 16 * max(SPHX_LAYER_HEIGHTS)
HYPERTREE_SIGNATURE_SIZE      = sum(
  SL_WOTS_C_SIGNATURE_SIZE + 16 * h for h in SPHX_LAYER_HEIGHTS
)
FXMSS_SIGNATURE_SIZE_MIN      = 2 + WOTS_C_CHAINS_SIZE + 16
FXMSS_SIGNATURE_SIZE_MAX      = 2 + WOTS_C_CHAINS_SIZE + 16 * FXMSS_HEIGHT
SHRINCS_SF_SIGNATURE_SIZE_MIN = 1 + 16 + 1 + FXMSS_SIGNATURE_SIZE_MIN
SHRINCS_SF_SIGNATURE_SIZE_MAX = 1 + 16 + ceildiv(FXMSS_INDEX_BITS, 8) + FXMSS_SIGNATURE_SIZE_MAX
WL_FORS_CHECKSUM_MAX          = WL_FORS_DIGITS * (2**WL_FORS_CHAIN_BITS - 1)
WL_FORS_CHAIN_STOPS           = (
  (2**WL_FORS_CHAIN_BITS - 1,) * WL_FORS_DIGITS + (WL_FORS_CHECKSUM_MAX,)
)
WL_FORS_LEAF_CHAINS           = WL_FORS_DIGITS + 1
WL_FORS_LEAF_CHAINS_SIZE      = WL_FORS_LEAF_CHAINS * 16
WL_FORS_TREE_BITS             = WL_FORS_HEIGHT + WL_FORS_DIGITS * WL_FORS_CHAIN_BITS
WL_FORS_DIGEST_SIZE           = ceildiv(WL_FORS_COUNT * WL_FORS_TREE_BITS, 8)
WL_FORS_SIGNATURE_SIZE        = 16 * WL_FORS_COUNT * (WL_FORS_LEAF_CHAINS + WL_FORS_HEIGHT)
SPHX_TREE_INDEX_BITS          = SPHX_TOTAL_HEIGHT - SPHX_BOTTOM_XMSS_HEIGHT
SPHX_DIGEST_TREE_INDEX_SIZE   = ceildiv(SPHX_TREE_INDEX_BITS, 8)
SPHX_DIGEST_LEAF_INDEX_SIZE   = ceildiv(SPHX_BOTTOM_XMSS_HEIGHT, 8)
SPHX_DIGEST_PREFIX_SIZE       = (
  WL_FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE + SPHX_DIGEST_LEAF_INDEX_SIZE
)
SPHX_SIGNATURE_SIZE           = 16 + WL_FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE
SHRINCS_SL_SIGNATURE_SIZE     = 1 + SPHX_SIGNATURE_SIZE

# The stateless digest fields must fit in the 32-byte H_msg_sl output.
assert SPHX_DIGEST_PREFIX_SIZE <= 32

# We shouldn't allow stateful signatures to exceed the size of stateless signatures.
assert SHRINCS_SF_SIGNATURE_SIZE_MAX < SHRINCS_SL_SIGNATURE_SIZE

#  FXMSS structure types
FXMSS_SHAPE_UNBALANCED = 0
FXMSS_SHAPE_BALANCED   = 1

#  ADRS type flags
SL_WOTS_C_HASH  = 0
SL_WOTS_C_PK    = 1
SL_XMSS_TREE    = 2
SL_WLFORS_TREE  = 3
SL_WLFORS_ROOTS = 4
SL_WOTS_C_PRF   = 5
SL_WLFORS_PRF   = 6
SL_WOTS_C_GRIND = 7
SL_WLFORS_CHAIN = 8
SL_WLFORS_LEAF  = 9
SF_WOTS_C_HASH  = 16
SF_WOTS_C_PK    = 17
SF_FXMSS_TREE   = 18
SF_WOTS_C_PRF   = 21
SF_WOTS_C_GRIND = 22


#  Value types
#
#  Every quantity here is a mathematical integer and every operation on one is
#  exact: nothing wraps, saturates, or is truncated. The annotations state where
#  a value lies, not how it is stored.
#
#  Entry assertions state additional input preconditions. Callers must satisfy
#  them, together with the input annotations, before invoking the function. A
#  range stated for an output is a postcondition, and callers may rely on it.
#  No entry assertion fails when the inputs of shrincs_keygen, shrincs_sign and
#  shrincs_verify meet their annotations.

class LEN:
  """
  The metadata behind a `Bytes` or `Array` annotation: an exact `size`, or a
  range bounded below by `min` and above by `max`.
  """
  def __init__(self, size: Optional[int] = None, min: int = 0, max: Optional[int] = None):
    self.size, self.min, self.max = size, min, max

class UINT:
  """
  The metadata behind `UInt8` and its siblings, carrying the width in `bits`.
  What the annotation requires is stated under Value Types.
  """
  def __init__(self, bits: int):
    self.bits = bits

class Bytes:
  """
  Builds the annotation `Bytes[n]` and `Bytes[a:b]` stand for. What they
  require is stated under Value Types.
  """
  def __class_getitem__(cls, size: Union[int, slice]):
    if isinstance(size, slice):
      return Annotated[bytes, LEN(min = size.start or 0, max = size.stop)]
    return Annotated[bytes, LEN(size)]

class Array:
  """
  Builds the annotation `Array[T, n]` stands for. What it requires is stated
  under Value Types.
  """
  def __class_getitem__(cls, item: tuple):
    element, count = item
    # The element type is supplied at runtime, not declared as a static type alias.
    return Annotated[list[element], LEN(count)] # type: ignore[valid-type]

UInt8  = Annotated[int, UINT(8)]
UInt16 = Annotated[int, UINT(16)]
UInt32 = Annotated[int, UINT(32)]
UInt64 = Annotated[int, UINT(64)]


Success = TypeVar('Success')
Failure = TypeVar('Failure', covariant=True)

@dataclass(frozen=True)
class Err(Generic[Failure]):
  # The generated __replace__ creates a new Err,
  # so it can accept the covariant payload.
  error: Failure # type: ignore[misc]

Result = Union[Success, Err[Failure]]

@dataclass(frozen=True)
class ShrincsError:
  """Base class for SHRINCS error values."""

@dataclass(frozen=True)
class InvalidFxmssStructure(ShrincsError):
  """The FXMSS structure specifies an unknown shape or a balanced depth above BXMSS_MAX_DEPTH."""

@dataclass(frozen=True)
class WotsCGrindExhausted(ShrincsError):
  """No WOTS+C counter yielded the required sum."""

@dataclass(frozen=True)
class ContextTooLong(ShrincsError):
  """The context is longer than 255 bytes."""


#  Addresses

@dataclass(frozen=True)
class Address:
  """
  Base class for typed addresses used by tweakable hash functions. `height` and
  `index` encode the common 9-byte prefix. On the stateless path they identify a
  hypertree layer and XMSS tree. On the stateful path they identify an FXMSS node,
  whose index is a `FXMSS_INDEX_BITS`-bit value which the 8-byte field zero-pads.
  Concrete subclasses select the address type and expose its meaningful payload
  fields.
  """
  height: UInt8
  index: UInt64

  def pack(
      self,
      address_type: UInt8,
      word1: UInt32 = 0,
      word2: UInt32 = 0,
      word3: UInt32 = 0,
  ) -> Bytes[22]:
    """
    Serializes the common prefix, address type, and three payload words to 22 bytes.
    """
    return (to_bytes(self.height, 1)
            + to_bytes(self.index, 8)
            + to_bytes(address_type, 1)
            + to_bytes(word1, 4)
            + to_bytes(word2, 4)
            + to_bytes(word3, 4))

@dataclass(frozen=True)
class SlWotsCHash(Address):
  keypair_index: UInt32
  chain_index: UInt32
  hash_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_WOTS_C_HASH,
                     word1=self.keypair_index, word2=self.chain_index, word3=self.hash_index)

@dataclass(frozen=True)
class SlWotsCPrf(Address):
  keypair_index: UInt32
  chain_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_WOTS_C_PRF, word1=self.keypair_index, word2=self.chain_index)

@dataclass(frozen=True)
class SlWotsCPk(Address):
  keypair_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_WOTS_C_PK, word1=self.keypair_index)

@dataclass(frozen=True)
class SlWotsCGrind(Address):
  keypair_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_WOTS_C_GRIND, word1=self.keypair_index)

@dataclass(frozen=True)
class XmssTree(Address):
  tree_height: UInt32
  tree_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_XMSS_TREE, word2=self.tree_height, word3=self.tree_index)

@dataclass(frozen=True)
class WlForsChain(Address):
  keypair_index: UInt32
  leaf_index: UInt32
  chain_index: UInt8
  hash_index: UInt32
  def serialize(self) -> Bytes[22]:
    # Pack 24-bit leaf_index and 8-bit chain_index into word2 so all four fields fit in 12 bytes.
    assert self.leaf_index < 2**24
    return self.pack(
      SL_WLFORS_CHAIN,
      word1=self.keypair_index,
      word2=(self.leaf_index << 8) + self.chain_index,
      word3=self.hash_index,
    )

@dataclass(frozen=True)
class WlForsLeaf(Address):
  keypair_index: UInt32
  leaf_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_WLFORS_LEAF, word1=self.keypair_index, word2=self.leaf_index)

@dataclass(frozen=True)
class WlForsTree(Address):
  keypair_index: UInt32
  tree_height: UInt32
  tree_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_WLFORS_TREE,
                     word1=self.keypair_index, word2=self.tree_height, word3=self.tree_index)

@dataclass(frozen=True)
class WlForsRoots(Address):
  keypair_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SL_WLFORS_ROOTS, word1=self.keypair_index)

@dataclass(frozen=True)
class WlForsPrf(Address):
  keypair_index: UInt32
  leaf_index: UInt32
  chain_index: UInt8
  def serialize(self) -> Bytes[22]:
    return self.pack(
      SL_WLFORS_PRF,
      word1=self.keypair_index,
      word2=self.leaf_index,
      word3=self.chain_index,
    )

@dataclass(frozen=True)
class WotsCHash(Address):
  chain_index: UInt32
  hash_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(SF_WOTS_C_HASH, word2=self.chain_index, word3=self.hash_index)

@dataclass(frozen=True)
class WotsCPrf(Address):
  tree_shape: UInt8
  tree_depth: UInt8
  chain_index: UInt32
  def serialize(self) -> Bytes[22]:
    return self.pack(
      SF_WOTS_C_PRF,
      word1=(self.tree_shape << 24) + (self.tree_depth << 16),
      word2=self.chain_index,
    )

@dataclass(frozen=True)
class WotsCPk(Address):
  def serialize(self) -> Bytes[22]:
    return self.pack(SF_WOTS_C_PK)

@dataclass(frozen=True)
class WotsCGrind(Address):
  def serialize(self) -> Bytes[22]:
    return self.pack(SF_WOTS_C_GRIND)

@dataclass(frozen=True)
class FxmssTree(Address):
  def serialize(self) -> Bytes[22]:
    return self.pack(SF_FXMSS_TREE)


#  Primitive cryptographic functions

def sha256(message: Bytes[:2**61 - 1]) -> Bytes[32]:
  """
  The `sha256` hash function.

  - Inputs:
    - `message`: a message of at most `2**61 - 1` bytes.
  - Output:
    - a 32-byte hash.
  """
  return hashlib.sha256(message).digest()

def hmac_sha256(key: Bytes[:64], message: Bytes[:2**61 - 1 - 64]) -> Bytes[32]:
  """
  The `hmac_sha256` keyed hash function.

  - Inputs:
    - `key`: a key of at most 64 bytes.
    - `message`: a message of at most `2**61 - 1 - 64` bytes.
  - Output:
    - a 32-byte hash.
  """
  padded_key = key + zeros(64 - len(key))
  inner = sha256(xor(padded_key, replicate(0x36, 64)) + message)
  return sha256(xor(padded_key, replicate(0x5C, 64)) + inner)


# Tweaked hash functions

def T_sl(pk_seed: Bytes[16], ADRS: SlWotsCPk, M_l: Bytes[SL_WOTS_C_CHAINS_SIZE]) -> Bytes[16]:
  """
  The `T_sl` tweaked hash function. Compresses `SL_WOTS_C_CHAIN_COUNT` stateless WOTS+C chain tips
  into a single 16-byte hash.

  - Inputs:
    - `pk_seed`: a 16-byte public seed.
    - `ADRS`: a `SlWotsCPk` address.
    - `M_l`: a `SL_WOTS_C_CHAINS_SIZE`-byte concatenation of chain tips.
  - Output:
    - a 16-byte hash.

  This function is only used in the stateless path, and by both the signer and the verifier.
  """
  return sha256(pk_seed + zeros(48) + ADRS.serialize() + M_l)[:16]

def T_sf(pk_seed: Bytes[16], ADRS: WotsCPk, M_l: Bytes[WOTS_C_CHAINS_SIZE]) -> Bytes[16]:
  """
  The `T_sf` tweaked hash function. Compresses `WOTS_C_CHAIN_COUNT` Winternitz chain tips into a
  single 16-byte hash.

  - Inputs:
    - `pk_seed`: a 16-byte public seed.
    - `ADRS`: a `WotsCPk` address.
    - `M_l`: a `WOTS_C_CHAINS_SIZE`-byte concatenation of chain tips.
  - Output:
    - a 16-byte hash.

  This function is only used in the stateful path, and by both the signer and the verifier.
  """
  return sha256(pk_seed + zeros(48) + ADRS.serialize() + M_l)[:16]

def T_wlfors_leaf(
    pk_seed: Bytes[16], ADRS: WlForsLeaf, M_leaf: Bytes[WL_FORS_LEAF_CHAINS_SIZE]
) -> Bytes[16]:
  """
  The `T_wlfors_leaf` tweaked hash function. Compresses `WL_FORS_LEAF_CHAINS` Winternitz leaf chain
  tips (`WL_FORS_DIGITS` digit chains plus one unary checksum chain) into a 16-byte WL-FORS leaf
  hash.

  - Inputs:
    - `pk_seed`: a 16-byte public seed.
    - `ADRS`: a `WlForsLeaf` address.
    - `M_leaf`: a `WL_FORS_LEAF_CHAINS_SIZE`-byte concatenation of leaf chain tips.
  - Output:
    - a 16-byte hash.

  This function is only used in the stateless path, and by both the signer and the verifier.
  """
  return sha256(pk_seed + zeros(48) + ADRS.serialize() + M_leaf)[:16]

def T_k(pk_seed: Bytes[16], ADRS: WlForsRoots, M_k: Bytes[WL_FORS_COUNT * 16]) -> Bytes[16]:
  """
  The `T_k` tweaked hash function. Compresses `WL_FORS_COUNT` WL-FORS tree roots into a single
  16-byte hash.

  - Inputs:
    - `pk_seed`: a 16-byte public seed.
    - `ADRS`: a `WlForsRoots` address.
    - `M_k`: a `WL_FORS_COUNT * 16`-byte concatenation of WL-FORS tree roots.
  - Output:
    - a 16-byte hash.

  This function is only used in the stateless path, and by both the signer and the verifier.
  """
  return sha256(pk_seed + zeros(48) + ADRS.serialize() + M_k)[:16]

def F(pk_seed: Bytes[16], ADRS: Union[SlWotsCHash, WotsCHash, WlForsChain], M_1: Bytes[16]) -> Bytes[16]:
  """
  The `F` tweaked hash function. Hashes a single 16-byte input, to generate and iterate Winternitz
  hash chains in WOTS+C and WL-FORS leaves.

  - Inputs:
    - `pk_seed`: a 16-byte public seed.
    - `ADRS`: a `SlWotsCHash`, `WotsCHash` or `WlForsChain` address.
    - `M_1`: a 16-byte hash.
  - Output:
    - a 16-byte hash.

  This function is used in both stateful and stateless paths, and by both the signer and the verifier.
  """
  return sha256(pk_seed + zeros(48) + ADRS.serialize() + M_1)[:16]

def H(pk_seed: Bytes[16], ADRS: Union[XmssTree, FxmssTree, WlForsTree], M_2: Bytes[32]) -> Bytes[16]:
  """
  The `H` tweaked hash function. Combines a pair of 16-byte Merkle child nodes into their 16-byte
  parent, building the Merkle trees in XMSS, FXMSS and WL-FORS.

  - Inputs:
    - `pk_seed`: a 16-byte public seed.
    - `ADRS`: an `XmssTree`, `FxmssTree` or `WlForsTree` address.
    - `M_2`: a 32-byte concatenation of two child node hashes.
  - Output:
    - a 16-byte hash.

  This function is used in both stateful and stateless paths, and by both the signer and the verifier.
  """
  return sha256(pk_seed + zeros(48) + ADRS.serialize() + M_2)[:16]

def H_grind(pk_seed: Bytes[16], ADRS: WotsCGrind, digest: Bytes[32], counter: UInt16) -> Bytes[16]:
  """
  The `H_grind` tweaked hash function. Hashes a 32-byte `digest` and a grinding `counter` to produce
  a candidate for stateful WOTS+C.

  - Inputs:
    - `pk_seed`: a 16-byte public seed.
    - `ADRS`: a `WotsCGrind` address, of which only the leading 10 bytes are hashed.
    - `digest`: a 32-byte digest.
    - `counter`: a 16-bit unsigned integer.
  - Output:
    - a 16-byte hash.

  This function is only used in the stateful path, and by both the signer and the verifier.
  """
  return sha256(pk_seed + zeros(48) + ADRS.serialize()[:10] + digest + zeros(8) + to_bytes(counter, 2))[:16]

def H_grind_sl(
    pk_seed: Bytes[16], ADRS: SlWotsCGrind, digest: Bytes[16], counter: UInt32
) -> Bytes[16]:
  """
  The `H_grind_sl` tweaked hash function. Hashes a 16-byte hypertree node `digest` and a
  `SL_WOTS_C_COUNTER_SIZE`-byte grinding `counter` in a single post-midstate SHA-256 block
  to produce a candidate for stateless hypertree WOTS+C.

  - Inputs:
    - `pk_seed`: a 16-byte public seed.
    - `ADRS`: a `SlWotsCGrind` address.
    - `digest`: a 16-byte subtree root digest.
    - `counter`: an unsigned integer below `2**(8 * SL_WOTS_C_COUNTER_SIZE)`.
  - Output:
    - a 16-byte hash.

  This function is only used in the stateless path, and by both the signer and the verifier.
  """
  assert counter < 2**(8 * SL_WOTS_C_COUNTER_SIZE)

  return sha256(
    pk_seed + zeros(48) + ADRS.serialize() + digest + to_bytes(counter, SL_WOTS_C_COUNTER_SIZE)
  )[:16]

def PRF(
    pk_seed: Bytes[16], sk_seed: Bytes[16], ADRS: Union[SlWotsCPrf, WotsCPrf, WlForsPrf]
) -> Bytes[16]:
  """
  The `PRF` pseudorandom function. Derives a secret 16-byte preimage from `sk_seed`, for signing
  and key generation.

  - Inputs:
    - `pk_seed`: a 16-byte public seed.
    - `sk_seed`: a 16-byte secret.
    - `ADRS`: a `SlWotsCPrf`, `WotsCPrf` or `WlForsPrf` address.
  - Output:
    - a 16-byte hash.

  This function is used in both stateful and stateless paths, but only by the signer.
  """
  return sha256(pk_seed + zeros(48) + ADRS.serialize() + sk_seed)[:16]

def H_msg_sl(
    R: Bytes[16], pk_seed: Bytes[16], sl_root: Bytes[16], M: Bytes[:2**61 - 1 - 48]
) -> Bytes[32]:
  """
  The `H_msg_sl` message hash function. Produces the 32-byte signing digest for the stateless path.

  - Inputs:
    - `R`: a 16-byte randomizer.
    - `pk_seed`: a 16-byte public seed.
    - `sl_root`: the 16-byte stateless root hash.
    - `M`: a message of at most `2**61 - 1 - 48` bytes.
  - Output:
    - a 32-byte hash.

  This function is only used in the stateless path, and by both the signer and the verifier.

  Note that `pk_seed` is not padded in this keyed hash function.
  """
  return sha256(R + pk_seed + sha256(R + pk_seed + sl_root + M) + zeros(4))

def H_msg_sf(
    R: Bytes[16],
    pk_seed: Bytes[16],
    sf_root: Bytes[16],
    leaf_height: UInt8,
    leaf_index: UInt32,
    M: Bytes[:2**61 - 1 - 57],
) -> Bytes[32]:
  """
  The `H_msg_sf` message hash function. Produces the 32-byte signing digest for the stateful path.

  - Inputs:
    - `R`: a 16-byte randomizer.
    - `pk_seed`: a 16-byte public seed.
    - `sf_root`: the 16-byte stateful root hash.
    - `leaf_height`: an 8-bit unsigned integer, the height of the signing leaf.
    - `leaf_index`: a 32-bit unsigned integer, the index of the signing leaf.
    - `M`: a message of at most `2**61 - 1 - 57` bytes.
  - Output:
    - a 32-byte hash.

  This function is only used in the stateful path, and by both the signer and the verifier.

  Note that `pk_seed` is not padded in this tweakable hash function.
  """
  leaf = to_bytes(leaf_height, 1) + to_bytes(leaf_index, 8)
  return sha256(R + pk_seed + sha256(R + pk_seed + sf_root + leaf + M) + leaf)

def PRF_msg_sl(sk_prf: Bytes[16], opt_rand: Bytes[16], M: Bytes[:2**61 - 1 - 64 - 16]) -> Bytes[16]:
  """
  The `PRF_msg_sl` pseudorandom function. Derives the per-message randomizer for the stateless path via
  HMAC-SHA256.

  - Inputs:
    - `sk_prf`: a 16-byte secret.
    - `opt_rand`: a 16-byte value.
    - `M`: a message of at most `2**61 - 1 - 64 - 16` bytes.
  - Output:
    - a 16-byte hash.

  This function is only used in the stateless path, and only by the signer.

  `opt_rand` is set to either `pk_seed` (giving the "deterministic variant" of SLH-DSA[^slhdsa]),
  or a 16-byte random value sampled from a secure RNG (the "hedged variant" of SLH-DSA, which increases
  resistance to side-channel attacks).
  """
  return hmac_sha256(key=sk_prf, message=opt_rand + M)[:16]

def PRF_msg_sf(
    sk_prf: Bytes[16],
    pk_seed: Bytes[16],
    leaf_height: UInt8,
    leaf_index: UInt32,
    M: Bytes[:2**61 - 1 - 64 - 25],
) -> Bytes[16]:
  """
  The `PRF_msg_sf` function. Derives the per-message randomizer for the stateful path via
  HMAC-SHA256.

  - Inputs:
    - `sk_prf`: a 16-byte secret.
    - `pk_seed`: a 16-byte public seed.
    - `leaf_height`: an 8-bit unsigned integer, the height of the signing leaf.
    - `leaf_index`: a 32-bit unsigned integer, the index of the signing leaf.
    - `M`: a message of at most `2**61 - 1 - 64 - 25` bytes.
  - Output:
    - a 16-byte hash.

  This function is only used in the stateful path, and only by the signer.
  """
  leaf = to_bytes(leaf_height, 1) + to_bytes(leaf_index, 8)
  return hmac_sha256(key=sk_prf + replicate(0xFF, 48), message=pk_seed + leaf + M)[:16]


#  Winternitz algorithms

def sl_wots_c_chain_iter(
    node: Bytes[16],
    start: UInt32,
    stop: UInt32,
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
    chain_index: UInt32,
) -> Bytes[16]:
  """
  The stateless WOTS+C hash chain iteration function. Iterates the hash chain from index `start`
  to `stop`, returning the node at index `stop`. Each step is tweaked by the address of the chain,
  with the hash index set to that step.

  - Inputs:
    - `node`: a 16-byte hash.
    - `start`: a 32-bit unsigned integer, the index of `node` in its hash chain, less than
      `2**SL_WOTS_C_CHAIN_BITS`.
    - `stop`: a 32-bit unsigned integer, the final chain index, at least `start` and at most
      `2**SL_WOTS_C_CHAIN_BITS - 1`.
    - `pk_seed`: a 16-byte public seed.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
    - `keypair_index`: a 32-bit unsigned integer, the index of the stateless WOTS+C keypair.
    - `chain_index`: a 32-bit unsigned integer, the index of the chain within the keypair.
  - Output:
    - a 16-byte hash at index `stop`.

  This function is only used in the stateless path, and by both the signer and the verifier.
  """
  assert start <= stop < 2**SL_WOTS_C_CHAIN_BITS

  for j in range(start, stop):
    node = F(pk_seed, SlWotsCHash(layer, tree_address, keypair_index, chain_index, j), node)
  return node

def wots_c_chain_iter(
    node: Bytes[16],
    start: UInt32,
    stop: UInt32,
    pk_seed: Bytes[16],
    node_height: UInt8,
    node_index: UInt32,
    chain_index: UInt32,
) -> Bytes[16]:
  """
  The WOTS+C hash chain iteration function. Iterates the hash chain from index `start` to `stop`,
  returning the node at index `stop`. Each step is tweaked by the address of the
  chain, with the hash index set to that step.

  - Inputs:
    - `node`: a 16-byte hash.
    - `start`: a 32-bit unsigned integer, the index of `node` in its hash chain, less than
      `2**WOTS_C_CHAIN_BITS`.
    - `stop`: a 32-bit unsigned integer, the final chain index, at least `start` and at most
      `2**WOTS_C_CHAIN_BITS - 1`.
    - `pk_seed`: a 16-byte public seed.
    - `node_height`: an 8-bit unsigned integer, the height of the WOTS+C leaf in the FXMSS tree.
    - `node_index`: a 32-bit unsigned integer, the index of the WOTS+C leaf in the FXMSS tree.
    - `chain_index`: a 32-bit unsigned integer, the index of the chain within the keypair.
  - Output:
    - a 16-byte hash at index `stop`.

  This function is only used in the stateful path, and by both the signer and the verifier.
  """
  assert start <= stop < 2**WOTS_C_CHAIN_BITS

  for j in range(start, stop):
    node = F(pk_seed, WotsCHash(node_height, node_index, chain_index, j), node)
  return node

def sl_wots_c_map_digest(
    pk_seed: Bytes[16],
    message: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
    counter: UInt32,
) -> Optional[Array[UInt16, SL_WOTS_C_CHAIN_COUNT]]:
  """
  The stateless WOTS+C digest map function. Evaluates a grinding `counter` and returns the
  constant-sum index set it yields when the leading `SL_WOTS_C_ZERO_BITS` bits are zero and the
  remaining `SL_WOTS_C_CHAIN_COUNT` digits sum to `SL_WOTS_C_CONSTANT_SUM`, or null otherwise.

  - Inputs:
    - `pk_seed`: a 16-byte public seed.
    - `message`: a 16-byte subtree root digest.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
    - `keypair_index`: a 32-bit unsigned integer, the index of the stateless WOTS+C keypair.
    - `counter`: an unsigned integer below `2**(8 * SL_WOTS_C_COUNTER_SIZE)`.
  - Output:
    - a constant-sum set of `SL_WOTS_C_CHAIN_COUNT` chain indexes in
      `[0, 2**SL_WOTS_C_CHAIN_BITS)`, or null.

  This function is only used in the stateless path, and by both the signer and the verifier.
  """
  hashed = H_grind_sl(pk_seed, SlWotsCGrind(layer, tree_address, keypair_index), message, counter)
  if hashed[0] >> (8 - SL_WOTS_C_ZERO_BITS) != 0:
    return None

  value = from_bytes(hashed)
  indexes = [
    (value >> (SL_WOTS_C_CHAIN_BITS * (SL_WOTS_C_CHAIN_COUNT - 1 - i))) % 2**SL_WOTS_C_CHAIN_BITS
    for i in range(SL_WOTS_C_CHAIN_COUNT)
  ]
  if sum(indexes) == SL_WOTS_C_CONSTANT_SUM:
    return indexes
  return None

def sl_wots_c_grind_to_constant_sum(
    pk_seed: Bytes[16],
    message: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
) -> Result[tuple[UInt32, Array[UInt16, SL_WOTS_C_CHAIN_COUNT]], WotsCGrindExhausted]:
  """
  The stateless WOTS+C grinding function. Grinds counters below `2**(8 * SL_WOTS_C_COUNTER_SIZE)`
  until one maps `message` to a valid zero-prefixed constant-sum index set, returning the lowest
  such counter and its index set.

  - Inputs:
    - `pk_seed`: a 16-byte public seed.
    - `message`: a 16-byte subtree root digest.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
    - `keypair_index`: a 32-bit unsigned integer, the index of the stateless WOTS+C keypair.
  - Outputs:
    - the smallest valid grinding `counter` below `2**(8 * SL_WOTS_C_COUNTER_SIZE)`.
    - the constant-sum set of `SL_WOTS_C_CHAIN_COUNT` chain indexes it yields.
    - or `Err(WotsCGrindExhausted())`, in place of both.

  This function is only used in the stateless path, and only by the signer.
  """
  for counter in range(2**(8 * SL_WOTS_C_COUNTER_SIZE)):
    indexes = sl_wots_c_map_digest(pk_seed, message, layer, tree_address, keypair_index, counter)
    if indexes is not None:
      return (counter, indexes)

  return Err(WotsCGrindExhausted())

def sl_wots_c_pubkey_gen(
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
) -> Bytes[16]:
  """
  The stateless WOTS+C public key generation function. Computes the 16-byte WOTS+C public key of
  the keypair at `keypair_index` in the XMSS tree at `layer` and `tree_address`.

  - Inputs:
    - `sk_seed`: a 16-byte secret.
    - `pk_seed`: a 16-byte public seed.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
    - `keypair_index`: a 32-bit unsigned integer, the index of the stateless WOTS+C keypair.
  - Output:
    - a 16-byte hash representing the stateless WOTS+C public key.

  This function is only used in the stateless path, and only by the signer.
  """
  wots_pk = [b''] * SL_WOTS_C_CHAIN_COUNT
  for i in range(SL_WOTS_C_CHAIN_COUNT):
    sk = PRF(pk_seed, sk_seed, SlWotsCPrf(layer, tree_address, keypair_index, i))
    wots_pk[i] = sl_wots_c_chain_iter(
      sk, 0, 2**SL_WOTS_C_CHAIN_BITS - 1, pk_seed, layer, tree_address, keypair_index, i
    )

  return T_sl(pk_seed, SlWotsCPk(layer, tree_address, keypair_index), concat(wots_pk))

def sl_wots_c_sign(
    message: Bytes[16],
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
) -> Result[Bytes[SL_WOTS_C_SIGNATURE_SIZE], WotsCGrindExhausted]:
  """
  The stateless WOTS+C signing function. Produces a stateless WOTS+C signature on a 16-byte
  `message`, with the keypair at `keypair_index` in the XMSS tree at `layer` and `tree_address`.

  - Inputs:
    - `message`: a 16-byte subtree root digest to sign.
    - `sk_seed`: a 16-byte secret.
    - `pk_seed`: a 16-byte public seed.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
    - `keypair_index`: a 32-bit unsigned integer, the index of the stateless WOTS+C keypair.
  - Output:
    - a `SL_WOTS_C_SIGNATURE_SIZE`-byte signature, or `Err(WotsCGrindExhausted())`.

  This function is only used in the stateless path, and only by the signer.
  """
  # Grind a 3-byte counter whose digest satisfies the leading-zero and constant-sum rules.
  grinded = sl_wots_c_grind_to_constant_sum(pk_seed, message, layer, tree_address, keypair_index)
  if isinstance(grinded, Err):
    return grinded

  counter, indexes = grinded
  signature = [b''] * SL_WOTS_C_CHAIN_COUNT
  for i in range(SL_WOTS_C_CHAIN_COUNT):
    sk = PRF(pk_seed, sk_seed, SlWotsCPrf(layer, tree_address, keypair_index, i))
    signature[i] = sl_wots_c_chain_iter(
      sk, 0, indexes[i], pk_seed, layer, tree_address, keypair_index, i
    )

  # Prepend the 3-byte big-endian grinding counter so recovery can re-derive the chain starting
  # positions from `message` and reject invalid counters before walking the 25 revealed chains.
  return to_bytes(counter, SL_WOTS_C_COUNTER_SIZE) + concat(signature)

def sl_wots_c_pubkey_from_sig(
    signature: Bytes[SL_WOTS_C_SIGNATURE_SIZE],
    message: Bytes[16],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
) -> Optional[Bytes[16]]:
  """
  The stateless WOTS+C verification function. Recovers a stateless WOTS+C public key from a
  `signature` on a 16-byte `message`, or returns null if the counter fails validation.

  - Inputs:
    - `signature`: a `SL_WOTS_C_SIGNATURE_SIZE`-byte signature.
    - `message`: a 16-byte subtree root digest.
    - `pk_seed`: a 16-byte public seed.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
    - `keypair_index`: a 32-bit unsigned integer, the index of the stateless WOTS+C keypair.
  - Output:
    - a 16-byte hash representing the stateless WOTS+C public key, or null.

  This function is only used in the stateless path, and by both the signer and the verifier.
  """
  # Parse the leading 3-byte counter first to reproduce the constant-sum chain starting positions
  # and reject counters that violate the leading-zero or constant-sum constraints.
  counter = from_bytes(signature[0:SL_WOTS_C_COUNTER_SIZE])
  indexes = sl_wots_c_map_digest(pk_seed, message, layer, tree_address, keypair_index, counter)
  if indexes is None:
    return None

  # Walk each revealed 16-byte chain node from its reconstructed starting position to the chain tip.
  wots_pk = [b''] * SL_WOTS_C_CHAIN_COUNT
  for i in range(SL_WOTS_C_CHAIN_COUNT):
    start_offset = SL_WOTS_C_COUNTER_SIZE + i * 16
    wots_pk[i] = sl_wots_c_chain_iter(
      signature[start_offset : start_offset + 16], indexes[i], 2**SL_WOTS_C_CHAIN_BITS - 1,
      pk_seed, layer, tree_address, keypair_index, i
    )

  return T_sl(pk_seed, SlWotsCPk(layer, tree_address, keypair_index), concat(wots_pk))

def wots_c_map_digest(
    pk_seed: Bytes[16],
    message_digest: Bytes[32],
    node_height: UInt8,
    node_index: UInt32,
    counter: UInt16,
) -> Optional[Array[UInt16, WOTS_C_CHAIN_COUNT]]:
  """
  The WOTS+C digest map function. Evaluates a grinding `counter` and returns the constant-sum
  index set it yields, or null if the counter is invalid.

  - Inputs:
    - `pk_seed`: a 16-byte public seed.
    - `message_digest`: a 32-byte intermediate message digest (from `H_msg_sf`).
    - `node_height`: an 8-bit unsigned integer, the height of the WOTS+C leaf in the FXMSS tree.
    - `node_index`: a 32-bit unsigned integer, the index of the WOTS+C leaf in the FXMSS tree.
    - `counter`: a 16-bit unsigned integer.
  - Output:
    - a constant-sum set of hash chain indexes (`WOTS_C_CHAIN_COUNT` `WOTS_C_CHAIN_BITS`-bit
      unsigned integers, each in `[0, 2**WOTS_C_CHAIN_BITS)`), or null.

  This function is only used in the stateful path, and by both the signer and the verifier.
  """
  hashed = H_grind(pk_seed, WotsCGrind(node_height, node_index), message_digest, counter)
  indexes = base_2b(hashed, WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT)
  if sum(indexes) == WOTS_C_CONSTANT_SUM:
    return indexes
  else:
    return None

def wots_c_grind_to_constant_sum(
    pk_seed: Bytes[16], message_digest: Bytes[32], node_height: UInt8, node_index: UInt32
) -> Result[tuple[UInt16, Array[UInt16, WOTS_C_CHAIN_COUNT]], WotsCGrindExhausted]:
  """
  The WOTS+C grinding function. Grinds up to `2**16` counters until one maps `message_digest` to a
  constant-sum index set, returning the lowest such counter and its index set.

  - Inputs:
    - `pk_seed`: a 16-byte public seed.
    - `message_digest`: a 32-byte intermediate message digest (from `H_msg_sf`).
    - `node_height`: an 8-bit unsigned integer, the height of the WOTS+C leaf in the FXMSS tree.
    - `node_index`: a 32-bit unsigned integer, the index of the WOTS+C leaf in the FXMSS tree.
  - Outputs:
    - the smallest valid grinding `counter`: a 16-bit unsigned integer.
    - the constant-sum set of hash chain indexes it yields: `WOTS_C_CHAIN_COUNT`
      `WOTS_C_CHAIN_BITS`-bit unsigned integers, each in `[0, 2**WOTS_C_CHAIN_BITS)`.
    - or `Err(WotsCGrindExhausted())`, in place of both.

  This function is only used in the stateful path, and only by the signer.
  """
  for i in range(2**16):
    indexes = wots_c_map_digest(pk_seed, message_digest, node_height, node_index, i)
    if indexes is not None:
      return (i, indexes)

  return Err(WotsCGrindExhausted()) # practically impossible

def wots_c_pubkey_gen(
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    node_height: UInt8,
    node_index: UInt32,
    tree_shape: UInt8,
    tree_depth: UInt8,
) -> Bytes[16]:
  """
  The WOTS+C public key generation function. Computes the 16-byte WOTS+C public key of the leaf
  at `node_height` and `node_index` in the FXMSS tree.

  - Inputs:
    - `sk_seed`: a 16-byte secret.
    - `pk_seed`: a 16-byte public seed.
    - `node_height`: an 8-bit unsigned integer, the height of the WOTS+C leaf in the FXMSS tree.
    - `node_index`: a 32-bit unsigned integer, the index of the WOTS+C leaf in the FXMSS tree.
    - `tree_shape`: an 8-bit unsigned integer, the FXMSS tree shape.
    - `tree_depth`: an 8-bit unsigned integer, the depth of the FXMSS tree.
  - Output:
    - a 16-byte hash representing the WOTS+C public key.

  This function is only used in the stateful path, and only by the signer.
  """
  wots_pk = [b''] * WOTS_C_CHAIN_COUNT
  for i in range(WOTS_C_CHAIN_COUNT):
    sk = PRF(
      pk_seed, sk_seed,
      WotsCPrf(node_height, node_index, tree_shape, tree_depth, i)
    )
    wots_pk[i] = wots_c_chain_iter(
      sk, 0, 2**WOTS_C_CHAIN_BITS - 1, pk_seed, node_height, node_index, i
    )

  return T_sf(pk_seed, WotsCPk(node_height, node_index), concat(wots_pk))

def wots_c_sign(
    message_digest: Bytes[32],
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    node_height: UInt8,
    node_index: UInt32,
    tree_shape: UInt8,
    tree_depth: UInt8,
) -> Result[Bytes[2 + WOTS_C_CHAINS_SIZE], WotsCGrindExhausted]:
  """
  The WOTS+C signing function. Produces a WOTS+C signature on a 32-byte `message_digest`, with the
  leaf at `node_height` and `node_index` in the FXMSS tree.

  - Inputs:
    - `message_digest`: a 32-byte message digest to sign.
    - `sk_seed`: a 16-byte secret.
    - `pk_seed`: a 16-byte public seed.
    - `node_height`: an 8-bit unsigned integer, the height of the WOTS+C leaf in the FXMSS tree.
    - `node_index`: a 32-bit unsigned integer, the index of the WOTS+C leaf in the FXMSS tree.
    - `tree_shape`: an 8-bit unsigned integer, the FXMSS tree shape.
    - `tree_depth`: an 8-bit unsigned integer, the depth of the FXMSS tree.
  - Output:
    - a `2 + WOTS_C_CHAINS_SIZE`-byte signature, or `Err(WotsCGrindExhausted())`.

  This function is only used in the stateful path, and only by the signer.
  """
  grinded = wots_c_grind_to_constant_sum(pk_seed, message_digest, node_height, node_index)
  if isinstance(grinded, Err):
    return grinded # practically impossible

  counter, indexes = grinded
  signature = [b''] * WOTS_C_CHAIN_COUNT

  for i in range(WOTS_C_CHAIN_COUNT):
    sk = PRF(
      pk_seed, sk_seed,
      WotsCPrf(node_height, node_index, tree_shape, tree_depth, i)
    )
    signature[i] = wots_c_chain_iter(
      sk, 0, indexes[i], pk_seed, node_height, node_index, i
    )
  return to_bytes(counter, 2) + concat(signature)

def wots_c_pubkey_from_sig(
    signature: Bytes[2 + WOTS_C_CHAINS_SIZE],
    message_digest: Bytes[32],
    pk_seed: Bytes[16],
    node_height: UInt8,
    node_index: UInt32,
) -> Optional[Bytes[16]]:
  """
  The WOTS+C verification function. Recovers a WOTS+C public key from a `signature` on a 32-byte
  `message_digest`.

  - Inputs:
    - `signature`: a `2 + WOTS_C_CHAINS_SIZE`-byte signature.
    - `message_digest`: a 32-byte message digest.
    - `pk_seed`: a 16-byte public seed.
    - `node_height`: an 8-bit unsigned integer, the height of the WOTS+C leaf in the FXMSS tree.
    - `node_index`: a 32-bit unsigned integer, the index of the WOTS+C leaf in the FXMSS tree.
  - Output:
    - a 16-byte hash representing the WOTS+C public key, or null.

  This function is only used in the stateful path, and only by the verifier.
  """
  counter = from_bytes(signature[0:2])
  indexes = wots_c_map_digest(pk_seed, message_digest, node_height, node_index, counter)

  # Reject if counter doesn't satisfy the constant-sum requirement.
  if indexes is None:
    return None

  wots_pk = [b''] * WOTS_C_CHAIN_COUNT
  for i in range(WOTS_C_CHAIN_COUNT):
    wots_pk[i] = wots_c_chain_iter(
      signature[2+i*16 : 2+(i+1)*16], indexes[i], 2**WOTS_C_CHAIN_BITS - 1, pk_seed,
      node_height, node_index, i
    )

  return T_sf(pk_seed, WotsCPk(node_height, node_index), concat(wots_pk))


#  XMSS algorithms

def xmss_node(
    sk_seed: Bytes[16],
    node_index: UInt32,
    node_height: UInt32,
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
) -> Bytes[16]:
  """
  The XMSS internal node computation function. Recursively computes the XMSS node at the given
  `node_index` and `node_height`, in the XMSS tree at `layer` and `tree_address`.

  - Inputs:
    - `sk_seed`: a 16-byte secret.
    - `node_index`: a 32-bit unsigned integer, the index (from the left) of the node in the XMSS layer.
    - `node_height`: a 32-bit unsigned integer, the height (from the bottom) of the node in the XMSS layer.
    - `pk_seed`: a 16-byte public seed.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
  - Output:
    - a 16-byte XMSS node hash.

  This function is only used in the stateless path, and only by the signer.
  """
  assert layer < SPHX_LAYER_COUNT
  layer_height = SPHX_LAYER_HEIGHTS[layer]
  assert node_height <= layer_height
  assert node_index < 2**(layer_height - node_height)

  if node_height == 0:
    # Bottom layer: return the WOTS+C pubkey hash.
    return sl_wots_c_pubkey_gen(sk_seed, pk_seed, layer, tree_address, node_index)

  # Recursively derive the left/right child nodes.
  lchild_index = node_index << 1
  child_height = node_height - 1
  lchild = xmss_node(sk_seed, lchild_index, child_height, pk_seed, layer, tree_address)
  rchild = xmss_node(sk_seed, lchild_index + 1, child_height, pk_seed, layer, tree_address)

  # Compute and return the parent node.
  parent = XmssTree(layer, tree_address, node_height, node_index)
  return H(pk_seed, parent, lchild + rchild)

def xmss_sign(
    message: Bytes[16],
    sk_seed: Bytes[16],
    keypair_index: UInt32,
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
) -> Result[
    Bytes[SPHX_XMSS_SIGNATURE_SIZE_MIN:SPHX_XMSS_SIGNATURE_SIZE_MAX],
    WotsCGrindExhausted,
]:
  """
  The XMSS signing function. Produces a deterministic stateless WOTS+C signature at leaf
  `keypair_index` and the Merkle authentication path of that leaf, which together form an XMSS
  signature, in the XMSS tree at `layer` and `tree_address`.

  - Inputs:
    - `message`: a 16-byte message to sign.
    - `sk_seed`: a 16-byte secret.
    - `keypair_index`: a 32-bit unsigned integer, the index of the WOTS+C keypair to sign with.
    - `pk_seed`: a 16-byte public seed.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
  - Output:
    - a `(SL_WOTS_C_SIGNATURE_SIZE + 16 * SPHX_LAYER_HEIGHTS[layer])`-byte signature,
      or `Err(WotsCGrindExhausted())`.

  This function is only used in the stateless path, and only by the signer.
  """
  assert layer < SPHX_LAYER_COUNT
  layer_height = SPHX_LAYER_HEIGHTS[layer]
  assert keypair_index < 2**layer_height

  # Sign the message with stateless WOTS+C.
  sig = sl_wots_c_sign(message, sk_seed, pk_seed, layer, tree_address, keypair_index)
  if isinstance(sig, Err):
    return sig

  # Compute the Merkle authentication path.
  auth_path = [b''] * layer_height
  for j in range(layer_height):
    sibling_index = (keypair_index >> j) ^ 1
    auth_path[j] = xmss_node(sk_seed, sibling_index, j, pk_seed, layer, tree_address)

  return sig + concat(auth_path)

def xmss_pubkey_from_sig(
    keypair_index: UInt32,
    signature: Bytes[SPHX_XMSS_SIGNATURE_SIZE_MIN:SPHX_XMSS_SIGNATURE_SIZE_MAX],
    message: Bytes[16],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
) -> Optional[Bytes[16]]:
  """
  The XMSS verification function. Recovers an XMSS root from a `signature` on a 16-byte `message`
  at leaf `keypair_index`, in the XMSS tree at `layer` and `tree_address`, or returns null if the
  embedded WOTS+C counter fails validation.

  - Inputs:
    - `keypair_index`: a 32-bit unsigned integer, the index of the WOTS+C keypair to sign with.
    - `signature`: a `(SL_WOTS_C_SIGNATURE_SIZE + 16 * SPHX_LAYER_HEIGHTS[layer])`-byte signature.
    - `message`: a 16-byte message.
    - `pk_seed`: a 16-byte public seed.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
  - Output:
    - a 16-byte XMSS root node hash, or null.

  This function is only used in the stateless path, and by both the signer and the verifier.
  """
  assert layer < SPHX_LAYER_COUNT
  layer_height = SPHX_LAYER_HEIGHTS[layer]
  assert keypair_index < 2**layer_height
  assert len(signature) == SL_WOTS_C_SIGNATURE_SIZE + 16 * layer_height

  wots_sig = signature[0 : SL_WOTS_C_SIGNATURE_SIZE]
  xmss_auth = signature[SL_WOTS_C_SIGNATURE_SIZE :]

  node = sl_wots_c_pubkey_from_sig(wots_sig, message, pk_seed, layer, tree_address, keypair_index)
  if node is None:
    return None

  for k in range(layer_height):
    parent = XmssTree(layer, tree_address, k + 1, keypair_index >> (k + 1))
    sibling = xmss_auth[k*16 : (k+1)*16]
    if (keypair_index >> k) % 2 == 1:
      node = H(pk_seed, parent, sibling + node)
    else:
      node = H(pk_seed, parent, node + sibling)

  return node


#  Hypertree algorithms

def hypertree_sign(
    message: Bytes[16],
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    tree_index: UInt64,
    leaf_index: UInt32,
) -> Result[Bytes[HYPERTREE_SIGNATURE_SIZE], WotsCGrindExhausted]:
  """
  The hypertree signing function. Signs a 16-byte `message` through an asymmetric hypertree of
  XMSS trees with per-layer heights `SPHX_LAYER_HEIGHTS`.

  - Inputs:
    - `message`: a 16-byte message to sign.
    - `sk_seed`: a 16-byte secret.
    - `pk_seed`: a 16-byte public seed.
    - `tree_index`: a 64-bit unsigned integer, the index (from the left) of the bottom-layer XMSS tree to sign with.
    - `leaf_index`: a 32-bit unsigned integer, the index (from the left) of the WOTS+C key in the bottom-layer XMSS tree to sign with.
  - Output:
    - a `HYPERTREE_SIGNATURE_SIZE`-byte signature, or `Err(WotsCGrindExhausted())`.

  This function is only used in the stateless path, and only by the signer.
  """
  assert tree_index < 2**SPHX_TREE_INDEX_BITS
  assert leaf_index < 2**SPHX_BOTTOM_XMSS_HEIGHT

  sig = [b''] * SPHX_LAYER_COUNT
  for j in range(SPHX_LAYER_COUNT):
    layer_sig = xmss_sign(message, sk_seed, leaf_index, pk_seed, j, tree_index)
    if isinstance(layer_sig, Err):
      return layer_sig
    root = xmss_pubkey_from_sig(leaf_index, layer_sig, message, pk_seed, j, tree_index)
    assert root is not None
    message = root
    sig[j] = layer_sig
    if j + 1 < SPHX_LAYER_COUNT:
      # Asymmetric layer heights `(9, 9, 9, 9, 8)` narrow the leaf-index slice from 9 bits
      # on layers 1..3 to 8 bits on the top root layer 4, shifting the remaining tree address.
      next_height = SPHX_LAYER_HEIGHTS[j + 1]
      leaf_index = tree_index % (2**next_height)
      tree_index >>= next_height

  return concat(sig)

def hypertree_verify(
    message: Bytes[16],
    signature: Bytes[HYPERTREE_SIGNATURE_SIZE],
    pk_seed: Bytes[16],
    tree_index: UInt64,
    leaf_index: UInt32,
    sl_root: Bytes[16],
) -> bool:
  """
  The hypertree verification function. Recovers the hypertree root from a `signature` and compares
  it against `sl_root`.

  - Inputs:
    - `message`: a 16-byte message.
    - `signature`: a `HYPERTREE_SIGNATURE_SIZE`-byte signature.
    - `pk_seed`: a 16-byte public seed.
    - `tree_index`: a 64-bit unsigned integer, the index (from the left) of the bottom-layer XMSS tree to sign with.
    - `leaf_index`: a 32-bit unsigned integer, the index (from the left) of the WOTS+C key in the bottom-layer XMSS tree to sign with.
    - `sl_root`: the 16-byte root hash of the stateless root tree.
  - Output:
    - a boolean indicating if the signature is valid.

  This function is only used in the stateless path, and only by the verifier.
  """
  assert tree_index < 2**SPHX_TREE_INDEX_BITS
  assert leaf_index < 2**SPHX_BOTTOM_XMSS_HEIGHT

  offset = 0
  for j in range(SPHX_LAYER_COUNT):
    # Each asymmetric layer carries a fixed WOTS+C signature plus `SPHX_LAYER_HEIGHTS[j]`
    # 16-byte auth-path nodes (547 bytes on layers 0..3, 531 bytes on top layer 4).
    layer_sig_size = SL_WOTS_C_SIGNATURE_SIZE + 16 * SPHX_LAYER_HEIGHTS[j]
    layer_sig = signature[offset : offset + layer_sig_size]
    offset += layer_sig_size
    recovered = xmss_pubkey_from_sig(leaf_index, layer_sig, message, pk_seed, j, tree_index)
    if recovered is None:
      return False
    message = recovered
    if j + 1 < SPHX_LAYER_COUNT:
      # Extract the next layer's leaf index using `SPHX_LAYER_HEIGHTS[j + 1]` bits
      # (9 bits for layers 1..3, 8 bits for top layer 4) and shift `tree_index` upward.
      next_height = SPHX_LAYER_HEIGHTS[j + 1]
      leaf_index = tree_index % (2**next_height)
      tree_index >>= next_height

  return message == sl_root


#  FXMSS algorithms

def fxmss_node(
    sk_seed: Bytes[16],
    node_index: UInt32,
    node_height: UInt8,
    pk_seed: Bytes[16],
    tree_shape: UInt8,
    tree_depth: UInt8,
) -> Bytes[16]:
  """
  The FXMSS internal node computation function. Recursively computes the FXMSS node at the given
  `node_index` and `node_height` for a tree of the given shape and depth.

  - Inputs:
    - `sk_seed`: a 16-byte secret.
    - `node_index`: a 32-bit unsigned integer, the index (from the left) of the node in the FXMSS layer.
    - `node_height`: an 8-bit unsigned integer, equal to `FXMSS_HEIGHT` minus the depth of the node.
    - `pk_seed`: a 16-byte public seed.
    - `tree_shape`: an 8-bit unsigned integer, the FXMSS tree shape, either
      `FXMSS_SHAPE_UNBALANCED` or `FXMSS_SHAPE_BALANCED`.
    - `tree_depth`: an 8-bit unsigned integer, the depth of the FXMSS tree.
  - Output:
    - a 16-byte FXMSS node hash.

  This function is only used in the stateful path, and only by the signer.
  """
  assert tree_shape == FXMSS_SHAPE_UNBALANCED or tree_shape == FXMSS_SHAPE_BALANCED
  assert FXMSS_HEIGHT - node_height <= tree_depth
  assert node_index < 2**(FXMSS_HEIGHT - node_height)
  # Balanced leaf indexes must fit in FXMSS_INDEX_BITS bits.
  assert tree_shape != FXMSS_SHAPE_BALANCED or tree_depth <= FXMSS_INDEX_BITS
  # Unbalanced nodes lie on the left spine or are its right children.
  assert tree_shape == FXMSS_SHAPE_BALANCED or node_index == 0 or node_index == 1

  node_depth = FXMSS_HEIGHT - node_height

  # Leaves are at the bottom layer or right children on the unbalanced spine.
  if node_depth == tree_depth or (tree_shape == FXMSS_SHAPE_UNBALANCED and node_index == 1):
    return wots_c_pubkey_gen(
      sk_seed, pk_seed, node_height, node_index, tree_shape, tree_depth
    )

  # Recursively derive the left/right child nodes.
  lchild_index = node_index << 1
  child_height = node_height - 1
  lchild = fxmss_node(
    sk_seed, lchild_index, child_height, pk_seed, tree_shape, tree_depth
  )
  rchild = fxmss_node(
    sk_seed, lchild_index + 1, child_height, pk_seed, tree_shape, tree_depth
  )

  # Compute and return the parent node.
  return H(pk_seed, FxmssTree(node_height, node_index), lchild + rchild)

def fxmss_sign(
    message_digest: Bytes[32],
    sk_seed: Bytes[16],
    leaf_index: UInt32,
    leaf_height: UInt8,
    pk_seed: Bytes[16],
    tree_shape: UInt8,
    tree_depth: UInt8,
) -> Result[Bytes[FXMSS_SIGNATURE_SIZE_MIN:FXMSS_SIGNATURE_SIZE_MAX], WotsCGrindExhausted]:
  """
  The FXMSS signing function. Produces a deterministic WOTS+C signature at the leaf given by
  `leaf_index`/`leaf_height` and the Merkle authentication path of that leaf, which together form
  an FXMSS signature.

  - Inputs:
    - `message_digest`: a 32-byte message digest.
    - `sk_seed`: a 16-byte secret.
    - `leaf_index`: a 32-bit unsigned integer, the index (from the left) of the signing leaf in the FXMSS layer.
    - `leaf_height`: an 8-bit unsigned integer, equal to `FXMSS_HEIGHT` minus the depth of the signing leaf.
    - `pk_seed`: a 16-byte public seed.
    - `tree_shape`: an 8-bit unsigned integer, the FXMSS tree shape, either
      `FXMSS_SHAPE_UNBALANCED` or `FXMSS_SHAPE_BALANCED`.
    - `tree_depth`: an 8-bit unsigned integer, the depth of the FXMSS tree.
  - Output:
    - a `2 + 16 * (WOTS_C_CHAIN_COUNT + FXMSS_HEIGHT - leaf_height)`-byte signature, or `Err(WotsCGrindExhausted())`.

  This function is only used in the stateful path, and only by the signer.
  """
  assert tree_shape == FXMSS_SHAPE_UNBALANCED or tree_shape == FXMSS_SHAPE_BALANCED
  assert FXMSS_HEIGHT - tree_depth <= leaf_height < FXMSS_HEIGHT
  assert leaf_index < 2**(FXMSS_HEIGHT - leaf_height)
  # Balanced leaf indexes must fit in FXMSS_INDEX_BITS bits.
  assert tree_shape != FXMSS_SHAPE_BALANCED or tree_depth <= FXMSS_INDEX_BITS
  # Unbalanced nodes lie on the left spine or are its right children.
  assert tree_shape == FXMSS_SHAPE_BALANCED or leaf_index == 0 or leaf_index == 1
  # Leaves are at the bottom layer or right children on the unbalanced spine.
  assert FXMSS_HEIGHT - leaf_height == tree_depth or (tree_shape == FXMSS_SHAPE_UNBALANCED and leaf_index == 1)

  leaf_depth = FXMSS_HEIGHT - leaf_height

  sig = wots_c_sign(
    message_digest, sk_seed, pk_seed, leaf_height, leaf_index, tree_shape, tree_depth
  )
  if isinstance(sig, Err):
    return sig # practically impossible

  # Compute the Merkle authentication path.
  auth_path = [b''] * leaf_depth
  for level in range(leaf_depth):
    sibling_index = (leaf_index >> level) ^ 1
    sibling_height = leaf_height + level
    auth_path[level] = fxmss_node(
      sk_seed, sibling_index, sibling_height, pk_seed, tree_shape, tree_depth
    )

  return sig + concat(auth_path)

def fxmss_pubkey_from_sig(
    leaf_index: UInt32,
    leaf_height: UInt8,
    signature: Bytes[FXMSS_SIGNATURE_SIZE_MIN:FXMSS_SIGNATURE_SIZE_MAX],
    message_digest: Bytes[32],
    pk_seed: Bytes[16],
) -> Optional[Bytes[16]]:
  """
  The FXMSS verification function. Recovers an FXMSS root from a `signature` on a 32-byte
  `message_digest`. The `leaf_height` and `leaf_index` arguments give the position of the
  WOTS+C leaf in the tree.

  - Inputs:
    - `leaf_index`: a 32-bit unsigned integer, the left-to-right position of the WOTS+C signing leaf.
    - `leaf_height`: an 8-bit unsigned integer, the height of the WOTS+C signing leaf.
    - `signature`: a signature of length proportional to the leaf depth
      `FXMSS_HEIGHT - leaf_height`. Specifically:
      `len(signature) == 2 + 16 * (WOTS_C_CHAIN_COUNT + FXMSS_HEIGHT - leaf_height)`.
    - `message_digest`: a 32-byte message digest.
    - `pk_seed`: a 16-byte public seed.
  - Output:
    - a 16-byte FXMSS root node hash, or null.

  The function is defined for every `leaf_index`. `shrincs_verify` rejects an index which is out
  of range for `leaf_height` before calling it.

  This function is only used in the stateful path, and only by the verifier.
  """
  # The authentication path has one node per level.
  assert len(signature) == 2 + WOTS_C_CHAINS_SIZE + 16 * (FXMSS_HEIGHT - leaf_height)

  wots_sig = signature[0 : 2+WOTS_C_CHAINS_SIZE]
  xmss_auth = signature[2+WOTS_C_CHAINS_SIZE : len(signature)]
  leaf_depth = FXMSS_HEIGHT - leaf_height

  node = wots_c_pubkey_from_sig(
    wots_sig, message_digest, pk_seed, leaf_height, leaf_index
  )
  if node is None:
    return None

  for level in range(leaf_depth):
    ancestor_index = leaf_index >> level
    parent = FxmssTree(leaf_height + level + 1, ancestor_index >> 1)
    sibling = xmss_auth[level*16 : (level+1)*16]

    if ancestor_index % 2 == 0:
      node = H(pk_seed, parent, node + sibling)
    else:
      node = H(pk_seed, parent, sibling + node)

  return node


#  WL-FORS algorithms

def wl_fors_chain_iter(
    node: Bytes[16],
    start: UInt32,
    stop: UInt32,
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
    leaf_index: UInt32,
    chain_index: UInt8,
) -> Bytes[16]:
  """
  The WL-FORS leaf chain iteration function. Iterates a Winternitz leaf chain (either a digit
  chain or the unary checksum chain) from index `start` to `stop`.

  - Inputs:
    - `node`: a 16-byte hash.
    - `start`: a 32-bit unsigned integer, the index of `node` in its leaf chain.
    - `stop`: a 32-bit unsigned integer, the target chain index, at least `start` and at most
      `WL_FORS_CHECKSUM_MAX`.
    - `pk_seed`: a 16-byte public seed.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
    - `keypair_index`: a 32-bit unsigned integer, the index of the WL-FORS keypair.
    - `leaf_index`: a 32-bit unsigned integer, the forest-wide leaf index in
      `[0, WL_FORS_COUNT * 2**WL_FORS_HEIGHT)`.
    - `chain_index`: an 8-bit unsigned integer in `[0, WL_FORS_LEAF_CHAINS)`.
  - Output:
    - a 16-byte hash at index `stop`.

  This function is only used in the stateless path, and by both the signer and the verifier.
  """
  assert chain_index < WL_FORS_LEAF_CHAINS
  assert start <= stop <= WL_FORS_CHAIN_STOPS[chain_index]

  for j in range(start, stop):
    node = F(
      pk_seed,
      WlForsChain(layer, tree_address, keypair_index, leaf_index, chain_index, j),
      node,
    )
  return node

def wl_fors_digest_to_queries(
    message_digest: Bytes[WL_FORS_DIGEST_SIZE],
) -> list[tuple[UInt32, Array[UInt16, WL_FORS_LEAF_CHAINS]]]:
  """
  Parses a `WL_FORS_DIGEST_SIZE`-byte digest into `WL_FORS_COUNT` per-tree queries, each
  consisting of a forest-wide leaf index `i * 2**WL_FORS_HEIGHT + leaf_offset` and the
  `WL_FORS_LEAF_CHAINS` chain positions (`WL_FORS_DIGITS` digits in `[0, 2**WL_FORS_CHAIN_BITS)`
  followed by the unary checksum position `WL_FORS_CHECKSUM_MAX - sum(digits)`).

  - Inputs:
    - `message_digest`: a `WL_FORS_DIGEST_SIZE`-byte message digest.
  - Output:
    - a list of `WL_FORS_COUNT` `(tree_index, chain_steps)` pairs.

  This function is only used in the stateless path, and by both the signer and the verifier.
  """
  chunks = base_2b(message_digest, WL_FORS_TREE_BITS, WL_FORS_COUNT)
  digit_bits = WL_FORS_DIGITS * WL_FORS_CHAIN_BITS
  digit_radix = 2**WL_FORS_CHAIN_BITS
  queries: list[tuple[UInt32, Array[UInt16, WL_FORS_LEAF_CHAINS]]] = []
  for i, chunk in enumerate(chunks):
    leaf_offset = chunk >> digit_bits
    tree_index = i * 2**WL_FORS_HEIGHT + leaf_offset
    digits = [
      (chunk >> (WL_FORS_CHAIN_BITS * (WL_FORS_DIGITS - 1 - d))) % digit_radix
      for d in range(WL_FORS_DIGITS)
    ]
    checksum_step = WL_FORS_CHECKSUM_MAX - sum(digits)
    queries.append((tree_index, digits + [checksum_step]))
  return queries

def wl_fors_sk_gen(
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
    leaf_index: UInt32,
    chain_index: UInt8,
) -> Bytes[16]:
  """
  The WL-FORS secret chain-start generation function. Generates the secret 16-byte starting node
  of chain `chain_index` in the leaf at forest-wide index `leaf_index`, for the WL-FORS keypair
  at `keypair_index` in the XMSS tree at `layer` and `tree_address`.

  - Inputs:
    - `sk_seed`: a 16-byte secret.
    - `pk_seed`: a 16-byte public seed.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
    - `keypair_index`: a 32-bit unsigned integer, the index of the WL-FORS keypair.
    - `leaf_index`: a 32-bit unsigned integer, a forest-wide leaf index in
      `[0, WL_FORS_COUNT * 2**WL_FORS_HEIGHT)`.
    - `chain_index`: an 8-bit unsigned integer in `[0, WL_FORS_LEAF_CHAINS)`.
  - Output:
    - a 16-byte secret chain starting value.

  This function is only used in the stateless path, and only by the signer.
  """
  return PRF(pk_seed, sk_seed, WlForsPrf(layer, tree_address, keypair_index, leaf_index, chain_index))

def wl_fors_leaf_gen(
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
    leaf_index: UInt32,
) -> Bytes[16]:
  """
  Computes the 16-byte WL-FORS leaf hash at forest-wide `leaf_index` by iterating all
  `WL_FORS_DIGITS` digit chains to `2**WL_FORS_CHAIN_BITS - 1` and the unary checksum chain to
  `WL_FORS_CHECKSUM_MAX`, then compressing the tips with `T_wlfors_leaf`.

  - Inputs:
    - `sk_seed`: a 16-byte secret.
    - `pk_seed`: a 16-byte public seed.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
    - `keypair_index`: a 32-bit unsigned integer, the index of the WL-FORS keypair.
    - `leaf_index`: a 32-bit unsigned integer, a forest-wide leaf index.
  - Output:
    - a 16-byte WL-FORS leaf hash.

  This function is only used in the stateless path, and only by the signer.
  """
  tips = [b''] * WL_FORS_LEAF_CHAINS
  for c in range(WL_FORS_LEAF_CHAINS):
    sk = wl_fors_sk_gen(sk_seed, pk_seed, layer, tree_address, keypair_index, leaf_index, c)
    tips[c] = wl_fors_chain_iter(
      sk, 0, WL_FORS_CHAIN_STOPS[c], pk_seed, layer, tree_address, keypair_index, leaf_index, c
    )
  return T_wlfors_leaf(
    pk_seed, WlForsLeaf(layer, tree_address, keypair_index, leaf_index), concat(tips)
  )

def wl_fors_node(
    sk_seed: Bytes[16],
    node_index: UInt32,
    node_height: UInt32,
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
) -> Bytes[16]:
  """
  The WL-FORS internal node computation function. Recursively computes the WL-FORS node at the
  forest-wide `node_index` and `node_height`, for the WL-FORS keypair at `keypair_index` in the
  XMSS tree at `layer` and `tree_address`.

  - Inputs:
    - `sk_seed`: a 16-byte secret.
    - `node_index`: a 32-bit unsigned integer, a forest-wide node index in
      `[0, WL_FORS_COUNT * 2**(WL_FORS_HEIGHT - node_height))`.
    - `node_height`: a 32-bit unsigned integer, a node height in `[0, WL_FORS_HEIGHT]`.
    - `pk_seed`: a 16-byte public seed.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
    - `keypair_index`: a 32-bit unsigned integer, the index of the WL-FORS keypair.
  - Output:
    - a 16-byte WL-FORS node hash.

  This function is only used in the stateless path, and only by the signer.
  """
  assert node_height <= WL_FORS_HEIGHT
  assert node_index < WL_FORS_COUNT * 2**(WL_FORS_HEIGHT - node_height)

  if node_height == 0:
    return wl_fors_leaf_gen(sk_seed, pk_seed, layer, tree_address, keypair_index, node_index)

  lchild_index = node_index << 1
  child_height = node_height - 1
  lchild = wl_fors_node(
    sk_seed, lchild_index, child_height, pk_seed, layer, tree_address, keypair_index
  )
  rchild = wl_fors_node(
    sk_seed, lchild_index + 1, child_height, pk_seed, layer, tree_address, keypair_index
  )

  parent = WlForsTree(layer, tree_address, keypair_index, node_height, node_index)
  return H(pk_seed, parent, lchild + rchild)

def wl_fors_sign(
    message_digest: Bytes[WL_FORS_DIGEST_SIZE],
    sk_seed: Bytes[16],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
) -> Bytes[WL_FORS_SIGNATURE_SIZE]:
  """
  The WL-FORS signing function. Produces a WL-FORS signature on a `message_digest`, for the
  WL-FORS keypair at `keypair_index` in the XMSS tree at `layer` and `tree_address`.

  - Inputs:
    - `message_digest`: a `WL_FORS_DIGEST_SIZE`-byte message digest.
    - `sk_seed`: a 16-byte secret.
    - `pk_seed`: a 16-byte public seed.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
    - `keypair_index`: a 32-bit unsigned integer, the index of the WL-FORS keypair.
  - Output:
    - a `WL_FORS_SIGNATURE_SIZE`-byte signature.

  This function is only used in the stateless path, and only by the signer.
  """
  # Each of the `WL_FORS_COUNT` tree signatures serializes the `WL_FORS_LEAF_CHAINS` revealed
  # chain values (two digit chains followed by the unary checksum chain) before the
  # `WL_FORS_HEIGHT` Merkle authentication siblings ordered from leaf level to tree root.
  sig = [b''] * WL_FORS_COUNT
  queries = wl_fors_digest_to_queries(message_digest)
  for i, (tree_index, chain_steps) in enumerate(queries):
    revealed = [b''] * WL_FORS_LEAF_CHAINS
    for c, step in enumerate(chain_steps):
      sk = wl_fors_sk_gen(sk_seed, pk_seed, layer, tree_address, keypair_index, tree_index, c)
      revealed[c] = wl_fors_chain_iter(
        sk, 0, step, pk_seed, layer, tree_address, keypair_index, tree_index, c
      )

    # Flip bit `j` of the forest-wide `tree_index` to address the sibling subtree at height `j`.
    auth_path = [b''] * WL_FORS_HEIGHT
    for j in range(WL_FORS_HEIGHT):
      sibling_index = (tree_index >> j) ^ 1
      auth_path[j] = wl_fors_node(
        sk_seed, sibling_index, j, pk_seed, layer, tree_address, keypair_index
      )
    sig[i] = concat(revealed) + concat(auth_path)
  return concat(sig)

def wl_fors_pubkey_from_sig(
    signature: Bytes[WL_FORS_SIGNATURE_SIZE],
    message_digest: Bytes[WL_FORS_DIGEST_SIZE],
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
    keypair_index: UInt32,
) -> Bytes[16]:
  """
  The WL-FORS verification function. Recovers a WL-FORS public key from a `signature` on a
  `message_digest`, for the WL-FORS keypair at `keypair_index` in the XMSS tree at `layer` and
  `tree_address`.

  - Inputs:
    - `signature`: a `WL_FORS_SIGNATURE_SIZE`-byte signature.
    - `message_digest`: a `WL_FORS_DIGEST_SIZE`-byte message digest.
    - `pk_seed`: a 16-byte public seed.
    - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
    - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
    - `keypair_index`: a 32-bit unsigned integer, the index of the WL-FORS keypair.
  - Output:
    - a 16-byte hash representing the WL-FORS public key.

  This function is only used in the stateless path, and by both the signer and the verifier.
  """
  queries = wl_fors_digest_to_queries(message_digest)
  tree_sig_size = WL_FORS_SIGNATURE_SIZE // WL_FORS_COUNT

  roots = [b''] * WL_FORS_COUNT
  for i, (tree_index, chain_steps) in enumerate(queries):
    signature_offset = i * tree_sig_size

    # Advance the `WL_FORS_LEAF_CHAINS` revealed values (digit chains then checksum chain) to
    # their chain tips so `T_wlfors_leaf` reproduces the queried leaf commitment.
    tips = [b''] * WL_FORS_LEAF_CHAINS
    for c, step in enumerate(chain_steps):
      chain_offset = signature_offset + c * 16
      tips[c] = wl_fors_chain_iter(
        signature[chain_offset : chain_offset + 16], step, WL_FORS_CHAIN_STOPS[c],
        pk_seed, layer, tree_address, keypair_index, tree_index, c
      )

    node = T_wlfors_leaf(
      pk_seed, WlForsLeaf(layer, tree_address, keypair_index, tree_index), concat(tips)
    )
    # Walk the `WL_FORS_HEIGHT` authentication siblings that immediately follow the chain values.
    # Because `tree_index = i * 2**WL_FORS_HEIGHT + leaf_idx` shifts `i` above bit `WL_FORS_HEIGHT`,
    # bit `j` of `tree_index` equals bit `j` of `leaf_idx` and determines left/right child order.
    for j in range(WL_FORS_HEIGHT):
      parent = WlForsTree(
        layer, tree_address, keypair_index, j + 1, tree_index >> (j + 1)
      )
      sibling_offset = signature_offset + 16 * (WL_FORS_LEAF_CHAINS + j)
      sibling = signature[sibling_offset : sibling_offset + 16]

      if (tree_index >> j) % 2 == 1:
        node = H(pk_seed, parent, sibling + node)
      else:
        node = H(pk_seed, parent, node + sibling)
    roots[i] = node

  return T_k(pk_seed, WlForsRoots(layer, tree_address, keypair_index), concat(roots))


#  Stateless SHRINCS (WL-FORS + WOTS+C Hypertree) algorithms

def slh_dsa_digest_message(
    R: Bytes[16], pk_seed: Bytes[16], sl_root: Bytes[16], message: Bytes[:2**61 - 1 - 48]
) -> tuple[Bytes[WL_FORS_DIGEST_SIZE], UInt64, UInt32]:
  """
  The stateless message hashing function. Derives the WL-FORS message digest, bottom-layer XMSS
  tree index, and WL-FORS keypair index from `message` under `H_msg_sl`.

  - Inputs:
    - `R`: a 16-byte randomizer.
    - `pk_seed`: a 16-byte public seed.
    - `sl_root`: the 16-byte root hash of the stateless root tree.
    - `message`: a message of at most `2**61 - 1 - 48` bytes.
  - Outputs:
    - a `WL_FORS_DIGEST_SIZE`-byte message digest, ready for use by WL-FORS.
    - a 64-bit unsigned integer, a pseudorandomly selected index of a bottom-layer XMSS tree,
      in `[0, 2**SPHX_TREE_INDEX_BITS)`.
    - a 32-bit unsigned integer, a pseudorandomly selected index of a WL-FORS key within an XMSS
      tree, in `[0, 2**SPHX_BOTTOM_XMSS_HEIGHT)`.

  This function is only used in the stateless path, and by both the signer and the verifier.
  """
  digest = H_msg_sl(R, pk_seed, sl_root, message)

  wl_fors_digest = digest[:WL_FORS_DIGEST_SIZE]

  tree_index_digest = digest[
    WL_FORS_DIGEST_SIZE : WL_FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE
  ]

  leaf_index_digest = digest[
    WL_FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE : SPHX_DIGEST_PREFIX_SIZE
  ]

  tree_index = from_bytes(tree_index_digest) % (2**SPHX_TREE_INDEX_BITS)
  leaf_index = from_bytes(leaf_index_digest) % (2**SPHX_BOTTOM_XMSS_HEIGHT)
  return (wl_fors_digest, tree_index, leaf_index)


def slh_dsa_sign(
    message: Bytes[:2**61 - 1 - 64 - 16 - 2 - 255],
    ctx: Bytes[:255],
    sk_seed: Bytes[16],
    sk_prf: Bytes[16],
    pk_seed: Bytes[16],
    sl_root: Bytes[16],
    opt_rand: Optional[Bytes[16]],
) -> Result[Bytes[SPHX_SIGNATURE_SIZE], WotsCGrindExhausted]:
  """
  The stateless signing function. Signs `message` with `sk_seed`, prepending the context `ctx`;
  uses `pk_seed` as the public seed, derives the randomizer from `sk_prf`/`opt_rand`, and binds the
  signature to `sl_root`. Verifiers must use `slh_dsa_verify` with the same `ctx`.

  When `opt_rand` is `None`, the algorithm uses `pk_seed` in its place, resulting in the
  _deterministic variant_.

  The resulting signature is composed of (1) a randomizer, (2) a WL-FORS signature, and (3) an
  asymmetric WOTS+C hypertree signature, all concatenated together.

  - Inputs:
    - `message`: a message of at most `2**61 - 1 - 64 - 16 - 2 - 255` bytes.
    - `ctx`: a context of at most 255 bytes.
    - `sk_seed`: a 16-byte secret.
    - `sk_prf`: a 16-byte secret.
    - `pk_seed`: a 16-byte public seed.
    - `sl_root`: the 16-byte root hash of the stateless root tree.
    - `opt_rand`: 16 bytes of additional randomness, or `None` for deterministic signing.
  - Output:
    - a `SPHX_SIGNATURE_SIZE`-byte signature, or `Err(WotsCGrindExhausted())`.

  This function is only used in the stateless path, and only by the signer.
  """
  contextualized_msg = to_bytes(0, 1) + to_bytes(len(ctx), 1) + ctx + message

  if opt_rand is None:
    opt_rand = pk_seed # deterministic mode

  R = PRF_msg_sl(sk_prf, opt_rand, contextualized_msg)
  wl_fors_digest, tree_index, leaf_index = slh_dsa_digest_message(
    R, pk_seed, sl_root, contextualized_msg
  )

  wl_fors_signature = wl_fors_sign(wl_fors_digest, sk_seed, pk_seed, 0, tree_index, leaf_index)
  wl_fors_pubkey = wl_fors_pubkey_from_sig(
    wl_fors_signature, wl_fors_digest, pk_seed, 0, tree_index, leaf_index
  )
  hypertree_signature = hypertree_sign(wl_fors_pubkey, sk_seed, pk_seed, tree_index, leaf_index)
  if isinstance(hypertree_signature, Err):
    return hypertree_signature

  return R + wl_fors_signature + hypertree_signature

def slh_dsa_verify(
    message: Bytes[:2**61 - 1 - 48 - 2 - 255],
    signature: bytes,
    ctx: Bytes[:255],
    pk_seed: Bytes[16],
    sl_root: Bytes[16],
) -> bool:
  """
  The stateless verification function. Recovers the root-tree root from a `signature` on `message`
  (with context `ctx`) and checks it against `sl_root`. Signatures must be produced via
  `slh_dsa_sign` with the same `ctx`.

  - Inputs:
    - `message`: a message of at most `2**61 - 1 - 48 - 2 - 255` bytes.
    - `signature`: a candidate signature, of any length. Any length other than
      `SPHX_SIGNATURE_SIZE` is not a signature, and is rejected.
    - `ctx`: a context of at most 255 bytes.
    - `pk_seed`: a 16-byte public seed.
    - `sl_root`: the 16-byte root hash of the stateless root tree.
  - Output:
    - a boolean indicating if the signature is valid.

  This function is only used in the stateless path, and only by the verifier.
  """
  if len(signature) != SPHX_SIGNATURE_SIZE:
    return False

  contextualized_msg = to_bytes(0, 1) + to_bytes(len(ctx), 1) + ctx + message

  R = signature[0:16]
  wl_fors_signature = signature[16 : 16 + WL_FORS_SIGNATURE_SIZE]
  hypertree_signature = signature[16 + WL_FORS_SIGNATURE_SIZE : SPHX_SIGNATURE_SIZE]

  wl_fors_digest, tree_index, leaf_index = slh_dsa_digest_message(
    R, pk_seed, sl_root, contextualized_msg
  )

  wl_fors_pubkey = wl_fors_pubkey_from_sig(
    wl_fors_signature, wl_fors_digest, pk_seed, 0, tree_index, leaf_index
  )
  return hypertree_verify(wl_fors_pubkey, hypertree_signature, pk_seed, tree_index, leaf_index, sl_root)


#  SHRINCS algorithms

def shrincs_keygen(
    seed: Bytes[48], sf_structure: Bytes[2]
) -> Result[tuple[Bytes[82], Bytes[48]], InvalidFxmssStructure]:
  """
  The SHRINCS key generation function. Computes the secret and public keys from a 48-byte `seed`
  and the stateful tree `sf_structure`.

  - Inputs:
    - `seed`: a 48-byte cryptographically random seed.[^seed]
    - `sf_structure`: a 2-byte FXMSS structure, with a shape byte followed by a depth byte.
      See [Tree Shapes](#tree-shapes) for the supported shapes and depths.
  - Output:
    - a pair consisting of an 82-byte SHRINCS secret key and a 48-byte SHRINCS public key,
      or `Err(InvalidFxmssStructure())`.

  This function returns `Err(InvalidFxmssStructure())` for an unknown FXMSS shape, a depth of zero,
  a depth above `FXMSS_HEIGHT`, or a balanced FXMSS tree depth above `BXMSS_MAX_DEPTH`.

  > [!WARNING]
  > The `sf_structure` argument, consisting of a shape byte followed by a depth byte `d`, must come
  > from a trusted source or else be validated. If an adversary can control it, they may cause
  > key-generation to fail, or hang consuming compute resources. Computing the root of a balanced tree
  > of depth `d` requires `2**d` WOTS+C public-key generations, so implementations should reject a
  > depth they cannot afford to compute.
  """
  tree_shape, tree_depth = sf_structure
  if tree_shape != FXMSS_SHAPE_UNBALANCED and tree_shape != FXMSS_SHAPE_BALANCED:
    return Err(InvalidFxmssStructure())
  if tree_depth == 0 or tree_depth > FXMSS_HEIGHT:
    return Err(InvalidFxmssStructure())
  if tree_shape == FXMSS_SHAPE_BALANCED and tree_depth > BXMSS_MAX_DEPTH:
    return Err(InvalidFxmssStructure())

  sk_seed = seed[0:16]
  sk_prf  = seed[16:32]
  pk_seed = seed[32:48]

  sl_root = xmss_node(sk_seed, 0, SPHX_TOP_XMSS_HEIGHT, pk_seed, SPHX_LAYER_COUNT - 1, 0)
  sf_root = fxmss_node(sk_seed, 0, FXMSS_HEIGHT, pk_seed, tree_shape, tree_depth)

  shrincs_seckey = sk_seed + sk_prf + pk_seed + sl_root + sf_structure + sf_root
  shrincs_pubkey = pk_seed + sl_root + sf_root
  return (shrincs_seckey, shrincs_pubkey)

def shrincs_pubkey_from_seckey(shrincs_seckey: Bytes[82]) -> Bytes[48]:
  """
  Extracts the public key from a serialized SHRINCS secret key by concatenating the stored
  `pk_seed`, `sl_root`, and `sf_root` fields in that order.

  - Inputs:
    - `shrincs_seckey`: an 82-byte serialized SHRINCS secret key.
  - Output:
    - the corresponding 48-byte SHRINCS public key.
  """
  return shrincs_seckey[32:64] + shrincs_seckey[66:82]

def shrincs_sf_leaf_select(
    sf_structure: Bytes[2], state_ctr: Optional[UInt64]
) -> Optional[tuple[UInt32, UInt8]]:
  """
  The SHRINCS stateful-path leaf-selection function. Computes the position `(index, height)` of the
  next WOTS+C leaf for the given `sf_structure` and `state_ctr`.

  - Inputs:
    - `sf_structure`: a valid 2-byte FXMSS structure, with a supported shape and depth.
    - `state_ctr`: a 64-bit unsigned integer, the number of stateful signatures the keypair has
      previously issued, or `None`.
  - Outputs:
    - a 32-bit unsigned integer, the left-to-right index of the next WOTS+C leaf in the FXMSS tree.
    - an 8-bit unsigned integer, equal to `FXMSS_HEIGHT` minus the depth of the next WOTS+C leaf.

  Returns `None` if `state_ctr` is `None`, or if it is at least the number of WOTS+C leaves in the
  FXMSS tree (as defined by its structure). A depth-zero tree has no usable leaf; both
  `shrincs_keygen` and `shrincs_sign` reject a depth-zero structure outright.

  This function is only used in the stateful path, and only by the signer.
  """
  tree_shape, tree_depth = sf_structure

  assert tree_shape == FXMSS_SHAPE_UNBALANCED or tree_shape == FXMSS_SHAPE_BALANCED
  assert tree_shape != FXMSS_SHAPE_BALANCED or tree_depth <= BXMSS_MAX_DEPTH
  assert 0 < tree_depth <= FXMSS_HEIGHT

  if state_ctr is None:
    return None

  if tree_shape == FXMSS_SHAPE_UNBALANCED:
    if state_ctr == tree_depth:
      return (0, FXMSS_HEIGHT - tree_depth)
    elif state_ctr < tree_depth:
      return (1, FXMSS_HEIGHT - 1 - state_ctr)
  elif tree_shape == FXMSS_SHAPE_BALANCED:
    if state_ctr < 2**tree_depth:
      return (state_ctr, FXMSS_HEIGHT - tree_depth)

  # The counter is out of range for this tree.
  return None

def shrincs_sign(
    message: Bytes[:2**61 - 384],
    ctx: bytes,
    shrincs_seckey: Bytes[82],
    state_ctr: Optional[UInt64],
    opt_rand: Optional[Bytes[16]],
) -> Result[
    Union[Bytes[SHRINCS_SL_SIGNATURE_SIZE],
          Bytes[SHRINCS_SF_SIGNATURE_SIZE_MIN:SHRINCS_SF_SIGNATURE_SIZE_MAX]],
    Union[ContextTooLong, InvalidFxmssStructure, WotsCGrindExhausted],
]:
  """
  The SHRINCS signing function. Signs `message` and `ctx` with the serialized secret key
  `shrincs_seckey` on the stateful FXMSS path when `state_ctr` selects a usable leaf, or on the
  stateless SLH-DSA path otherwise.
  Verifiers must use `shrincs_verify` with the same `ctx`.

  - Inputs:
    - `message`: a message of at most `2**61 - 384` bytes.
    - `ctx`: a candidate context. Any length over 255 bytes is not a valid context, and returns
      `Err(ContextTooLong())`.
    - `shrincs_seckey`: an 82-byte SHRINCS secret key.
    - `state_ctr`: a 64-bit unsigned integer, the number of stateful signatures the keypair has
      previously issued, or `None` to sign statelessly.
    - `opt_rand`: 16 bytes of additional randomness, or `None` for deterministic SLH-DSA signing.
      The stateful path ignores this argument.
  - Output:
    - a `SHRINCS_SL_SIGNATURE_SIZE`-byte stateless signature, or a stateful signature of at least
      `SHRINCS_SF_SIGNATURE_SIZE_MIN` bytes and at most `SHRINCS_SF_SIGNATURE_SIZE_MAX` bytes,
      or `Err(ContextTooLong())` or `Err(InvalidFxmssStructure())` or `Err(WotsCGrindExhausted())`.

  This function is used only by the signer.

  > [!WARNING]
  > The two-byte FXMSS tree structure encoded in `shrincs_seckey`, consisting of a shape byte followed
  > by a depth byte `d`, must come from a trusted source or else be validated. If an adversary can
  > control it, they may cause signing to fail, or hang consuming compute resources. Computing the
  > authentication path for a balanced tree of depth `d` from scratch requires `(2**d) - 1` WOTS+C
  > public-key generations, so implementations should reject a depth they cannot afford to compute.

  > [!CAUTION]
  > Using the same key to sign different `(message, ctx)` pairs with the same `state_ctr` is
  > a security vulnerability. The caller must follow [On Managing State](#on-managing-state).
  > If incrementing the last usable counter would exceed the signer's supported counter range,
  > the caller must durably record exhaustion before signing with that counter and pass `None`
  > on subsequent calls.
  """
  if len(ctx) > 255:
    return Err(ContextTooLong())

  sk_seed      = shrincs_seckey[0:16]
  sk_prf       = shrincs_seckey[16:32]
  pk_seed      = shrincs_seckey[32:48]
  sl_root      = shrincs_seckey[48:64]
  sf_structure = shrincs_seckey[64:66]
  sf_root      = shrincs_seckey[66:82]

  tree_shape, tree_depth = sf_structure
  if tree_shape != FXMSS_SHAPE_UNBALANCED and tree_shape != FXMSS_SHAPE_BALANCED:
    return Err(InvalidFxmssStructure())
  if tree_depth == 0 or tree_depth > FXMSS_HEIGHT:
    return Err(InvalidFxmssStructure())
  if tree_shape == FXMSS_SHAPE_BALANCED and tree_depth > BXMSS_MAX_DEPTH:
    return Err(InvalidFxmssStructure())

  leaf_position = shrincs_sf_leaf_select(sf_structure, state_ctr)

  # Stateless signing path.
  if leaf_position is None:
    # Bind the stateless signature to the stateful keypair.
    sl_signature = slh_dsa_sign(sf_root + message, ctx, sk_seed, sk_prf, pk_seed, sl_root, opt_rand)
    if isinstance(sl_signature, Err):
      return sl_signature
    return to_bytes(FXMSS_HEIGHT, 1) + sl_signature

  # Stateful signing path.
  leaf_index, leaf_height = leaf_position

  # Bind the stateful signature to the stateless keypair and context in the
  # same manner as the stateless component.
  bound_message = to_bytes(0, 1) + to_bytes(len(ctx), 1) + ctx + sl_root + message

  R = PRF_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, bound_message)

  # Bind the stateful signature to the stateless keypair.
  message_digest = H_msg_sf(
    R, pk_seed, sf_root, leaf_height, leaf_index, bound_message
  )
  fxmss_signature = fxmss_sign(
    message_digest, sk_seed, leaf_index, leaf_height, pk_seed, tree_shape, tree_depth
  )
  if isinstance(fxmss_signature, Err):
    return fxmss_signature # practically impossible

  leaf_depth = FXMSS_HEIGHT - leaf_height
  # Encode the leaf index using the byte width of 2**min(leaf_depth, FXMSS_INDEX_BITS) - 1.
  leaf_index_bytes = to_bytes(leaf_index, ceildiv(min(leaf_depth, FXMSS_INDEX_BITS), 8))

  return to_bytes(leaf_height, 1) + R + leaf_index_bytes + fxmss_signature

def shrincs_verify(
    message: Bytes[:2**61 - 384], signature: bytes, ctx: bytes, shrincs_pubkey: bytes
) -> bool:
  """
  The SHRINCS verification function. Returns true iff `signature` is a valid stateful or stateless
  SHRINCS signature on `message` under `shrincs_pubkey` and the same `ctx` used for signing.

  The first byte of `signature` is called the _indicator byte_ and it tells the verifier which signing
  component to use: Byte `b == FXMSS_HEIGHT` indicates a stateless signature, any other byte `b < FXMSS_HEIGHT`
  indicates a stateful signature using a WOTS+C leaf at height `b` (i.e. depth `FXMSS_HEIGHT - b`).

  The verifier recomputes `sl_root` on the stateless path and `sf_root` on the stateful path,
  and compares the result against the public key.

  This implementation validates the length of the entire signature against the indicator byte, but one
  could also stream the signature byte-by-byte during verification, allowing for signature validation
  in memory-constrained environments.

  - Inputs:
    - `message`: a message of at most `2**61 - 384` bytes.
    - `signature`: a candidate signature, of any length. The stateless path accepts exactly
      `SHRINCS_SL_SIGNATURE_SIZE` bytes. Stateful signature lengths range from
      `SHRINCS_SF_SIGNATURE_SIZE_MIN` to `SHRINCS_SF_SIGNATURE_SIZE_MAX`, and the indicator byte
      determines the exact accepted length. Every other length is rejected.
    - `ctx`: a candidate context. Any length over 255 bytes is not a valid context, and is
      rejected.
    - `shrincs_pubkey`: a candidate SHRINCS public key. Any length other than 48 bytes is not a
      valid public key, and is rejected.
  - Output:
    - a boolean indicating if the signature is valid.

  This function is used only by the verifier.
  """
  if len(ctx) > 255:
    return False

  if len(shrincs_pubkey) != 48:
    return False

  pk_seed = shrincs_pubkey[0:16]
  sl_root = shrincs_pubkey[16:32]
  sf_root = shrincs_pubkey[32:48]

  if len(signature) == 0:
    return False

  indicator = signature[0]

  # Stateless verification path.
  if indicator == FXMSS_HEIGHT:
    # Stateless signatures must be bound to the stateful keypair.
    return slh_dsa_verify(sf_root + message, signature[1:], ctx, pk_seed, sl_root)

  # Stateful verification path. The size bounds are the FXMSS bounds plus a variable-size header.
  elif 0 <= indicator < FXMSS_HEIGHT:
    # Signature must have correct length.
    if not SHRINCS_SF_SIGNATURE_SIZE_MIN <= len(signature) <= SHRINCS_SF_SIGNATURE_SIZE_MAX:
      return False

    R = signature[1:17]
    leaf_height = indicator
    leaf_depth = FXMSS_HEIGHT - leaf_height
    leaf_index_size = ceildiv(min(leaf_depth, FXMSS_INDEX_BITS), 8)
    leaf_index = from_bytes(signature[17 : 17+leaf_index_size])

    # At the index width or deeper, every encoded index fits and the bound would overflow.
    if leaf_depth < FXMSS_INDEX_BITS and leaf_index >= 2**leaf_depth:
      return False

    fxmss_signature = signature[17+leaf_index_size:]

    # The FXMSS part must be a WOTS+C signature plus leaf_depth merkle nodes.
    if len(fxmss_signature) != 2 + WOTS_C_CHAINS_SIZE + leaf_depth * 16:
      return False

    # Stateful signatures must be bound to the stateless keypair and context
    # in the same manner as the stateless component.
    bound_message = to_bytes(0, 1) + to_bytes(len(ctx), 1) + ctx + sl_root + message

    message_digest = H_msg_sf(
      R, pk_seed, sf_root, leaf_height, leaf_index, bound_message
    )
    root = fxmss_pubkey_from_sig(leaf_index, leaf_height, fxmss_signature, message_digest, pk_seed)
    if root is None:
      return False

    return root == sf_root

  # Reject indicators above FXMSS_HEIGHT (233..255).
  else:
    return False
