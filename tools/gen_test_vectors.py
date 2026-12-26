from typing import Optional
from impl import shrincs
from binascii import hexlify, unhexlify
import csv
import os
from os import path

def write_file_fingerprint(fpath: str):
  """
  Write the SHA256 hash of a file to `fpath + '.fp'`.
  Warning: reads the entire file into memory.
  """
  with open(fpath, 'rb') as fh:
    fingerprint = shrincs.sha256(fh.read())
  with open(fpath + '.fp', 'wb') as fh:
    fh.write(hexlify(fingerprint) + b'\n')


class KeygenVectorInput:
  """The inputs to deterministically generate a keygen test vector."""
  def __init__(self, seed: bytes, balanced: bool, depth: int):
    self.seed = seed
    self.balanced = balanced
    self.depth = depth

KEYGEN_TEST_VEC_INPUTS = [
  KeygenVectorInput(seed=b"bxmss-5", balanced=True, depth=5),
  KeygenVectorInput(seed=b"bxmss-8", balanced=True, depth=8),
  KeygenVectorInput(seed=b"uxmss-5", balanced=False, depth=5),
  KeygenVectorInput(seed=b"uxmss-6", balanced=False, depth=6),
  KeygenVectorInput(seed=b"uxmss-8", balanced=False, depth=8),
  KeygenVectorInput(seed=b"uxmss-255", balanced=False, depth=shrincs.FXMSS_HEIGHT),
]

def generate_keygen_vectors() -> None:
  rows = []
  for inp in KEYGEN_TEST_VEC_INPUTS:
    structure = bytes([shrincs.FXMSS_SHAPE_BALANCED, inp.depth]) if inp.balanced else \
                bytes([shrincs.FXMSS_SHAPE_UNBALANCED, inp.depth])
    derived = shrincs.sha256(inp.seed + b"1") + shrincs.sha256(inp.seed + b"2")
    keypair = shrincs.shrincs_keygen(derived[:48], structure)
    if isinstance(keypair, shrincs.Err):
      raise ValueError(f'key generation rejected tree structure {structure.hex()}: {keypair.error!r}')
    seckey, pubkey = keypair
    row = [derived[:48], structure, seckey, pubkey]
    rows.append([hexlify(x).decode() for x in row])

  vec_path = path.join('vectors', 'keygen.csv')
  with open(vec_path, 'w', encoding='utf-8', newline='') as fh:
    w = csv.writer(fh)
    w.writerow(['seed', 'structure', 'seckey', 'pubkey'])
    w.writerows(rows)
  write_file_fingerprint(vec_path)

class SignVectorInput:
  """The inputs to deterministically generate a valid signature test vector."""
  def __init__(
    self,
    message: bytes,
    ctx: bytes,
    seckey: bytes,
    state_ctr: Optional[int],
    opt_rand: Optional[bytes],
  ):
    self.message = message
    self.ctx = ctx
    self.seckey = seckey
    self.state_ctr = state_ctr
    self.opt_rand = opt_rand

SIGNATURES_VALID_TEST_VEC_INPUTS = [
  # UXMSS depth 6, first leaf (hot L0)
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"9808b8a20a3985fe718939c9346d8965" +
      b"d46620508f040f53774de8070795a061" +
      b"759a6b5e090187b5ec68cd47e03b7339" +
      b"b001fdf281e15e0cdf8f43c54ebc8a96" +
      b"0006" +
      b"b7056e1df22b8b1bd77e408b232e2e28" +
      b"16a79fbae300d998549904420dbd3b7c" +
      b"5a468556200ba8157e2cb5fad734f40a625ff811" +
      b"51e53a700a1b9e56557c86e9fbf50c8f6d66a800778a90761c73ef033439bc8c"
    ),
    state_ctr=0,
    opt_rand=None
  ),

  # UXMSS depth 6, third leaf (cold FXMSS depth 2)
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"9808b8a20a3985fe718939c9346d8965" +
      b"d46620508f040f53774de8070795a061" +
      b"759a6b5e090187b5ec68cd47e03b7339" +
      b"b001fdf281e15e0cdf8f43c54ebc8a96" +
      b"0006" +
      b"b7056e1df22b8b1bd77e408b232e2e28" +
      b"16a79fbae300d998549904420dbd3b7c" +
      b"5a468556200ba8157e2cb5fad734f40a625ff811" +
      b"51e53a700a1b9e56557c86e9fbf50c8f6d66a800778a90761c73ef033439bc8c"
    ),
    state_ctr=2,
    opt_rand=None
  ),

  # BXMSS depth 5, 23rd leaf
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"659f1db58b8e2d879fc3915ba778c93b" +
      b"62262cbc144bf4707d0705780ba2e2e8" +
      b"fd88bc133af444b91aa77bcd01bd27dd" +
      b"a8750154f486a3e00a563d51d96729ad" +
      b"0105" +
      b"599a73d2c4dc3338a48563bc05c2788b" +
      b"93cbd789c63115c8f5c25f20189a9b3c" +
      b"43128023d1074219a55b3814f97ba4d109489ec5" +
      b"2e50f31b4a815db7297de032d51818a3dbd86f552f74e5aec502e86691447806"
    ),
    state_ctr=22,
    opt_rand=None
  ),

  # Stateless
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"9808b8a20a3985fe718939c9346d8965" +
      b"d46620508f040f53774de8070795a061" +
      b"759a6b5e090187b5ec68cd47e03b7339" +
      b"b001fdf281e15e0cdf8f43c54ebc8a96" +
      b"0006" +
      b"b7056e1df22b8b1bd77e408b232e2e28" +
      b"16a79fbae300d998549904420dbd3b7c" +
      b"5a468556200ba8157e2cb5fad734f40a625ff811" +
      b"51e53a700a1b9e56557c86e9fbf50c8f6d66a800778a90761c73ef033439bc8c"
    ),
    state_ctr=None,
    opt_rand=None
  ),

  # UXMSS depth 254, 66th leaf: cold index 1 at depth 65, exceeding FXMSS_INDEX_BITS.
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"da5224d25101b32ec768fe5d206ec439" +
      b"c1fd6eedad5b4f07ead77a8a36b1158b" +
      b"18c9d2e2458f0582e6c6b00c8730d32e" +
      b"4f1e1570c8dba6513f40863fb1182bd0" +
      b"00fe" +
      b"d32605b3a67e894b6113160543cb4658" +
      b"3df6069cc4ef2ef41a5249b9ec67ef8e" +
      b"ef55b6359229840828e4da57f775eb974c83c083" +
      b"719086004a192854955c4c9003f6643fa82f2c065bd3bb2ae2205960d1a0574c"
    ),
    state_ctr=65,
    opt_rand=None
  ),

  # UXMSS depth 254, 255th leaf: cold index 1 at depth 254
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"da5224d25101b32ec768fe5d206ec439" +
      b"c1fd6eedad5b4f07ead77a8a36b1158b" +
      b"18c9d2e2458f0582e6c6b00c8730d32e" +
      b"4f1e1570c8dba6513f40863fb1182bd0" +
      b"00fe" +
      b"d32605b3a67e894b6113160543cb4658" +
      b"3df6069cc4ef2ef41a5249b9ec67ef8e" +
      b"ef55b6359229840828e4da57f775eb974c83c083" +
      b"719086004a192854955c4c9003f6643fa82f2c065bd3bb2ae2205960d1a0574c"
    ),
    state_ctr=254,
    opt_rand=None
  ),
]

def generate_signatures_valid_test_vectors() -> None:
  rows = []
  for fixture_number, inp in enumerate(SIGNATURES_VALID_TEST_VEC_INPUTS, start=1):
    signature = shrincs.shrincs_sign(
      inp.message,
      inp.ctx,
      inp.seckey,
      inp.state_ctr,
      inp.opt_rand
    )
    if isinstance(signature, shrincs.Err):
      raise ValueError(f'signing failed for signature vector {fixture_number}: {signature.error!r}')

    pubkey = shrincs.shrincs_pubkey_from_seckey(inp.seckey)
    if not shrincs.shrincs_verify(inp.message, signature, inp.ctx, pubkey):
      raise ValueError(f'verification failed for signature vector {fixture_number}')

    rows.append([
      hexlify(inp.seckey).decode(),
      hexlify(pubkey).decode(),
      hexlify(inp.message).decode(),
      hexlify(inp.ctx).decode(),
      '' if inp.opt_rand is None else hexlify(inp.opt_rand).decode(),
      '' if inp.state_ctr is None else inp.state_ctr,
      hexlify(signature).decode(),
    ])

  vec_path = path.join('vectors', 'signatures_valid.csv')
  with open(vec_path, 'w', encoding='utf-8', newline='') as fh:
    w = csv.writer(fh)
    w.writerow(['seckey', 'pubkey', 'message', 'ctx', 'opt_rand', 'state_ctr', 'signature'])
    w.writerows(rows)
  write_file_fingerprint(vec_path)

def generate_test_vectors():
  os.makedirs('vectors', exist_ok=True)
  generate_keygen_vectors()
  generate_signatures_valid_test_vectors()

if __name__ == "__main__":
  generate_test_vectors()
