import hashlib
import unittest
from unittest.mock import patch

from impl import meta, shrincs


class CountingSha256:
  """Count SHA-256 compressions, charging one-time midstate setup for each distinct padded seed."""

  def __init__(self, cached_prefix: bytes | None = None) -> None:
    self.cached: dict[bytes, "hashlib._Hash"] = {}
    if cached_prefix is not None:
      self.cached[cached_prefix] = hashlib.sha256(cached_prefix)
    self.compressions = 0

  def __call__(self, message: bytes) -> bytes:
    if len(message) > 64 and message[16:64] == bytes(48):
      prefix = message[:64]
      if prefix not in self.cached:
        # Charge one compression to initialize the padded-seed midstate for this seed.
        self.compressions += 1
        self.cached[prefix] = hashlib.sha256(prefix)
      state = self.cached[prefix].copy()
      message = message[64:]
    else:
      # Message hashes and Seed-from-Sibling commitment hashes do not use a padded seed.
      state = hashlib.sha256()
    # Include the padding marker and eight-byte length, then round up.
    self.compressions += (len(message) + 9 + 63) // 64
    state.update(message)
    return state.digest()


class PerformanceTest(unittest.TestCase):
  def test_keygen_compressions(self) -> None:
    seed = bytes(range(48))
    cases = (
      (shrincs.FXMSS_SHAPE_BALANCED, 5, meta.BXMSS_5_KEYGEN_COMPRESSIONS),
      (shrincs.FXMSS_SHAPE_UNBALANCED, shrincs.FXMSS_HEIGHT, meta.UXMSS_MAX_KEYGEN_COMPRESSIONS),
    )
    for shape, depth, expected in cases:
      with self.subTest(shape=shape, depth=depth):
        counter = CountingSha256(seed[32:] + bytes(48))
        with patch.object(shrincs, "sha256", counter):
          keys = shrincs.shrincs_keygen(seed, bytes([shape, depth]))
        self.assertNotIsInstance(keys, shrincs.Err)
        self.assertEqual(counter.compressions, expected)

  def test_stateful_verify_compressions(self) -> None:
    message = bytes(32)
    cases = (
      # shape, tree depth, state counter, leaf depth
      (shrincs.FXMSS_SHAPE_UNBALANCED, 3, 0, 0),
      (shrincs.FXMSS_SHAPE_BALANCED, 5, 1, 5),
      (shrincs.FXMSS_SHAPE_UNBALANCED, shrincs.FXMSS_HEIGHT, 1, 1),
      (shrincs.FXMSS_SHAPE_UNBALANCED, shrincs.FXMSS_HEIGHT, shrincs.FXMSS_HEIGHT + 1, shrincs.FXMSS_HEIGHT),
    )
    for shape, tree_depth, state_ctr, leaf_depth in cases:
      with self.subTest(shape=shape, leaf_depth=leaf_depth):
        keys = shrincs.shrincs_keygen(bytes(range(48)), bytes([shape, tree_depth]))
        assert not isinstance(keys, shrincs.Err), keys
        sk, pk = keys
        sig = shrincs.shrincs_sign(message, b"", sk, state_ctr, None)
        assert not isinstance(sig, shrincs.Err), sig
        counter = CountingSha256()
        with patch.object(shrincs, "sha256", counter):
          self.assertTrue(shrincs.shrincs_verify(message, sig, b"", pk))
        self.assertEqual(counter.compressions, meta.STATEFUL.verify_compressions(leaf_depth))

  def test_stateless_verify_compressions(self) -> None:
    # Generate a Seed-from-Sibling keypair and sign via the stateless recovery path.
    message = bytes(32)
    keys = shrincs.shrincs_keygen(bytes(range(48)), bytes([shrincs.FXMSS_SHAPE_UNBALANCED, 3]))
    assert not isinstance(keys, shrincs.Err), keys
    sk, pk = keys
    sig = shrincs.shrincs_sign(message, b"", sk, None, None)
    assert not isinstance(sig, shrincs.Err), sig

    # Verify while counting all SHA-256 compressions including pk_seed_sl midstate setup.
    counter = CountingSha256()
    with patch.object(shrincs, "sha256", counter):
      self.assertTrue(shrincs.shrincs_verify(message, sig, b"", pk))

    # Confirm the measured count lies within the analytical stateless verification bounds.
    self.assertGreaterEqual(counter.compressions, meta.STATELESS_VERIFY_COMPRESSIONS_MIN)
    self.assertLessEqual(counter.compressions, meta.STATELESS_VERIFY_COMPRESSIONS_MAX)
