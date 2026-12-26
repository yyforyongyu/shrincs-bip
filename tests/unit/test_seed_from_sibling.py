import hashlib
import unittest

from impl.shrincs import (
  H_cold, H_pk, H_seed,
  SHRINCS_PUBKEY_SIZE, TAG_COLD_Y, TAG_PK_V1, TAG_SEED0,
)


class SeedFromSiblingTest(unittest.TestCase):
  def test_tagged_commitments_match_independent_sha256(self) -> None:
    # Arrange deterministic 16-byte subtree roots and independent tagged SHA-256 references.
    cold_sf_root = bytes(range(0, 16))
    pk_seed_sl = bytes(range(16, 32))
    sl_root = bytes(range(32, 48))
    l0_pk = bytes(range(48, 64))
    expected_y = hashlib.sha256(
      b"SHRINCS-L1-COLDY" + cold_sf_root + pk_seed_sl + sl_root
    ).digest()[:20]
    expected_seed0 = hashlib.sha256(b"SHRINCS-L1-SEED0" + expected_y).digest()[:16]
    expected_pk = hashlib.sha256(b"SHRINCS-L1-PKv1\x01" + l0_pk + expected_y).digest()

    # Evaluate H_cold, H_seed, and H_pk in sequence.
    y = H_cold(cold_sf_root, pk_seed_sl, sl_root)
    seed_0 = H_seed(y)
    pk_hash = H_pk(l0_pk, y)

    # Confirm exact domain tags, public-key constant width, and independent SHA-256 outputs.
    self.assertEqual((TAG_COLD_Y, TAG_SEED0, TAG_PK_V1), (
      b"SHRINCS-L1-COLDY", b"SHRINCS-L1-SEED0", b"SHRINCS-L1-PKv1\x01"
    ))
    self.assertEqual(len(pk_hash), SHRINCS_PUBKEY_SIZE)
    self.assertEqual(y, expected_y)
    self.assertEqual(seed_0, expected_seed0)
    self.assertEqual(pk_hash, expected_pk)
