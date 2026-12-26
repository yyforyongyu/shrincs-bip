import unittest

from impl.shrincs import (
  Err, FXMSS_HEIGHT, FXMSS_SHAPE_UNBALANCED,
  WOTS_C_BASE, WOTS_C_CHAIN_COUNT, WOTS_C_CONSTANT_SUM, WOTS_C_COUNTER_SIZE,
  WOTS_C_SIGNATURE_SIZE, WOTS_C_VERIFY_SUM,
  wots_c_map_digest, wots_c_pubkey_from_sig, wots_c_pubkey_gen, wots_c_sign,
)


class WotsCBase24Test(unittest.TestCase):
  def test_sign_and_verify_success(self) -> None:
    # Arrange deterministic seeds, a 32-byte digest, and the expected WOTS+C leaf key.
    sk_seed = bytes(range(16))
    pk_seed = bytes(range(16, 32))
    digest = bytes(range(32, 64))
    leaf_height = FXMSS_HEIGHT - 3
    expected_pk = wots_c_pubkey_gen(
      sk_seed, pk_seed, leaf_height, 0, FXMSS_SHAPE_UNBALANCED, 3
    )

    # Sign the digest with 28x24 WOTS+C and recover the public key from the signature.
    sig = wots_c_sign(digest, sk_seed, pk_seed, leaf_height, 0, FXMSS_SHAPE_UNBALANCED, 3)
    assert not isinstance(sig, Err), sig
    recovered_pk = wots_c_pubkey_from_sig(sig, digest, pk_seed, leaf_height, 0)
    counter = int.from_bytes(sig[:WOTS_C_COUNTER_SIZE], "big")
    indexes = wots_c_map_digest(pk_seed, digest, leaf_height, 0, counter)

    # Confirm exact 451-byte length, recovered public key, and (V=210, S=434) base-24 bounds.
    self.assertEqual(len(sig), WOTS_C_SIGNATURE_SIZE)
    self.assertEqual(recovered_pk, expected_pk)
    assert indexes is not None
    self.assertEqual(len(indexes), WOTS_C_CHAIN_COUNT)
    self.assertEqual(sum(indexes), WOTS_C_CONSTANT_SUM)
    self.assertEqual(sum(WOTS_C_BASE - 1 - d for d in indexes), WOTS_C_VERIFY_SUM)
    self.assertTrue(all(0 <= d < WOTS_C_BASE for d in indexes))

  def test_tampered_counter_rejected(self) -> None:
    # Arrange a valid 28x24 WOTS+C signature and substitute a counter that misses S=434.
    sk_seed = bytes(range(16))
    pk_seed = bytes(range(16, 32))
    digest = bytes(range(32, 64))
    leaf_height = FXMSS_HEIGHT - 3
    sig = wots_c_sign(digest, sk_seed, pk_seed, leaf_height, 0, FXMSS_SHAPE_UNBALANCED, 3)
    assert not isinstance(sig, Err), sig
    bad_counter = next(
      c for c in range(256)
      if wots_c_map_digest(pk_seed, digest, leaf_height, 0, c) is None
    )
    tampered = bad_counter.to_bytes(WOTS_C_COUNTER_SIZE, "big") + sig[WOTS_C_COUNTER_SIZE:]

    # Attempt public-key recovery using the non-constant-sum counter.
    recovered = wots_c_pubkey_from_sig(tampered, digest, pk_seed, leaf_height, 0)

    # Confirm verification rejects the tampered counter.
    self.assertIsNone(recovered)
