import unittest

from impl.shrincs import (
  Err, SL_WOTS_C_CHAIN_BITS, SL_WOTS_C_CHAIN_COUNT, SL_WOTS_C_CONSTANT_SUM,
  SL_WOTS_C_SIGNATURE_SIZE, SL_WOTS_C_VERIFY_SUM, WL_FORS_CHAIN_BITS, WL_FORS_CHECKSUM_MAX,
  WL_FORS_COUNT, WL_FORS_DIGEST_SIZE, WL_FORS_DIGITS, WL_FORS_HEIGHT, WL_FORS_LEAF_CHAINS,
  WL_FORS_SIGNATURE_SIZE,
  sl_wots_c_map_digest, sl_wots_c_pubkey_from_sig, sl_wots_c_pubkey_gen, sl_wots_c_sign,
  wl_fors_digest_to_queries, wl_fors_pubkey_from_sig, wl_fors_sign,
)


class WlForsDigestTest(unittest.TestCase):
  def test_digest_parsing_bounds_success(self) -> None:
    # Arrange extreme and alternating 19-byte WL-FORS digests (each tree consumes 9 leaf-index
    # bits plus 2 x 5 = 10 digit bits = 19 bits total).
    digests = (
      bytes(WL_FORS_DIGEST_SIZE),
      bytes([0xFF]) * WL_FORS_DIGEST_SIZE,
      bytes(range(WL_FORS_DIGEST_SIZE)),
    )

    for digest in digests:
      # Parse the 19-byte digest into k forest-wide leaf indices and chain-step tuples.
      queries = wl_fors_digest_to_queries(digest)

      # Assert query count, forest-wide index ranges, base-32 digit bounds, and
      # unary checksum complementarity.
      self.assertEqual(len(queries), WL_FORS_COUNT)
      for tree_num, (tree_index, chain_steps) in enumerate(queries):
        self.assertGreaterEqual(tree_index, tree_num * 2**WL_FORS_HEIGHT)
        self.assertLess(tree_index, (tree_num + 1) * 2**WL_FORS_HEIGHT)
        self.assertEqual(len(chain_steps), WL_FORS_LEAF_CHAINS)
        digits = chain_steps[:WL_FORS_DIGITS]
        checksum = chain_steps[WL_FORS_DIGITS]
        self.assertTrue(all(0 <= digit < 2**WL_FORS_CHAIN_BITS for digit in digits))
        self.assertEqual(sum(digits) + checksum, WL_FORS_CHECKSUM_MAX)


class SlWotsCTest(unittest.TestCase):
  def test_sign_and_verify_success(self) -> None:
    # Arrange deterministic seeds, a 16-byte hypertree node digest, and the expected public key.
    sk_seed = bytes(range(16))
    pk_seed = bytes(range(16, 32))
    message = bytes(range(32, 48))
    expected_pk = sl_wots_c_pubkey_gen(sk_seed, pk_seed, 2, 7, 13)

    # Sign the digest and recover the public key from the resulting signature.
    sig = sl_wots_c_sign(message, sk_seed, pk_seed, 2, 7, 13)
    assert not isinstance(sig, Err), sig
    recovered_pk = sl_wots_c_pubkey_from_sig(sig, message, pk_seed, 2, 7, 13)
    counter = int.from_bytes(sig[:3], "big")
    indexes = sl_wots_c_map_digest(pk_seed, message, 2, 7, 13, counter)

    # Assert signature length, exact public-key recovery, and exact (V=275, S=500) sums.
    self.assertEqual(len(sig), SL_WOTS_C_SIGNATURE_SIZE)
    self.assertEqual(recovered_pk, expected_pk)
    assert indexes is not None
    self.assertEqual(len(indexes), SL_WOTS_C_CHAIN_COUNT)
    self.assertEqual(sum(indexes), SL_WOTS_C_CONSTANT_SUM)
    self.assertEqual(
      sum(2**SL_WOTS_C_CHAIN_BITS - 1 - d for d in indexes),
      SL_WOTS_C_VERIFY_SUM,
    )
    self.assertEqual((SL_WOTS_C_VERIFY_SUM, SL_WOTS_C_CONSTANT_SUM), (275, 500))
    self.assertTrue(all(0 <= d < 2**SL_WOTS_C_CHAIN_BITS for d in indexes))

  def test_tampered_counter_rejected(self) -> None:
    # Arrange a valid stateless WOTS+C signature and replace its 3-byte counter with a counter
    # that fails the leading-zero prefix or constant-sum invariant.
    sk_seed = bytes(range(16))
    pk_seed = bytes(range(16, 32))
    message = bytes(range(32, 48))
    sig = sl_wots_c_sign(message, sk_seed, pk_seed, 0, 0, 0)
    assert not isinstance(sig, Err), sig
    bad_counter = next(
      c for c in range(256)
      if sl_wots_c_map_digest(pk_seed, message, 0, 0, 0, c) is None
    )
    tampered = bad_counter.to_bytes(3, "big") + sig[3:]

    # Attempt public-key recovery using the invalid counter.
    recovered = sl_wots_c_pubkey_from_sig(tampered, message, pk_seed, 0, 0, 0)

    # Assert recovery rejects the tampered counter by returning None.
    self.assertIsNone(recovered)


class WlForsSignVerifyTest(unittest.TestCase):
  def test_tampered_chain_changes_recovered_root(self) -> None:
    # Arrange a valid WL-FORS signature and its authentic recovered root, then flip one bit
    # in the unary checksum chain node of the first tree.
    sk_seed = bytes(range(16))
    pk_seed = bytes(range(16, 32))
    digest = bytes(range(WL_FORS_DIGEST_SIZE))
    sig = wl_fors_sign(digest, sk_seed, pk_seed, 0, 5, 11)
    authentic_root = wl_fors_pubkey_from_sig(sig, digest, pk_seed, 0, 5, 11)
    mutated = bytearray(sig)
    mutated[32] ^= 0x01

    # Recover the WL-FORS root from the mutated signature.
    tampered_root = wl_fors_pubkey_from_sig(bytes(mutated), digest, pk_seed, 0, 5, 11)

    # Assert the signature size matches WL_FORS_SIGNATURE_SIZE and tampering alters the root.
    self.assertEqual(len(sig), WL_FORS_SIGNATURE_SIZE)
    self.assertNotEqual(tampered_root, authentic_root)
