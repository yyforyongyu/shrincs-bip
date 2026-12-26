from math import log2

from ..shrincs import (
  ceildiv, FXMSS_INDEX_BITS, FXMSS_HEIGHT,
  SFS_AUX_SIZE, SHRINCS_SF_SIGNATURE_SIZE_MIN,
  WOTS_C_BASE, WOTS_C_CHAIN_COUNT, WOTS_C_CHAINS_SIZE, WOTS_C_CONSTANT_SUM,
  WOTS_C_MODULUS, WOTS_C_SIGNATURE_SIZE, WOTS_C_VERIFY_SUM,
)
from .common import num_messages_sum, sha256_compressions


class StatefulParameterSet:
  def __str__(self):
    return f"w={WOTS_C_BASE} len={WOTS_C_CHAIN_COUNT}"

  def fxmss_max_leaves(self) -> int:
    """
    The largest number of WOTS+C leaves an FXMSS shape can hold, with node
    indexes limited to `FXMSS_INDEX_BITS` bits.

    A node at index `i` cannot be expanded into children once `2*i + 1` falls
    outside the indexable window, i.e. for `i >= 2**(FXMSS_INDEX_BITS - 1)`.
    So the filling shape is the one that walks the leftmost path down to the
    deepest layer, filling every right subtree it passes with as many leaves
    as that subtree's own index window allows. The right subtree at height `u`
    holds `2**min(u, FXMSS_INDEX_BITS - 1)` leaves. Adding the single hot
    depth-0 leaf `L0` raises the leading constant from 1 to 2.
    """
    return 2 + sum(2**min(u, FXMSS_INDEX_BITS - 1) for u in range(FXMSS_HEIGHT))

  def count_target_sum_messages(self, target: int) -> int:
    """
    Return the total number of possible messages whose indices sum to `target`.
    """
    return num_messages_sum(WOTS_C_BASE, WOTS_C_CHAIN_COUNT, target)

  def target_sum_fail_probability_log2(self, target: int, tries: int) -> float:
    """
    Returns log2(Pr[sum(WOTS indices) != target]**tries).
    Computes the probability of WOTS+C grinding failure after `tries` grinding loops.
    Logic taken from https://gist.github.com/conduition/c19f00d9420eee009c9f33d9cd991bd6
    """
    # The number of invalid combinations (i.e. # of possible combos minus # of valid combos)
    n_total = WOTS_C_MODULUS
    n_valid = self.count_target_sum_messages(target)
    n_invalid = n_total - n_valid

    # The failure probability for a single random combination (invalid_combinations / total_combinations).
    r = n_invalid / n_total

    # The probability of making `tries` consecutive rolls of n dice which do not sum to p is r ** tries.
    # We avoid the need for extremely high precision floats by computing with logarithms.
    #
    #   log2(r ** tries) = log2(r) * tries
    return log2(r) * tries

  def combine_cost(self) -> int:
    """SHA256 compressions to combine WOTS+C chain tips into the merkle root."""
    return sha256_compressions(22 + WOTS_C_CHAINS_SIZE)

  def wots_keygen_cost(self) -> int:
    """SHA256 compressions to build one WOTS+C key (every chain to the top, plus combine_cost)."""
    return WOTS_C_CHAIN_COUNT * WOTS_C_BASE + self.combine_cost()

  def grind_fail_probability_log2(self, tries: int) -> float:
    """The probability that WOTS+C grinding fails after a certain number of grinding attempts."""
    return self.target_sum_fail_probability_log2(WOTS_C_CONSTANT_SUM, tries)

  def expected_grinding_attempts(self) -> float:
    """Expected number of WOTS+C grinding attempts per accepted message."""
    return 1 / (1 - 2**self.grind_fail_probability_log2(1))

  def signature_size(self, depth: int) -> int:
    """
    Byte size of a stateful signature at `depth`.
    `depth = 0` is the hot Seed-from-Sibling leaf `L0` (`SHRINCS_SF_SIGNATURE_SIZE_MIN`);
    `depth >= 1` is a cold FXMSS signature carrying `SFS_AUX_SIZE` opening bytes.
    """
    if depth == 0:
      return SHRINCS_SF_SIGNATURE_SIZE_MIN
    return (
      1 + 16 + ceildiv(min(depth, FXMSS_INDEX_BITS), 8)
      + WOTS_C_SIGNATURE_SIZE + 16 * depth + SFS_AUX_SIZE
    )

  def verify_compressions(self, depth: int) -> int:
    """
    SHA256 compressions to verify a stateful signature at `depth`.
    Hot `L0` (`depth = 0`): H_seed (1) + seed_0 midstate setup (1) + H_msg_sf (4)
    + H_grind (1) + WOTS_C_VERIFY_SUM + combine_cost + H_pk (1).
    Cold FXMSS (`depth >= 1`): pk_seed_sl midstate setup (1) + H_msg_sf (4) + H_grind (1)
    + WOTS_C_VERIFY_SUM + combine_cost + `depth` merkle nodes + H_cold (2) + H_pk (1).
    """
    if depth == 0:
      return 1 + 1 + 4 + 1 + WOTS_C_VERIFY_SUM + self.combine_cost() + 1
    return 1 + 4 + 1 + WOTS_C_VERIFY_SUM + self.combine_cost() + depth + 2 + 1

  def verify_compressions_min(self) -> int:
    """Minimum SHA256 compressions to verify a stateful signature occurs at hot leaf L0."""
    return self.verify_compressions(0)

  def verify_compressions_max(self) -> int:
    """Maximum SHA256 compressions to verify a stateful signature occurs at the deepest leaf."""
    return self.verify_compressions(FXMSS_HEIGHT)

  def verify_compressions_per_byte(self, depth: int) -> float:
    """Verification SHA256 compressions per byte of a depth-`depth` stateful signature."""
    return round(self.verify_compressions(depth) / self.signature_size(depth), 3)

  def uxmss_sign_compressions(self, depth: int) -> int:
    """
    Average SHA256 compressions to sign with UXMSS (unbalanced stateful tree) at `depth`,
    assuming a 32-byte message.
    """
    # 2 bytes context string, 32 byte actual message (pk_hash is bound directly in H_msg_sf/PRF_msg_sf).
    ctx_msg_size = 2 + 32

    # Average across hot L0 (1 leaf, H_seed + seed_0 midstate setup) and depth + 1 cold leaves.
    total_leaves = depth + 2
    cold_merkle_avg = (depth * (depth - 1) / 2) / total_leaves
    cold_regen_avg = (depth * (depth + 1) / total_leaves) * self.wots_keygen_cost()
    hot_setup_avg = 2 / total_leaves

    return round(
      + sha256_compressions(16 + 32 + 9 + ctx_msg_size)  # H_msg_sf inner
      + sha256_compressions(16 + 32 + 32 + 9)            # H_msg_sf outer
      + sha256_compressions(32 + 9 + ctx_msg_size)       # PRF_msg_sf HMAC inner
      + sha256_compressions(32)                          # PRF_msg_sf HMAC outer
      + self.expected_grinding_attempts()                # grinding
      + WOTS_C_CONSTANT_SUM                              # WOTS+C chain steps (F calls)
      + WOTS_C_CHAIN_COUNT                               # one PRF call per WOTS+C chain
      + hot_setup_avg
      + cold_regen_avg
      + cold_merkle_avg
    )

  def bxmss_sign_compressions(self, depth: int) -> int:
    """
    Average SHA256 compressions to sign with BXMSS (balanced stateful tree) at `depth`,
    assuming a 32-byte message.
    """
    # 2 bytes context string, 32 byte actual message (pk_hash is bound directly in H_msg_sf/PRF_msg_sf).
    ctx_msg_size = 2 + 32

    total_leaves = 1 + 2**depth
    cold_frac = (2**depth) / total_leaves
    hot_setup_avg = 2 / total_leaves

    return round(
      + sha256_compressions(16 + 32 + 9 + ctx_msg_size)  # H_msg_sf inner
      + sha256_compressions(16 + 32 + 32 + 9)            # H_msg_sf outer
      + sha256_compressions(32 + 9 + ctx_msg_size)       # PRF_msg_sf HMAC inner
      + sha256_compressions(32)                          # PRF_msg_sf HMAC outer
      + self.expected_grinding_attempts()                # grinding
      + WOTS_C_CONSTANT_SUM                              # WOTS+C chain steps (F calls)
      + WOTS_C_CHAIN_COUNT                               # one PRF call per WOTS+C chain
      + hot_setup_avg
      + cold_frac * ((2**depth - 1) * self.wots_keygen_cost() + 2**depth - 1 - depth)
    )

  def uxmss_keygen_compressions(self, depth: int) -> int:
    """
    SHA256 compressions to generate a stateful Seed-from-Sibling key with UXMSS at `depth`:
    cold FXMSS tree + H_cold (2) + H_seed (1) + seed_0 midstate setup (1) + hot L0 + H_pk (1).
    """
    return (depth + 2) * self.wots_keygen_cost() + depth + 5

  def bxmss_keygen_compressions(self, depth: int) -> int:
    """
    SHA256 compressions to generate a stateful Seed-from-Sibling key with BXMSS at `depth`:
    cold FXMSS tree + H_cold (2) + H_seed (1) + seed_0 midstate setup (1) + hot L0 + H_pk (1).
    """
    return (2**depth + 1) * self.wots_keygen_cost() + (2**depth - 1) + 5

  def wots_checksum_chains_hypothetical(self) -> int:
    """
    Number of chains a naive WOTS-TW-style checksum would need for this WOTS+C
    message (STATEFUL_WOTS_CHECKSUM_CHAINS_HYPOTHETICAL), used to estimate the
    size a WOTS+C checksum costs over a WOTS-TW checksum.
    """
    checksum_max = WOTS_C_CHAIN_COUNT * (WOTS_C_BASE - 1)
    chains = 1
    while WOTS_C_BASE**chains <= checksum_max:
      chains += 1
    return chains
