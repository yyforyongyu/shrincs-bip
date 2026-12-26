import unittest

from impl.shrincs import (
  BXMSS_MAX_DEPTH, FXMSS_HEIGHT, FXMSS_INDEX_BITS, FXMSS_SHAPE_BALANCED,
  FXMSS_SHAPE_UNBALANCED, shrincs_sf_leaf_select
)


class UxmssLeafSelectionTest(unittest.TestCase):
  def test_each_usable_counter_selects_a_distinct_leaf(self):
    # For a positive-depth UXMSS tree, counter 0 selects hot L0 and counters 1 through
    # depth + 1 select cold leaves. The last two cold leaves share a height with distinct indexes.
    for depth in range(1, FXMSS_HEIGHT + 1):
      with self.subTest(depth=depth):
        structure = bytes([FXMSS_SHAPE_UNBALANCED, depth])
        leaves = [shrincs_sf_leaf_select(structure, counter)
                  for counter in range(depth + 2)]
        self.assertEqual(leaves[0], (0, FXMSS_HEIGHT))
        self.assertNotIn(None, leaves)
        self.assertEqual(len(set(leaves)), depth + 2)
        self.assertIsNone(shrincs_sf_leaf_select(structure, depth + 2))

  # A missing counter selects no stateful leaf.
  def test_missing_counter_selects_no_leaf(self):
    self.assertIsNone(shrincs_sf_leaf_select(bytes([FXMSS_SHAPE_UNBALANCED, FXMSS_HEIGHT]), None))


class BxmssLeafSelectionTest(unittest.TestCase):
  # Counter 0 selects hot L0 at height FXMSS_HEIGHT. A balanced cold tree of depth d has 2**d
  # leaves addressed by counters 1..2**d, and every counter above 2**d is refused.
  def test_counters_below_the_leaf_count_select_a_leaf(self):
    for depth in range(1, BXMSS_MAX_DEPTH + 1):
      with self.subTest(depth=depth):
        structure = bytes([FXMSS_SHAPE_BALANCED, depth])
        height = FXMSS_HEIGHT - depth
        self.assertEqual(shrincs_sf_leaf_select(structure, 0), (0, FXMSS_HEIGHT))
        self.assertEqual(shrincs_sf_leaf_select(structure, 1), (0, height))
        self.assertEqual(
          shrincs_sf_leaf_select(structure, 2**depth), (2**depth - 1, height)
        )
        self.assertIsNone(shrincs_sf_leaf_select(structure, 2**depth + 1))

  def test_max_depth_boundary(self):
    structure = bytes([FXMSS_SHAPE_BALANCED, BXMSS_MAX_DEPTH])
    self.assertIsNone(shrincs_sf_leaf_select(structure, 2**64 - 1))

  # Selected leaf indexes must be distinct, sampling counters across the full budget.
  def test_sampled_leaves_are_distinct(self):
    for depth in range(1, 18):
      structure = bytes([FXMSS_SHAPE_BALANCED, depth])
      counters = list(range(2**depth + 1))
      leaves = [shrincs_sf_leaf_select(structure, counter) for counter in counters]
      self.assertNotIn(None, leaves)
      self.assertEqual(len(set(leaves)), len(counters))
