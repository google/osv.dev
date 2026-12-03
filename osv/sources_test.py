# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Source helper tests."""
import os
import tempfile
import unittest

import osv


class SourcesTest(unittest.TestCase):
  """Tests for osv.is_safe_repo_path."""

  def test_is_safe_repo_path(self):
    """Symlinks and paths outside repo_root are rejected."""
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory(
    ) as outside:
      link_file = os.path.join(root, 'link.yaml')
      os.symlink(os.path.join(outside, 'secret'), link_file)
      link_dir = os.path.join(root, 'linked')
      os.symlink(outside, link_dir)

      self.assertTrue(
          osv.is_safe_repo_path(root, os.path.join(root, 'vulns', 'a.yaml')))
      self.assertFalse(
          osv.is_safe_repo_path(root, os.path.join(root, '..', 'secret')))
      self.assertFalse(osv.is_safe_repo_path(root, link_file))
      self.assertFalse(
          osv.is_safe_repo_path(root, os.path.join(link_dir, 'a.yaml')))


if __name__ == '__main__':
  unittest.main()
