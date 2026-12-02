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
from unittest import mock

import pygit2

import osv


class SourcesTest(unittest.TestCase):
  """Tests for osv.sources security and conflict guards."""

  def test_is_safe_repo_path_and_symlink_rejection(self):
    """Symlinks and path traversal outside repo_root are rejected."""
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory(
    ) as outside:
      secret = os.path.join(outside, 'secret.txt')
      with open(secret, 'w', encoding='utf-8') as f:
        f.write('PRIVATE_KEY_DATA')

      pkg_dir = os.path.join(root, 'vulns', 'pkg')
      os.makedirs(pkg_dir)
      valid_file = os.path.join(pkg_dir, 'OSV-2026-1.yaml')
      link_file = os.path.join(pkg_dir, 'OSV-2026-2.yaml')
      os.symlink(secret, link_file)
      link_dir = os.path.join(root, 'vulns', 'linked')
      os.symlink(outside, link_dir)

      self.assertTrue(osv.is_safe_repo_path(root, valid_file))
      self.assertFalse(osv.is_safe_repo_path(root, root))
      self.assertFalse(
          osv.is_safe_repo_path(root, os.path.join(root, '..', 'secret.txt')))
      self.assertFalse(osv.is_safe_repo_path(root, link_file))
      self.assertFalse(
          osv.is_safe_repo_path(root, os.path.join(link_dir,
                                                   'OSV-2026-3.yaml')))

      with self.assertRaises(ValueError):
        osv.parse_vulnerability(link_file)
      with self.assertRaises(ValueError):
        osv.sha256(link_file)

  def test_validation_does_not_log_raw_payload(self):
    """Schema validation errors must not log raw payload data."""
    with self.assertRaises(ValueError):
      osv.parse_vulnerability_from_dict('PRIVATE_KEY_DATA', strict=True)

    with self.assertLogs(level='WARNING') as logs:
      with self.assertRaises(Exception):
        osv.parse_vulnerability_from_dict(
            {
                'id': 'OSV-2026-1',
                'summary': 'SENSITIVE_MARKER'
            }, strict=True)
    for entry in logs.output:
      self.assertNotIn('SENSITIVE_MARKER', entry)

  @mock.patch('osv.sources.PUSH_RETRY_SLEEP_SECONDS', 0)
  @mock.patch('osv.repos.reset_repo')
  def test_push_source_changes_aborts_on_hash_mismatch(self, unused_reset):
    """push_source_changes aborts without cherrypicking on hash mismatch."""
    with tempfile.TemporaryDirectory() as tmp_dir:
      repo = pygit2.init_repository(tmp_dir)
      vuln_file = os.path.join(tmp_dir, 'OSV-2026-1.yaml')
      with open(vuln_file, 'w', encoding='utf-8') as f:
        f.write('id: OSV-2026-1\n')
      repo.index.add('OSV-2026-1.yaml')
      repo.index.write()
      sig = pygit2.Signature('Test', 'test@example.com')
      repo.create_commit('HEAD', sig, sig, 'init', repo.index.write_tree(), [])

      remote = mock.Mock()
      remote.push.side_effect = pygit2.GitError('non-fast-forward')
      with (mock.patch.object(repo, 'remotes', {'origin': remote}),
            mock.patch.object(repo, 'cherrypick') as mock_cherrypick):
        ok = osv.push_source_changes(
            repo,
            'Update OSV-2026-1',
            None,
            expected_hashes={vuln_file: 'stale_hash'})

      self.assertFalse(ok)
      mock_cherrypick.assert_not_called()


if __name__ == '__main__':
  unittest.main()
