# Copyright 2025 Google LLC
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
"""Tests for stripping literal prefixes and suffixes."""

import hashlib
import os
import unittest
from unittest import mock

from . import gcs
from . import impact
from . import models
from . import vulnerability_pb2


class AffixStripTest(unittest.TestCase):

  def test_gcs_bucket_prefix(self):
    client = mock.Mock()
    with mock.patch.dict(
        os.environ, {'OSV_VULNERABILITIES_BUCKET': 'gs://staging-osv'}):
      with mock.patch.object(gcs, '_get_storage_client', return_value=client):
        gcs.get_osv_bucket()
    client.bucket.assert_called_once_with('staging-osv')

  def test_repo_name_suffix(self):
    self.assertEqual(
        models._repo_name('https://github.com/gitorg/digit.git'), 'gitorg')

  def test_impact_repo_name_suffix(self):
    repo_url = 'https://github.com/example/digit.git'
    expected = f"digit-{hashlib.sha256(repo_url.encode()).hexdigest()}"
    repo_analyzer = mock.Mock(detect_cherrypicks=False)
    affected_range = vulnerability_pb2.Range(repo=repo_url)
    with mock.patch.object(impact.repos, 'gitter_host', return_value=None):
      with mock.patch.object(impact.tempfile, 'TemporaryDirectory'):
        with mock.patch.object(
            impact.repos, 'ensure_updated_checkout',
            side_effect=RuntimeError('stop')) as ensure:
          with self.assertRaises(RuntimeError):
            impact._analyze_git_ranges(
                repo_analyzer, 'out', affected_range, set(), set(), set(), set())
    ensure.assert_called_once()
    self.assertEqual(
        os.path.basename(ensure.call_args.args[1]), expected)


if __name__ == '__main__':
  unittest.main()
