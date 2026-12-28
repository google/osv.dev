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
"""GCS tests."""

import os
import unittest
from unittest import mock

from . import gcs


class GetOsvBucketTest(unittest.TestCase):
  """get_osv_bucket tests."""

  def _bucket_name(self, value):
    with mock.patch.dict(os.environ, {'OSV_VULNERABILITIES_BUCKET': value}):
      with mock.patch.object(gcs, '_get_storage_client') as get_client:
        gcs.get_osv_bucket()
    return get_client.return_value.bucket.call_args[0][0]

  def test_plain_name(self):
    """Test that a bucket name is used unchanged."""
    for name in ('osv-test-vulnerabilities', 'staging-vulns', 'gcs-vulns'):
      self.assertEqual(name, self._bucket_name(name))

  def test_gs_url(self):
    """Test that only the gs:// scheme is removed."""
    self.assertEqual('staging-vulns', self._bucket_name('gs://staging-vulns'))


if __name__ == '__main__':
  unittest.main()
