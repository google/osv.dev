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
  """Tests for get_osv_bucket."""

  def _bucket_name(self, env_value: str) -> str:
    client = mock.Mock()
    with mock.patch.dict(os.environ, {'OSV_VULNERABILITIES_BUCKET': env_value}):
      with mock.patch.object(gcs, '_get_storage_client', return_value=client):
        gcs.get_osv_bucket()
    client.bucket.assert_called_once()
    return client.bucket.call_args.args[0]

  def test_strips_gs_scheme(self):
    """The gs:// scheme is removed, including when the name starts with a
    character from the scheme."""
    self.assertEqual('osv-vulnerabilities',
                     self._bucket_name('gs://osv-vulnerabilities'))
    self.assertEqual('staging-osv', self._bucket_name('gs://staging-osv'))
    self.assertEqual('sgs-bucket', self._bucket_name('gs://sgs-bucket'))

  def test_name_without_scheme_is_unchanged(self):
    """A bare bucket name is used as is."""
    self.assertEqual('staging-osv', self._bucket_name('staging-osv'))


if __name__ == '__main__':
  unittest.main()
