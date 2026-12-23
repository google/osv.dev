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
"""Impact tests."""

import hashlib
import os
import unittest
from unittest import mock

from . import impact
from . import repos
from . import vulnerability_pb2


class StopAnalysis(Exception):
  """Raised by the fake checkout to end the analysis early."""


class AnalyzeGitRangesRepoNameTest(unittest.TestCase):
  """Tests for the checkout directory name in _analyze_git_ranges."""

  def _checkout_dir(self, repo_url: str) -> str:
    """Returns the checkout directory chosen for repo_url."""
    affected_range = vulnerability_pb2.Range(
        type=vulnerability_pb2.Range.GIT, repo=repo_url)
    with mock.patch.object(repos, 'gitter_host', return_value=None):
      with mock.patch.object(
          repos, 'ensure_updated_checkout', side_effect=StopAnalysis) as fake:
        with self.assertRaises(StopAnalysis):
          # pylint: disable=protected-access
          impact._analyze_git_ranges(
              mock.Mock(detect_cherrypicks=False), '/checkouts', affected_range,
              set(), set(), set(), set())
    return fake.call_args.args[1]

  def test_dot_git_suffix_is_removed_whole(self):
    """Only a trailing '.git' is removed, not trailing '.', 'g', 'i', 't'."""
    for url, name in (
        ('https://github.com/example/digit.git', 'digit'),
        ('https://github.com/example/project.git/', 'project'),
        ('https://github.com/example/project', 'project'),
        ('https://github.com/example/tig', 'tig'),
    ):
      digest = hashlib.sha256(url.encode()).hexdigest()
      self.assertEqual(
          os.path.join('/checkouts', f'{name}-{digest}'),
          self._checkout_dir(url))


if __name__ == '__main__':
  unittest.main()
