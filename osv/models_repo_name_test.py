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
"""Tests for models.py that do not need the Datastore emulator."""

import unittest

from . import models


class RepoNameTest(unittest.TestCase):
  """Tests for _repo_name."""

  def test_dot_git_suffix_strip_keeps_trailing_characters(self):
    """Only a trailing '.git' is removed, not trailing '.', 'g', 'i', 't'."""
    # pylint: disable=protected-access
    self.assertEqual('gitorg', models._repo_name('https://github.com/gitorg/x'))
    self.assertEqual('acme-git',
                     models._repo_name('https://github.com/acme-git/x'))
    self.assertEqual('acme', models._repo_name('https://github.com/acme/x'))


if __name__ == '__main__':
  unittest.main()
