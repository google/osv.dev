// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ecosystem

import (
	"regexp"
	"slices"
	"testing"
)

func FuzzImplicitSplit(f *testing.F) {
	for _, s := range []string{"", "0", "a", "1.2.3", "1rc2", "2:1.0~beta1-3+deb12u1", "v1", "١٢", "1é2", "\xff1\xfe"} {
		f.Add(s)
	}
	re := regexp.MustCompile(`\d+|\D+`)
	f.Fuzz(func(t *testing.T, s string) {
		got := implicitSplit(nil, s)
		if want := re.FindAllString(s, -1); !slices.Equal(got, want) {
			t.Errorf("implicitSplit(%q) = %q, want %q", s, got, want)
		}
	})
}
