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
	"math/big"
	"testing"
)

func TestCoarseFromInts(t *testing.T) {
	n := big.NewInt
	huge := new(big.Int).Lsh(n(1), 100)
	tests := []struct {
		epoch *big.Int
		parts []*big.Int
		want  string
	}{
		{nil, nil, "00:00000000.00000000.00000000"},
		{n(1), []*big.Int{n(2)}, "01:00000002.00000000.00000000"},
		{n(99), []*big.Int{n(1), nil, n(99999999)}, "99:00000001.00000000.99999999"},
		{n(0), []*big.Int{n(1), n(2), n(3), n(4)}, "00:00000001.00000002.00000003"},
		{n(0), []*big.Int{n(10), n(-1), n(3)}, "00:00000010.00000000.00000000"},
		{n(0), []*big.Int{n(1), n(100000000), n(3)}, "00:00000001.99999999.99999999"},
		{n(0), []*big.Int{huge}, "00:99999999.99999999.99999999"},
		{n(-1), []*big.Int{n(1)}, "00:00000000.00000000.00000000"},
		{n(100), []*big.Int{n(1)}, "99:99999999.99999999.99999999"},
		{huge, nil, "99:99999999.99999999.99999999"},
	}
	for _, tt := range tests {
		if got := coarseFromInts(tt.epoch, tt.parts...); got != tt.want {
			t.Errorf("coarseFromInts(%v, %v) = %q, want %q", tt.epoch, tt.parts, got, tt.want)
		}
	}
}
