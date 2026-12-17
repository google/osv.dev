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

package vanir

import (
	"context"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/types/known/structpb"
)

const defaultBatchTimeout = 30 * time.Minute

// SignatureMap maps vulnerability ID -> affected[] index -> list of Vanir signature objects.
type SignatureMap map[string]map[int][]*structpb.Value

// SignatureGenerator abstracts the Vanir signature generation engine.
type SignatureGenerator interface {
	GenerateBatch(ctx context.Context, vulns []*osvschema.Vulnerability) (SignatureMap, error)
}
