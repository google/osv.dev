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

package main

import (
	"strings"
	"testing"
)

func TestCheckDatastoreID(t *testing.T) {
	if got := checkDatastoreID("PYSEC-2026-1"); got != nil {
		t.Errorf("checkDatastoreID(valid) = %+v, want nil", got)
	}
	if got := checkDatastoreID("../../etc/passwd"); got == nil || got.Kind != findingInvalidDatastoreID {
		t.Errorf("checkDatastoreID(traversal) = %+v, want %s", got, findingInvalidDatastoreID)
	}
	if got := checkDatastoreID("OSV-" + strings.Repeat("a", 300)); got == nil || got.Kind != findingInvalidDatastoreID {
		t.Errorf("checkDatastoreID(oversized) = %+v, want %s", got, findingInvalidDatastoreID)
	}
}

func TestCheckDatastoreSource(t *testing.T) {
	prefixes := map[string][]string{
		"python": {"PYSEC-"},
		"ghsa":   {"GHSA-"},
	}

	if got := checkDatastoreSource("PYSEC-2026-1", "python:vulns/PYSEC-2026-1.yaml", prefixes); got != nil {
		t.Errorf("valid source returned finding: %+v", got)
	}
	if got := checkDatastoreSource("OSV-2021-100", "oss-fuzz:12345", prefixes); got != nil {
		t.Errorf("legacy oss-fuzz source returned finding: %+v", got)
	}
	if got := checkDatastoreSource("PYSEC-2026-1", "ghsa:advisories/PYSEC-2026-1.json", prefixes); got == nil || got.Kind != findingPrefixMismatch {
		t.Errorf("prefix mismatch = %+v, want %s", got, findingPrefixMismatch)
	}
	if got := checkDatastoreSource("PYSEC-2026-1", "missing-colon", prefixes); got == nil || got.Kind != findingInvalidSourceID {
		t.Errorf("malformed source_id = %+v, want %s", got, findingInvalidSourceID)
	}
	if got := checkDatastoreSource("FOO-1", "unknown:FOO-1.json", prefixes); got == nil || got.Kind != findingUnknownSource {
		t.Errorf("unknown source = %+v, want %s", got, findingUnknownSource)
	}
}

func TestCheckGCSObject(t *testing.T) {
	if got := checkGCSObject("all/pb/GHSA-1234-5678-90ab.pb"); got != nil {
		t.Errorf("valid GCS object returned finding: %+v", got)
	}
	if got := checkGCSObject("all/pb/nested/sub/ID.pb"); got == nil || got.Kind != findingInvalidGCSID {
		t.Errorf("nested slash GCS object = %+v, want %s", got, findingInvalidGCSID)
	}
	if got := checkGCSObject("all/pb/not-a-proto.json"); got == nil || got.Kind != findingUnexpectedGCSPath {
		t.Errorf("non-.pb GCS object = %+v, want %s", got, findingUnexpectedGCSPath)
	}
}

func TestDefaultBucketForProject(t *testing.T) {
	if got := defaultBucketForProject("oss-vdb"); got != "osv-vulnerabilities" {
		t.Errorf("defaultBucketForProject(oss-vdb) = %q, want osv-vulnerabilities", got)
	}
	if got := defaultBucketForProject("oss-vdb-test"); got != "osv-test-vulnerabilities" {
		t.Errorf("defaultBucketForProject(oss-vdb-test) = %q, want osv-test-vulnerabilities", got)
	}
}
