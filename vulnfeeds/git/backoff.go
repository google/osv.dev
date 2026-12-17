// Copyright 2023 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package git

import (
	"log/slog"
	"time"

	"github.com/google/osv.dev/vulnfeeds/utility/logger"
	"github.com/sethvargo/go-retry"
)

func newLoggingBackoff(b retry.Backoff, opName string) retry.Backoff {
	return func(attempt uint64) (time.Duration, bool) {
		next, stop := b(attempt)
		if !stop {
			logger.Debug("Retrying operation",
				slog.String("operation", opName),
				slog.Uint64("attempt", attempt+1),
				slog.String("backoff", next.String()),
			)
		}

		return next, stop
	}
}
