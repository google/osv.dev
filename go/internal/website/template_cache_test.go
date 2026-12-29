package website_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/google/osv.dev/go/internal/website"
)

func TestTemplateCache(t *testing.T) {
	for _, cache := range []bool{false, true} {
		page := &fstest.MapFile{Data: []byte(`{{ define "content" }}before{{ end }}`)}
		static := fstest.MapFS{
			"base.html": &fstest.MapFile{Data: []byte(`<html>{{ block "content" . }}{{ end }}</html>`)},
			"404.html":  page,
		}
		srv := newTestServer(t, website.Config{StaticFS: static, CacheTemplates: cache})
		get := func() string {
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/no/such/page", nil))

			return w.Body.String()
		}

		// Concurrent first requests must all render.
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if body := get(); !strings.Contains(body, "before") {
					t.Errorf("cache=%t: got %q", cache, body)
				}
			})
		}
		wg.Wait()

		page.Data = []byte(`{{ define "content" }}after{{ end }}`)
		want := "after"
		if cache {
			want = "before"
		}
		if body := get(); !strings.Contains(body, want) {
			t.Errorf("cache=%t: got %q, want %q in it", cache, body, want)
		}
	}
}
