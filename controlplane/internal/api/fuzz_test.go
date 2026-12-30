package api

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"aegis-controlplane/internal/auth"
	"aegis-controlplane/internal/store"
)

// FuzzQueryDepth checks that the GraphQL depth estimator never panics and
// returns a bounded non-negative value for arbitrary input.
func FuzzQueryDepth(f *testing.F) {
	seeds := []string{
		"",
		"{ engagement(id: \"x\") }",
		"query { engagement(id: \"x\") { id } }",
		"mutation { x }",
		"# comment\n{ a }",
		"\"\"\"block string\"\"\" { a }",
		strings.Repeat("(", 500),
		strings.Repeat("{", 500),
		strings.Repeat("#", 500),
		"{\"not\":\"graphql\"}",
		"\x00\xff{",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, query string) {
		depth := queryDepth(query)
		if depth < 0 {
			t.Fatalf("negative depth %d", depth)
		}
		if depth > len(query)+1 {
			t.Fatalf("depth %d exceeds input bound %d", depth, len(query)+1)
		}
	})
}

// FuzzGraphQLHandler sends arbitrary JSON bodies to the read-only GraphQL
// handler with an authenticated admin context. Malformed input must return a
// normal HTTP response, never panic.
func FuzzGraphQLHandler(f *testing.F) {
	seeds := []string{
		"",
		"{}",
		"[]",
		"null",
		"{\"query\":\"\"}",
		"{\"query\":\"{ engagement(id: \\\"eng\\\") }\"}",
		"{\"query\":\"mutation { x }\"}",
		"{\"query\":\"" + strings.Repeat("{ a ", 40) + "\"}",
		"{\"query\":\"{ unknownField }\"}",
		"{\"query\":123}",
		"{\"query\":\"{ a }\",\"variables\":\"bad\"}",
		"{\"query\":\"{ a }\",\"unexpected\":true}",
		"not json",
		strings.Repeat("{", 2000),
	}
	for _, seed := range seeds {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 40<<10 {
			return
		}
		st := store.NewMemoryStore()
		cfg := DefaultConfig()
		cfg.RunsDir = t.TempDir()
		cfg.ConsoleDir = t.TempDir()
		srv := New(st, cfg)
		srv.SetLogger(log.New(io.Discard, "", 0))
		req := httptest.NewRequest(http.MethodPost, "/api/v1/graphql", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(context.WithValue(req.Context(), ctxPrincipal, auth.Principal{
			UserID:   "usr_fuzz",
			Username: "fuzz",
			Role:     auth.RoleAdmin,
			TenantID: "default",
		}))
		rec := httptest.NewRecorder()
		srv.handleGraphQL(rec, req)
		if rec.Code < 100 || rec.Code > 599 {
			t.Fatalf("unexpected HTTP status %d", rec.Code)
		}
	})
}
