package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/graphql-go/graphql"
	"github.com/graphql-go/graphql/language/ast"

	"aegis-controlplane/internal/store"
)

const (
	graphqlMaxBytes = 32 << 10
	graphqlMaxDepth = 10
)

var jsonScalar = graphql.NewScalar(graphql.ScalarConfig{
	Name:        "JSON",
	Description: "Arbitrary JSON value",
	Serialize:   func(v any) any { return v },
	ParseValue:  func(v any) any { return v },
	ParseLiteral: func(v ast.Value) any {
		switch t := v.(type) {
		case *ast.StringValue:
			return t.Value
		case *ast.IntValue:
			return t.Value
		case *ast.BooleanValue:
			return t.Value
		}
		return nil
	},
})

func (s *Server) graphqlSchema() (graphql.Schema, error) {
	fields := graphql.Fields{
		"engagement": &graphql.Field{
			Type: jsonScalar,
			Args: graphql.FieldConfigArgument{
				"id": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
			},
			Resolve: func(p graphql.ResolveParams) (any, error) {
				pr := principalFrom(p.Context)
				doc, ok := s.loadDoc(p.Context, pr, "engagements", fmt.Sprint(p.Args["id"]))
				if !ok {
					return nil, errors.New("engagement not found")
				}
				return doc.JSON, nil
			},
		},
		"findings": &graphql.Field{
			Type: jsonScalar,
			Args: graphql.FieldConfigArgument{
				"engagementId": &graphql.ArgumentConfig{Type: graphql.String},
				"status":       &graphql.ArgumentConfig{Type: graphql.String},
				"severity":     &graphql.ArgumentConfig{Type: graphql.String},
			},
			Resolve: func(p graphql.ResolveParams) (any, error) {
				pr := principalFrom(p.Context)
				eng, _ := p.Args["engagementId"].(string)
				status, _ := p.Args["status"].(string)
				sev, _ := p.Args["severity"].(string)
				docs, err := s.listDocs(p.Context, pr, "findings", eng)
				if err != nil {
					return nil, errors.New("could not list findings")
				}
				items := make([]map[string]any, 0, len(docs))
				for _, d := range docs {
					if status != "" && fmt.Sprint(d.JSON["status"]) != status {
						continue
					}
					if sev != "" && fmt.Sprint(d.JSON["severity"]) != sev {
						continue
					}
					items = append(items, d.JSON)
				}
				return items, nil
			},
		},
		"runs": &graphql.Field{
			Type: jsonScalar,
			Args: graphql.FieldConfigArgument{
				"engagementId": &graphql.ArgumentConfig{Type: graphql.String},
			},
			Resolve: func(p graphql.ResolveParams) (any, error) {
				pr := principalFrom(p.Context)
				eng, _ := p.Args["engagementId"].(string)
				docs, err := s.listDocs(p.Context, pr, "runs", eng)
				if err != nil {
					return nil, errors.New("could not list runs")
				}
				items := make([]map[string]any, 0)
				for _, d := range docs {
					if isRunDoc(d) {
						items = append(items, d.JSON)
					}
				}
				return items, nil
			},
		},
		"graph": &graphql.Field{
			Type: jsonScalar,
			Args: graphql.FieldConfigArgument{
				"engagementId": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
			},
			Resolve: func(p graphql.ResolveParams) (any, error) {
				pr := principalFrom(p.Context)
				g, err := s.buildGraph(p.Context, pr, fmt.Sprint(p.Args["engagementId"]))
				if err != nil {
					if errors.Is(err, store.ErrNotFound) {
						return nil, errors.New("engagement not found")
					}
					return nil, errors.New("could not build graph")
				}
				return g, nil
			},
		},
		"summary": &graphql.Field{
			Type: jsonScalar,
			Args: graphql.FieldConfigArgument{
				"engagementId": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
			},
			Resolve: func(p graphql.ResolveParams) (any, error) {
				pr := principalFrom(p.Context)
				engID := fmt.Sprint(p.Args["engagementId"])
				if _, ok := s.loadDoc(p.Context, pr, "engagements", engID); !ok {
					return nil, errors.New("engagement not found")
				}
				byStatus := map[string]int{}
				findings, _ := s.listDocs(p.Context, pr, "findings", engID)
				for _, f := range findings {
					st := fmt.Sprint(f.JSON["status"])
					if st == "" || st == "<nil>" {
						st = "UNKNOWN"
					}
					byStatus[st]++
				}
				runs, _ := s.listDocs(p.Context, pr, "runs", engID)
				runCount := 0
				for _, r := range runs {
					if isRunDoc(r) {
						runCount++
					}
				}
				return map[string]any{
					"engagement_id":      engID,
					"runs":               runCount,
					"findings_total":     len(findings),
					"findings_by_status": byStatus,
				}, nil
			},
		},
	}
	query := graphql.NewObject(graphql.ObjectConfig{Name: "Query", Fields: fields})
	return graphql.NewSchema(graphql.SchemaConfig{Query: query})
}

// queryDepth returns the maximum selection-set nesting depth. It ignores
// strings, block strings and comments. This is a simple upper bound for the
// read-only query schema.
func queryDepth(query string) int {
	depth, maxDepth := 0, 0
	inString, inBlock, inComment := false, false, false
	escaped := false
	for i := 0; i < len(query); i++ {
		c := query[i]
		if inComment {
			if c == '\n' {
				inComment = false
			}
			continue
		}
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if inBlock {
			if c == '"' && i+2 < len(query) && query[i+1] == '"' && query[i+2] == '"' {
				inBlock = false
				i += 2
			}
			continue
		}
		switch c {
		case '#':
			inComment = true
		case '"':
			if i+2 < len(query) && query[i+1] == '"' && query[i+2] == '"' {
				inBlock = true
				i += 2
			} else {
				inString = true
			}
		case '{':
			depth++
			if depth > maxDepth {
				maxDepth = depth
			}
		case '}':
			if depth > 0 {
				depth--
			}
		}
	}
	return maxDepth
}

type graphqlRequest struct {
	Query         string         `json:"query"`
	Variables     map[string]any `json:"variables"`
	OperationName string         `json:"operationName"`
}

func (s *Server) handleGraphQL(w http.ResponseWriter, r *http.Request) {
	var req graphqlRequest
	if err := decodeJSON(w, r, &req, graphqlMaxBytes); err != nil {
		writeDecodeError(w, err)
		return
	}
	q := strings.TrimSpace(req.Query)
	if q == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "query is required")
		return
	}
	if len(q) > graphqlMaxBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "QUERY_TOO_LARGE", "query exceeds the size limit")
		return
	}
	lower := strings.ToLower(q)
	if strings.HasPrefix(lower, "mutation") || strings.HasPrefix(lower, "subscription") {
		writeError(w, http.StatusBadRequest, "MUTATIONS_NOT_ALLOWED", "the GraphQL endpoint is read-only")
		return
	}
	if d := queryDepth(q); d > graphqlMaxDepth {
		writeError(w, http.StatusBadRequest, "QUERY_TOO_DEEP", fmt.Sprintf("query depth %d exceeds limit %d", d, graphqlMaxDepth))
		return
	}
	schema, err := s.graphqlSchema()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not build GraphQL schema")
		return
	}
	result := graphql.Do(graphql.Params{
		Schema:         schema,
		RequestString:  q,
		VariableValues: req.Variables,
		OperationName:  req.OperationName,
		Context:        r.Context(),
	})
	resp := map[string]any{"data": result.Data}
	if len(result.Errors) > 0 {
		errs := make([]map[string]any, 0, len(result.Errors))
		for _, e := range result.Errors {
			errs = append(errs, map[string]any{"message": e.Message})
		}
		resp["errors"] = errs
	}
	raw, _ := json.Marshal(resp)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}
