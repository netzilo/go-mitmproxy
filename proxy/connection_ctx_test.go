package proxy

import (
	"context"
	"net/http"
	"testing"
)

func TestConnContextFrom(t *testing.T) {
	cc := &ConnContext{}
	if ConnContextFrom(context.Background()) != nil {
		t.Fatal("a context of no connection")
	}
	ctx := context.WithValue(context.Background(), connContextKey, cc)
	if ConnContextFrom(ctx) != cc {
		t.Fatal("a request's or dial's context")
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://example.com/", nil)
	if ConnContextFrom(context.WithValue(context.Background(), proxyReqCtxKey, req)) != cc {
		t.Fatal("an upstream request's context: its client request's connection")
	}
}
