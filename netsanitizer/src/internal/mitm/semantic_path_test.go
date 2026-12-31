package mitm

import "testing"

func TestSemanticPathExcluded(t *testing.T) {
	cases := []struct {
		spec string
		path string
		want bool
	}{
		{"", "/api/list", false},
		{"/api/config", "/api/config", true},
		{"/api/config", "/api/config/extra", true},
		{"/api/config", "/api/configuration", true},
		{"/api/config", "/other", false},
		{"/api/*", "/api/list", true},
		{"/api/*", "/other", false},
		{"/graphql,/api/*", "/graphql", true},
	}
	for _, c := range cases {
		if got := semanticPathExcluded(c.spec, c.path); got != c.want {
			t.Fatalf("spec=%q path=%q got=%v want=%v", c.spec, c.path, got, c.want)
		}
	}
}
