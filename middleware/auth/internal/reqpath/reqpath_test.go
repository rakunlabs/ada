package reqpath

import (
	"net/http/httptest"
	"testing"
)

// The expectations match ada's routingPath; a change there must land here.
func TestOf(t *testing.T) {
	for _, tc := range []struct{ target, want string }{
		{"/users/a", "/users/a"},
		{"/users/a%2Fb", "/users/a%2Fb"},
		{"/users/a%2fb", "/users/a%2Fb"},
		{"/api/public%2Fx", "/api/public%2Fx"},
		{"/caf%C3%A9/x%2Fy", "/café/x%2Fy"},
		{"/100%25/a%2Fb", "/100%/a%2Fb"},
		{"/x/%2E%2E%2F%2E%2E", "/x/..%2F.."},
		{"/x/%252F", "/x/%2F"},
		{"/caf%C3%A9", "/café"},
	} {
		if got := Of(httptest.NewRequest("GET", tc.target, nil)); got != tc.want {
			t.Errorf("Of(%s) = %q, want %q", tc.target, got, tc.want)
		}
	}
}
