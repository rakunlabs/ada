// Package reqpath gives the request path the way ada.Mux matches it.
//
// It mirrors ada.RoutingPath. middleware/auth does not import the root
// module, so the few lines are kept here; the tests pin the two together.
package reqpath

import (
	"net/http"
	"net/url"
	"strings"
)

// Of returns the decoded request path, except that an encoded slash stays
// "%2F" so it remains part of its segment, as ada.Mux routes it.
//
// Path-based policy must use this rather than r.URL.Path: for
// GET /users/a%2Fb the router runs /users/{id} with id "a/b", while
// r.URL.Path is "/users/a/b", which a "/users/*" rule would not cover.
func Of(r *http.Request) string {
	u := r.URL
	if u.RawPath == "" || !strings.Contains(strings.ToUpper(u.RawPath), "%2F") {
		return u.Path
	}

	if decoded, err := url.PathUnescape(u.RawPath); err != nil || decoded != u.Path {
		return u.Path
	}

	raw := u.RawPath

	var b strings.Builder
	b.Grow(len(raw))

	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' || i+2 >= len(raw) {
			b.WriteByte(raw[i])

			continue
		}

		c := unhex(raw[i+1])<<4 | unhex(raw[i+2])
		if c == '/' {
			b.WriteString("%2F")
		} else {
			b.WriteByte(c)
		}

		i += 2
	}

	return b.String()
}

func unhex(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10
	}

	return 0
}
