// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package adminapi_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/graph"
	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// ownPackagesOf is the prefixes the product listing says a product names as
// its own packages, nil where the listing leaves them out as unset.
func ownPackagesOf(t *testing.T, r *httpapitest.Reach, product string) []string {
	t.Helper()
	var listed struct {
		Items []struct {
			Name        string   `json:"name"`
			OwnPackages []string `json:"own_packages"`
		} `json:"items"`
	}
	httpapitest.Read(t, r, "admin", "/v1/products", &listed)
	for _, one := range listed.Items {
		if one.Name == product {
			return one.OwnPackages
		}
	}
	t.Fatalf("%s is not listed", product)
	return nil
}

func TestAProductsOwnPackagesAreStoredFoldedAndOnce(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		done(t, r, http.MethodPut, "/v1/products/mine/own-packages",
			`{"prefixes":[" PKG:deb/SONiC/","pkg:deb/sonic/","","pkg:rpm/acme/acme-*"]}`)
		if got, want := ownPackagesOf(t, r, "mine"), []string{"pkg:deb/sonic/", "pkg:rpm/acme/acme-*"}; !slices.Equal(got, want) {
			t.Errorf("stored %q, want %q", got, want)
		}
		done(t, r, http.MethodPut, "/v1/products/mine/own-packages", `{"prefixes":[]}`)
		if got := ownPackagesOf(t, r, "mine"); got == nil || len(got) != 0 {
			t.Errorf("an empty list reads back as %#v, want an empty list", got)
		}
	})
}

func TestAPrefixNamingNoOperatingSystemPackageIsRefused(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		for _, sent := range []string{
			"pkg:pypi/urllib3",
			"sonic",
			"pkg:deb",
			"pkg:deb/" + strings.Repeat("a", 600),
		} {
			got := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/products/mine/own-packages",
				`{"prefixes":["`+sent+`"]}`)
			if got.Code != http.StatusUnprocessableEntity {
				t.Errorf("%.40q answered %d, want 422: %s", sent, got.Code, got.Body.String())
			}
		}
		if got := ownPackagesOf(t, r, "mine"); got != nil {
			t.Errorf("a refused prefix was stored: %q", got)
		}
	})
}

func TestAPrefixHoldingASpaceOrLineBreakIsRefused(t *testing.T) {
	// Prefixes are stored one to a line, so a line break inside one would read
	// back as a second prefix nothing checked.
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		for _, sent := range []string{`pkg:deb/acme/\npkg:pypi/`, `pkg:deb/acme/ pkg:pypi/`, `pkg:deb/acme/\tx`} {
			got := httpapitest.AsPerson(t, r, "admin", http.MethodPut, "/v1/products/mine/own-packages",
				`{"prefixes":["`+sent+`"]}`)
			if got.Code != http.StatusUnprocessableEntity {
				t.Errorf("%q answered %d, want 422: %s", sent, got.Code, got.Body.String())
			}
		}
		if got := ownPackagesOf(t, r, "mine"); got != nil {
			t.Errorf("a refused prefix was stored: %q", got)
		}
	})
}

func TestAProductsOwnPackagesAreUnsetUntilStatedAndUnsetAgainApartFromNone(t *testing.T) {
	httpapitest.TwoReach(t, func(t *testing.T, r *httpapitest.Reach) {
		if got := ownPackagesOf(t, r, "mine"); got != nil {
			t.Fatalf("a new product names %#v, want them unset", got)
		}
		done(t, r, http.MethodPut, "/v1/products/mine/own-packages", `{"prefixes":[]}`)
		if got := ownPackagesOf(t, r, "mine"); got == nil {
			t.Errorf("naming none reads back as unset")
		}
		done(t, r, http.MethodDelete, "/v1/products/mine/own-packages", "")
		if got := ownPackagesOf(t, r, "mine"); got != nil {
			t.Errorf("unsetting left %#v", got)
		}
		if got := httpapitest.AsPerson(t, r, "private", http.MethodDelete, "/v1/products/mine/own-packages", ""); got.Code != http.StatusForbidden {
			t.Errorf("somebody who administers nothing unset them: %d", got.Code)
		}
	})
}

func TestAProductsPackageNamespacesAreReadFromItsMostRecentBuild(t *testing.T) {
	httpapitest.EachReach(t, func(t *testing.T, r *httpapitest.Reach) {
		type namespace struct {
			Prefix     string `json:"prefix"`
			Components int    `json:"components"`
		}
		read := func(who string) (int, []namespace) {
			t.Helper()
			path := "/v1/products/mine/own-packages/namespaces"
			answered := httpapitest.AsPerson(t, r, who, http.MethodGet, path, "")
			if answered.Code != http.StatusOK {
				return answered.Code, nil
			}
			var got struct {
				Items []namespace `json:"items"`
			}
			httpapitest.Read(t, r, who, path, &got)
			return answered.Code, got.Items
		}
		if code, got := read("admin"); code != http.StatusOK || len(got) != 0 {
			t.Errorf("with no build the namespaces are %d %+v, want none", code, got)
		}
		r.Scan(t, "namespaces", graph.Snapshot{
			Root: httpapitest.SeededRoot,
			Components: []graph.Described{
				{Purl: "pkg:deb/debian/libc6@2.36", Name: "libc6", Version: "2.36"},
				{Purl: "pkg:deb/Debian/zlib1g@1.2", Name: "zlib1g", Version: "1.2"},
				{Purl: "pkg:deb/sonic/sonic-utilities@1.2", Name: "sonic-utilities", Version: "1.2"},
				{Purl: "pkg:rpm/acme/acme-agent@1.0", Name: "acme-agent", Version: "1.0"},
				{Purl: "pkg:deb/orphan@1.0", Name: "orphan", Version: "1.0"},
				{Purl: "pkg:pypi/click@8.0.0", Name: "click", Version: "8.0.0"},
			},
		}, nil)
		want := []namespace{{"pkg:deb/debian/", 2}, {"pkg:deb/sonic/", 1}, {"pkg:rpm/acme/", 1}}
		if code, got := read("admin"); code != http.StatusOK || !slices.Equal(got, want) {
			t.Errorf("the namespaces are %d %+v, want %+v", code, got, want)
		}
		for _, who := range []string{"private", "outsider"} {
			if code, _ := read(who); code != http.StatusForbidden {
				t.Errorf("%s was answered %d, want 403", who, code)
			}
		}
	})
}
