// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

package adminapi_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/nexthop-ai/openpsirt/internal/httpapi/httpapitest"
)

// ownPackagesOf is the prefixes the product listing says a product names as
// its own packages.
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
		if got := ownPackagesOf(t, r, "mine"); len(got) != 0 {
			t.Errorf("an empty list left %q", got)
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
		if got := ownPackagesOf(t, r, "mine"); len(got) != 0 {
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
		if got := ownPackagesOf(t, r, "mine"); len(got) != 0 {
			t.Errorf("a refused prefix was stored: %q", got)
		}
	})
}
