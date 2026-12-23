// Copyright Nexthop Systems Inc.
// SPDX-License-Identifier: Apache-2.0

// Package provenance is where every file in the tree that somebody else wrote
// came from, and what it may be kept under. Two gates read it: the one holding
// the tree to that list, and the one holding every source file to a license
// identifier.
package provenance

// Owner is who holds the copyright in what this project wrote.
const Owner = "Nexthop Systems Inc."

// OwnLicense is the license this tree is under.
const OwnLicense = "Apache-2.0"

// GoHeader is the two lines a Go file this project writes opens with: its
// copyright and the license expression it is under.
func GoHeader(license string) string {
	return "// Copyright " + Owner + "\n// SPDX-License-Identifier: " + license + "\n"
}

// Entry is one file held in the tree, and what it may be kept under.
type Entry struct {
	Path    string
	License string
	Source  string
}

// The licenses a data file may carry beyond what code may. Code is held to
// the list the dependency check uses; a document or a table of data may also
// be dedicated to the public domain, published under an attribution license,
// or published under terms of its own.
const (
	// Ours is a file this project wrote, or produced by running a tool, and
	// holds under its own license.
	Ours = "ours"
	// PublicDomain is a work of the United States government.
	PublicDomain = "LicenseRef-public-domain"
	// CWETerms is the terms MITRE publishes the weakness catalog under,
	// which allow reproduction with attribution.
	CWETerms = "LicenseRef-CWE-terms-of-use"
)

// Held is every file in the tree that somebody else wrote, or that this
// project produced by running somebody else's tool, and what it may be kept
// under.
//
// A file lands here by being a fixture, by carrying somebody else's copyright
// or license statement, by saying `NOTICE` records it, or by being named in
// `NOTICE`. Each of those is found in the tree and then looked for here, so a
// file copied in without a line here fails the gate rather than waiting for a
// review to notice it.
//
// The license is what the file's source states, in the spelling SPDX gives
// it. Where no SPDX identifier exists the reference names the terms instead.
var Held = []Entry{
	// The SPDX examples, in both versions where there is a pair. The
	// spdx-examples repository states CC0-1.0 for its documents; the sample
	// source beside them is GPL-3.0-or-later and is not taken.
	{"internal/sbom/testdata/rust-app.spdx.json", "CC0-1.0", "https://github.com/spdx/spdx-examples"},
	{"internal/sbom/testdata/rust-app.spdx3.json", "CC0-1.0", "https://github.com/spdx/spdx-examples"},
	{"internal/sbom/testdata/maven-app.spdx.json", "CC0-1.0", "https://github.com/spdx/spdx-examples"},
	{"internal/sbom/testdata/maven-app.spdx3.json", "CC0-1.0", "https://github.com/spdx/spdx-examples"},
	{"internal/sbom/testdata/acme-app.spdx3.json", "CC0-1.0", "https://github.com/spdx/spdx-examples"},
	{"internal/sbom/testdata/appbom.spdx3.json", "CC0-1.0", "https://github.com/spdx/spdx-examples"},
	{"internal/sbom/testdata/suse-su-2026_0005-1.json", "CC-BY-4.0",
		"https://ftp.suse.com/pub/projects/security/csaf/"},

	// Real SBOMs from producers the other fixtures do not cover. Each states
	// its data license as CC0-1.0, or comes from a repository licensed as
	// given; internal/sbom/testdata/README.md says what shape each is kept for.
	{"internal/sbom/testdata/tern-photon-image.spdx.json", "CC0-1.0", "https://github.com/tern-tools/tern"},
	{"internal/sbom/testdata/sbom-tool-linux.spdx.json", "CC0-1.0",
		"https://github.com/microsoft/sbom-tool/releases/tag/v4.1.5"},
	{"internal/sbom/testdata/apko-wolfi-image.spdx.json", "CC0-1.0", "https://images.chainguard.dev/directory/image/python"},
	{"internal/sbom/testdata/oe-linked.spdx.json", "CC0-1.0",
		"https://github.com/OpenChain-Project/Telco-WG/tree/main/tools/openchain_telco_sbom_validator/testing/linked-sboms-01"},
	{"internal/sbom/testdata/sbom-tool-hello.spdx3.json", "CC0-1.0", "https://github.com/spdx/spdx-examples"},
	{"internal/sbom/testdata/maven-dropwizard.cdx.json", "CC0-1.0", "https://github.com/CycloneDX/bom-examples"},
	{"internal/sbom/testdata/maven-dropwizard.cdx.xml", "CC0-1.0", "https://github.com/CycloneDX/bom-examples"},
	{"internal/sbom/testdata/saasbom-services.cdx.json", "CC0-1.0", "https://github.com/CycloneDX/bom-examples"},
	{"internal/sbom/testdata/trivy-ubuntu.cdx.json", "BSD-3-Clause",
		"https://github.com/DefectDojo/django-DefectDojo/blob/master/unittests/scans/cyclonedx/issue_9277.json"},
	{"internal/sbom/testdata/snyk-juice-shop.cdx.json", "MIT",
		"https://github.com/pickford-snyk/orca-juice-shop/blob/main/juice-shop-sbom.json"},
	// Real analyzer output for producers the reader's own runs do not cover;
	// internal/sarif/testdata/README.md says what each is kept for.
	{"internal/sarif/testdata/clangtidy-artemis.sarif", "MIT",
		"https://github.com/ls1intum/Artemis/blob/8f9d42bc1ddc83f932f34e68f0b6df061c0349af/src/test/resources/test-data/static-code-analysis/reports/clang-tidy.sarif"},
	{"internal/sarif/testdata/codeql2150-cpp.sarif", "MIT",
		"https://github.com/shellphish/artiphishell/blob/d5fcf7a2098cbde97e815b0aec5fe15edc24d096/components/codeql/examples/sample-report.sarif"},
	{"internal/sbom/testdata/scout-python-image.spdx.json.xz", "CC0-1.0", "https://hub.docker.com/_/python"},
	{"internal/sbom/testdata/github-dependency-graph.spdx.json.xz", "CC0-1.0",
		"https://api.github.com/repos/grafana/loki/dependency-graph/sbom"},

	// FIRST's reference calculator for CVSS version 4: its table of class
	// scores transcribed, and the scores it answers for a corpus of vectors.
	{"internal/cvss/cvss4.go", "BSD-2-Clause", "https://github.com/FIRSTdotorg/cvss-v4-calculator"},
	{"internal/cvss/testdata/cvss4-scores.txt", "BSD-2-Clause",
		"https://github.com/FIRSTdotorg/cvss-v4-calculator"},
	// Ratings as the National Vulnerability Database publishes them, a work
	// of the United States government.
	{"internal/cvss/testdata/cvss4-published.txt", PublicDomain, "https://nvd.nist.gov"},

	// The weakness catalog's names and hierarchy, generated from what MITRE
	// publishes.
	{"internal/weakness/names.go", CWETerms, "https://cwe.mitre.org/about/termsofuse.html"},
	{"internal/weakness/lineage.go", CWETerms, "https://cwe.mitre.org/about/termsofuse.html"},

	// The names of one product in the National Vulnerability Database,
	// generated from purl2cpe and from the database's CPE dictionary, a work
	// of the United States government.
	{"internal/cpename/names.txt", "MIT", "https://github.com/scanoss/purl2cpe"},

	// The SPDX License List's identifiers and names, without its texts. The
	// list is part of the SPDX specification, whose license names CC-BY-3.0
	// and, for contributions since 2021, the Community Specification License,
	// which asks for the name, the version and the source NOTICE gives.
	{"internal/spdxlicense/list.txt", "Community-Spec-1.0 AND CC-BY-3.0", "https://github.com/spdx/license-list-data"},

	// Version-ordering suites, taken whole from the project defining each
	// ordering.
	{"internal/vercmp/pypi_test.go", "Apache-2.0 OR BSD-2-Clause", "https://github.com/pypa/packaging"},
	{"internal/vercmp/maven_test.go", "Apache-2.0", "https://github.com/apache/maven"},
	{"internal/vercmp/nuget_test.go", "Apache-2.0", "https://github.com/NuGet/NuGet.Client"},

	// Written here, or produced here by running a tool over something this
	// project builds or a public image. The fixture READMEs say which.
	{"internal/httpapi/testdata/chart-requests.json", Ours, ""},
	{"internal/httpapi/testdata/chart-requests-v0.15.0.json", Ours, ""},
	{"internal/httpapi/triageapi/testdata/code-chart-requests.json", Ours, ""},
	{"internal/httpapi/triageapi/testdata/code-chart-requests-v0.15.0.json", Ours, ""},
	{"internal/uploadclient/testdata/clang18-a.plist", Ours, ""},
	{"internal/uploadclient/testdata/clang18-b.plist", Ours, ""},
	{"internal/uploadclient/testdata/cppcheck222.xml", Ours, ""},
	{"internal/uploadclient/testdata/endings/.gitattributes", Ours, ""},
	{"internal/uploadclient/testdata/endings/auto.c", Ours, ""},
	{"internal/uploadclient/testdata/endings/crlf.c", Ours, ""},
	{"internal/uploadclient/testdata/endings/lf.c", Ours, ""},
	{"internal/sarif/testdata/clang18-a.sarif", Ours, ""},
	{"internal/sarif/testdata/clang18-b.sarif", Ours, ""},
	{"internal/sarif/testdata/cppcheck222.sarif", Ours, ""},
	{"internal/sarif/testdata/sonic-cppcheck.sarif", Ours, ""},
	{"internal/sarif/testdata/src/a.c", Ours, ""},
	{"internal/sarif/testdata/src/b.c", Ours, ""},
	{"internal/sarif/testdata/src/include/shared.h", Ours, ""},
	{"internal/sbom/testdata/advisory-named-products.csaf.json", Ours, ""},
	{"internal/sbom/testdata/advisory-opaque-products.csaf.json", Ours, ""},
	{"internal/sbom/testdata/advisory-platform-packages.csaf.json", Ours, ""},
	{"internal/sbom/testdata/advisory-recommended.csaf.json", Ours, ""},
	{"internal/sbom/testdata/alpine-image.spdx.json", Ours, ""},
	{"internal/sbom/testdata/build-fragment.cdx.json", Ours, ""},
	{"internal/sbom/testdata/gomod-app.cdx.json", Ours, ""},
	{"internal/sbom/testdata/image.cdx.json", Ours, ""},
	{"internal/sbom/testdata/image.cdx.xml", Ours, ""},
	{"internal/sbom/testdata/openpsirt-image.cdx.json", Ours, ""},
	{"internal/sbom/testdata/producer-paths.txt", Ours, ""},
	{"internal/sbom/testdata/suppression-from-patch.openvex.json", Ours, ""},
	{"internal/sbom/testdata/supplier-product-inside.csaf.json", Ours, ""},
	{"internal/sbom/testdata/supplier-product-inside.openvex.json", Ours, ""},
	{"internal/sbom/testdata/switch-image.cdx.json.xz", Ours, ""},
	{"internal/sbom/testdata/switch-image-mellanox.cdx.json.xz", Ours, ""},
	{"internal/sbom/testdata/switch-image-20261117.cdx.json.xz", Ours, ""},
	{"internal/sbom/testdata/switch-image-mellanox-20261118.cdx.json.xz", Ours, ""},
	{"internal/sbom/testdata/switch-image-20261205.cdx.json.xz", Ours, ""},
	{"internal/sbom/testdata/switch-image-mellanox-20261204.cdx.json.xz", Ours, ""},
	{"internal/scanner/testdata/grype-output.json", Ours, ""},
	{"internal/scanner/testdata/grype-known-exploited.json", Ours, ""},
	{"testdata/link-schemes.json", Ours, ""},
	{"testdata/scope-words.json", Ours, ""},
	{"testdata/xss-corpus.json", Ours, ""},
	// An SPDX document written inline as a test's input, whose data license
	// is the one the format requires every document to state.
	{"internal/sbom/spdx_test.go", Ours, ""},
	{"internal/sbom/image_test.go", Ours, ""},
	{"internal/httpapi/scansapi/scans_test.go", Ours, ""},

	// The programs that write this tree's own header, which spell the
	// identifier they write.
	{"internal/tools/spdx/main.go", Ours, ""},
	{"internal/tools/spdx/main_test.go", Ours, ""},
}
