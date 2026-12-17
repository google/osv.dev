package purl

import (
	"strconv"
	"strings"

	"github.com/ossf/osv-schema/bindings/go/osvconstants"
	"github.com/package-url/packageurl-go"
)

var debianCodenames = map[string]string{
	"1.1": "buzz",
	"1.2": "rex",
	"1.3": "bo",
	"2":   "hamm",
	"2.1": "slink",
	"2.2": "potato",
	"3":   "woody",
	"3.1": "sarge",
	"4":   "etch",
	"5":   "lenny",
	"6":   "squeeze",
	"7":   "wheezy",
	"8":   "jessie",
	"9":   "stretch",
	"10":  "buster",
	"11":  "bullseye",
	"12":  "bookworm",
	"13":  "trixie",
	"14":  "forky",
	"15":  "duke",
}

var debianVersions = map[string]string{}

//nolint:gochecknoinits // init is used here to register the ecosystem with the global PURL registry.
func init() {
	// Invert the map for reverse lookup
	for version, codename := range debianCodenames {
		debianVersions[codename] = version
	}

	registerGenerator(osvconstants.EcosystemDebian, generatorFunc(debianGenerator))
	registerParser("deb", "debian", parserFunc(debianParser))
}

func debianGenerator(ecosystem, packageName string) (packageurl.PackageURL, error) {
	var qualifiers packageurl.Qualifiers

	if strings.Contains(ecosystem, ":") {
		parts := strings.SplitN(ecosystem, ":", 2)
		version := parts[1]
		if codename, ok := debianCodenames[version]; ok {
			qualifiers = append(qualifiers, packageurl.Qualifier{Key: "distro", Value: codename})
		} else {
			// Fallback to using the version number directly
			qualifiers = append(qualifiers, packageurl.Qualifier{Key: "distro", Value: version})
		}
	}

	// Add static qualifiers
	qualifiers = append(qualifiers, packageurl.Qualifier{Key: "arch", Value: "source"})

	return *packageurl.NewPackageURL("deb", "debian", packageName, "", qualifiers, ""), nil
}

func debianParser(purl packageurl.PackageURL) (string, string, error) {
	ecosystem := "Debian"

	for _, q := range purl.Qualifiers {
		if q.Key == "distro" {
			ecosystem = "Debian:" + debianReleaseFromDistro(q.Value)
		}
	}

	return purl.Name, ecosystem, nil
}

// debianReleaseFromDistro leniently maps a PURL distro qualifier value to the
// Debian release used in the OSV ecosystem (e.g. "11" for "Debian:11").
// Accepted forms include codenames ("bullseye"), release numbers ("11"),
// point releases of Debian 7 and later ("11.6") and the "debian-" prefixed
// forms emitted by SBOM tools such as Syft and Trivy ("debian-11",
// "debian-11.6"). Any other value is returned unchanged (after lowercasing and
// prefix stripping).
func debianReleaseFromDistro(distro string) string {
	distroVal := strings.TrimPrefix(strings.ToLower(distro), "debian-")

	// Codename, e.g. distro=bullseye.
	if version, ok := debianVersions[distroVal]; ok {
		return version
	}
	// Known release number, e.g. distro=11 (or distro=3.1 for older releases).
	if _, ok := debianCodenames[distroVal]; ok {
		return distroVal
	}
	// Point release, e.g. distro=11.6 -> 11. Only Debian 7 and later use
	// MAJOR.MINOR for point releases; before that, values such as 4.0 or 3.1
	// name a release themselves and are passed through unchanged.
	if major, _, found := strings.Cut(distroVal, "."); found {
		if n, err := strconv.Atoi(major); err == nil && n >= 7 {
			if _, ok := debianCodenames[major]; ok {
				return major
			}
		}
	}

	// Fallback to using the value directly.
	return distroVal
}
