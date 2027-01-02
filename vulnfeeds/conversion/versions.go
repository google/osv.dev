// Copyright 2021 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package conversion provides utilities for working with CVEs and version information.
package conversion

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/google/osv.dev/vulnfeeds/git"
	"github.com/google/osv.dev/vulnfeeds/models"
	"github.com/knqyf263/go-cpe/naming"
)

var (
	invalidRepoRegex = regexp.MustCompile(models.InvalidRepoRegex)
	gitSHA1Regex     = regexp.MustCompile("^[0-9a-f]{7,40}")
)

// RefTagDenyList contains reference tags that have been found to contain completely unrelated
// repositories and can be misleading as to the software's true repository,
// Currently not used for this purpose due to undesired false positives
// reducing the number of valid records successfully converted.
var RefTagDenyList = []string{
	// "Exploit",
	// "Third Party Advisory",
	"Broken Link", // Actively ignore these though.
}

// VendorProducts known not to be Open Source software and causing
// cross-contamination of repo derivation between CVEs.
var VendorProductDenyList = []VendorProduct{
	// Causes a chain reaction of incorrect associations from CVE-2022-2068
	// {"netapp", "ontap_select_deploy_administration_utility"},
	// Causes misattribution for Python, e.g. CVE-2022-26488
	// {"netapp", "active_iq_unified_manager"},
	// Causes misattribution for OpenSSH, e.g. CVE-2021-28375
	// {"netapp", "cloud_backup"},
	// Three strikes and the entire netapp vendor is out...
	{"netapp", ""},
	// [CVE-2021-28957]: Incorrectly associates with github.com/lxml/lxml
	{"oracle", "zfs_storage_appliance_kit"},
	{"gradle", "enterprise"}, // The OSS repo gets mis-attributed via CVE-2020-15767
	{"qualcomm", ""},         // firmware out of scope
	{"linux", "linux_kernel"},
}

type VendorProduct struct {
	Vendor  string
	Product string
}
type VendorProductToRepoMap map[VendorProduct][]string
type VPRepoCache struct {
	sync.RWMutex

	m VendorProductToRepoMap
}

func NewVPRepoCache() *VPRepoCache {
	return &VPRepoCache{
		m: make(VendorProductToRepoMap),
	}
}

func (c *VPRepoCache) Get(vp VendorProduct) ([]string, bool) {
	c.RLock()
	defer c.RUnlock()
	if c.m == nil {
		return nil, false
	}
	repos, ok := c.m[vp]

	return repos, ok
}

func (c *VPRepoCache) Set(vp VendorProduct, repos []string) {
	c.Lock()
	defer c.Unlock()
	if c.m == nil {
		c.m = make(VendorProductToRepoMap)
	}
	c.m[vp] = repos
}

// Rewrites known GitWeb URLs to their base repository.
func repoGitWeb(parsedURL *url.URL) (string, error) {
	// These repos seem to only be cloneable over git:// not https://
	//
	// The frontend code needs to be taught how to rewrite these back to
	// something clickable for humans.
	//
	var gitProtocolHosts = []string{
		"git.code-call-cc.org",
		"git.gnupg.org",
		"git.infradead.org",
	}
	params := strings.FieldsFunc(parsedURL.RawQuery, func(r rune) bool { return r == ';' || r == '&' })
	for _, param := range params {
		if !strings.HasPrefix(param, "p=") {
			continue
		}
		repo, err := url.JoinPath(strings.TrimSuffix(strings.TrimSuffix(parsedURL.Path, "/gitweb.cgi"), "cgi-bin"), strings.Split(param, "=")[1])
		if err != nil {
			return "", err
		}
		if slices.Contains(gitProtocolHosts, parsedURL.Hostname()) {
			return fmt.Sprintf("git://%s%s", parsedURL.Hostname(), repo), nil
		}

		return fmt.Sprintf("https://%s%s", parsedURL.Hostname(), repo), nil
	}

	return "", fmt.Errorf("unsupported GitWeb URL: %s", parsedURL.String())
}

// IsSameRepo returns true if repo1 and repo2 are for the same repository.
func IsSameRepo(repo1, repo2 string) bool {
	u1, err1 := url.Parse(repo1)
	if err1 != nil {
		return false
	}
	if isCaseInsensitiveHost(u1.Hostname()) {
		return strings.EqualFold(repo1, repo2)
	}

	return repo1 == repo2
}

// Returns the base repository URL for supported repository hosts.
func Repo(u string) (string, error) {
	r, err := repo(u)
	if err != nil {
		return "", err
	}
	parsedURL, err := url.Parse(r)
	if err == nil && isCaseInsensitiveHost(parsedURL.Hostname()) {
		return strings.ToLower(r), nil
	}

	return r, nil
}

func isCaseInsensitiveHost(host string) bool {
	host = strings.ToLower(host)
	return host == "github.com" || host == "bitbucket.org" || strings.Contains(host, "gitlab")
}

func repo(u string) (string, error) {
	var supportedHosts = []string{
		"bitbucket.org",
		"github.com",
		"gitlab.com",
		"gitlab.org",
		"opendev.org",
		"pagure.io",
		"sourceware.org",
		"xenbits.xen.org",
	}
	var supportedHostPrefixes = []string{
		"git",
		"gitlab",
	}
	parsedURL, err := url.Parse(strings.TrimSuffix(u, "/"))
	if err != nil {
		return "", err
	}

	// Disregard the repos we know we don't like (by regex).
	if invalidRepoRegex.MatchString(u) {
		return "", fmt.Errorf("%q matched invalid repo regexp", u)
	}

	for _, dr := range models.InvalidRepos {
		if strings.HasPrefix(u, dr) {
			return "", fmt.Errorf("%q found in denylist", u)
		}
	}

	if strings.ToLower(parsedURL.Hostname()) == "github.com" {
		pathParts := strings.Split(parsedURL.Path, "/")
		if len(pathParts) >= 2 && strings.ToLower(pathParts[1]) == "advisories" {
			return "", fmt.Errorf("%q is a GHSA reference link, not a repository", u)
		}
	}

	// Were we handed a base repository URL from the get go?
	if slices.Contains(supportedHosts, parsedURL.Hostname()) || slices.Contains(supportedHostPrefixes, strings.Split(parsedURL.Hostname(), ".")[0]) {
		pathParts := strings.Split(parsedURL.Path, "/")
		if len(pathParts) == 3 && !strings.Contains(parsedURL.Path, "gitweb") && parsedURL.Hostname() != "sourceware.org" {
			return fmt.Sprintf("%s://%s%s", parsedURL.Scheme,
					parsedURL.Hostname(), parsedURL.Path),
				nil
		}
		// GitLab can have a deeper structure to a repo (projects can be within nested groups)
		//nolint:staticcheck
		if len(pathParts) >= 3 && strings.HasPrefix(parsedURL.Hostname(), "gitlab.") &&
			!(strings.Contains(parsedURL.Path, "commit") ||
				strings.Contains(parsedURL.Path, "compare") ||
				strings.Contains(parsedURL.Path, "blob") ||
				strings.Contains(parsedURL.Path, "releases/tag") ||
				strings.Contains(parsedURL.Path, "releases") ||
				strings.Contains(parsedURL.Path, "tags") ||
				strings.Contains(parsedURL.Path, "security/advisories") ||
				strings.Contains(parsedURL.Path, "issues")) {
			return fmt.Sprintf("%s://%s%s", parsedURL.Scheme,
					parsedURL.Hostname(), parsedURL.Path),
				nil
		}
		if len(pathParts) == 2 && parsedURL.Hostname() == "git.netfilter.org" {
			return fmt.Sprintf("%s://%s%s", parsedURL.Scheme,
					parsedURL.Hostname(), parsedURL.Path),
				nil
		}
		if len(pathParts) > 2 && parsedURL.Hostname() == "git.ffmpeg.org" {
			return fmt.Sprintf("%s://%s/%s", parsedURL.Scheme, parsedURL.Hostname(), pathParts[2]), nil
		}
		if parsedURL.Hostname() == "sourceware.org" {
			return repoGitWeb(parsedURL)
		}
		if parsedURL.Hostname() == "git.postgresql.org" {
			// PostgreSQL's GitWeb is at a different path to its Git repo.
			parsedURL.Path = strings.Replace(parsedURL.Path, "gitweb", "git", 1)
			return repoGitWeb(parsedURL)
		}
		if strings.HasSuffix(parsedURL.Path, ".git") {
			return fmt.Sprintf("%s://%s%s", parsedURL.Scheme,
					parsedURL.Hostname(),
					parsedURL.Path),
				nil
		}
	}

	// cGit URLs are structured another way, e.g.
	// https://git.dpkg.org/cgit/dpkg/dpkg.git/commit/?id=faa4c92debe45412bfcf8a44f26e827800bb24be
	// https://git.kernel.org/cgit/linux/kernel/git/torvalds/linux.git/commit/?id=817b8b9c5396d2b2d92311b46719aad5d3339dbe
	//
	// They also sometimes have characteristics to map from a web-friendly URL to a clone-friendly repo, on a host-by-host basis.
	//
	//	https://git.kernel.org/cgit/linux/kernel/git/torvalds/linux.git [web browseable]
	//	https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git [cloneable]
	//
	//	https://git.savannah.gnu.org/cgit/emacs.git [web browseable]
	//	https://git.savannah.gnu.org/git/emacs.git [cloneable]
	//
	if strings.HasPrefix(parsedURL.Path, "/cgit") &&
		strings.HasSuffix(parsedURL.Path, "commit/") &&
		strings.HasPrefix(parsedURL.RawQuery, "id=") {
		repo := strings.TrimSuffix(parsedURL.Path, "/commit/")

		switch parsedURL.Hostname() {
		case "git.kernel.org":
			repo = strings.Replace(repo, "/cgit", "/pub/scm", 1)

		case "git.savannah.gnu.org", "git.savannah.nongnu.org", "git.musl-libc.org":
			repo = strings.Replace(repo, "/cgit", "/git", 1)
		}

		return fmt.Sprintf("%s://%s%s", parsedURL.Scheme,
			parsedURL.Hostname(), repo), nil
	}

	// Handle a Linux Kernel URL that is already cloneable and doesn't require remapping.
	if parsedURL.Hostname() == "git.kernel.org" && strings.HasPrefix(parsedURL.Path, "/pub/scm/linux/kernel/git/torvalds/linux.git") {
		return fmt.Sprintf("%s://%s%s", parsedURL.Scheme, parsedURL.Hostname(), "/pub/scm/linux/kernel/git/torvalds/linux.git"), nil
	}

	// GitWeb CGI URLs are structured very differently, and require significant translation to get a cloneable URL, e.g.
	// https://git.gnupg.org/cgi-bin/gitweb.cgi?p=libksba.git;a=commit;h=f61a5ea4e0f6a80fd4b28ef0174bee77793cf070 -> git://git.gnupg.org/libksba.git
	// https://sourceware.org/git/gitweb.cgi?p=binutils-gdb.git;h=11d171f1910b508a81d21faa087ad1af573407d8 -> git://sourceware.org/git/binutils-gdb.git
	if strings.HasSuffix(parsedURL.Path, "/gitweb.cgi") &&
		strings.HasPrefix(parsedURL.RawQuery, "p=") {
		return repoGitWeb(parsedURL)
	}

	// Variations of Git Web URLs, e.g.
	// https://git.tukaani.org/?p=xz.git;a=tags

	// starts with a supported host and querystring contains p=\*.git
	if (slices.Contains(supportedHosts, parsedURL.Hostname()) || slices.Contains(supportedHostPrefixes, strings.Split(parsedURL.Hostname(), ".")[0])) &&
		(strings.HasPrefix(parsedURL.RawQuery, "p=") && strings.Contains(parsedURL.RawQuery, ".git")) {
		return repoGitWeb(parsedURL)
	}

	// cgit.freedesktop.org is a special snowflake with enough repos to warrant special handling
	// it is a mirror of gitlab.freedesktop.org
	// https://cgit.freedesktop.org/xorg/lib/libXRes/commit/?id=c05c6d918b0e2011d4bfa370c321482e34630b17
	// https://cgit.freedesktop.org/xorg/lib/libXRes
	// http://cgit.freedesktop.org/spice/spice/refs/tags
	if parsedURL.Hostname() == "cgit.freedesktop.org" {
		if strings.HasSuffix(parsedURL.Path, "commit/") &&
			strings.HasPrefix(parsedURL.RawQuery, "id=") {
			repo := strings.TrimSuffix(parsedURL.Path, "/commit/")
			return "https://gitlab.freedesktop.org" + repo, nil
		}
		if strings.HasSuffix(parsedURL.Path, "refs/tags") {
			repo := strings.TrimSuffix(parsedURL.Path, "/refs/tags")
			return "https://gitlab.freedesktop.org" + repo, nil
		}
		if len(strings.Split(parsedURL.Path, "/")) == 4 {
			return "https://gitlab.freedesktop.org" + parsedURL.Path, nil
		}
	}

	// GitLab URLs with hyphens in them may have an arbitrary path to the final repo, e.g.
	// https://gitlab.com/mayan-edms/mayan-edms/-/commit/9ebe80595afe4fdd1e2c74358d6a9421f4ce130e
	// https://gitlab.freedesktop.org/xorg/lib/libxpm/-/commit/a3a7c6dcc3b629d7650148
	// https://gitlab.freedesktop.org/virgl/virglrenderer/-/commit/b05bb61f454eeb8a85164c8a31510aeb9d79129c
	// https://gitlab.com/qemu-project/qemu/-/commit/4367a20cc4
	// https://gitlab.com/gitlab-org/cves/-/blob/master/2022/CVE-2022-2501.json
	if strings.HasPrefix(parsedURL.Hostname(), "gitlab.") && strings.Contains(parsedURL.Path, "/-/") &&
		(strings.Contains(parsedURL.Path, "commit") ||
			strings.Contains(parsedURL.Path, "blob") ||
			strings.Contains(parsedURL.Path, "releases/tag") ||
			strings.Contains(parsedURL.Path, "releases") ||
			strings.Contains(parsedURL.Path, "tags") ||
			strings.Contains(parsedURL.Path, "security/advisories") ||
			strings.Contains(parsedURL.Path, "issues")) {
		return fmt.Sprintf("%s://%s%s", parsedURL.Scheme,
				parsedURL.Hostname(),
				strings.Split(parsedURL.Path, "/-/")[0]),
			nil
	}

	// GitHub and GitLab URLs not matching the previous e.g.
	// https://github.com/MariaDB/server/commit/b1351c15946349f9daa7e5297fb2ac6f3139e4a8
	// https://github.com/tensorflow/tensorflow/blob/master/tensorflow/core/ops/math_ops.cc
	// https://gitlab.com/mayan-edms/mayan-edms/commit/9ebe80595afe4fdd1e2c74358d6a9421f4ce130e (this assumes "two-directory" deep repos)
	//
	// This also supports GitHub tag URLs, e.g.
	// https://github.com/JonMagon/KDiskMark/releases/tag/3.1.0
	//
	// This also supports GitHub and Gitlab issue URLs, e.g.:
	// https://github.com/axiomatic-systems/Bento4/issues/755
	// https://gitlab.com/wireshark/wireshark/-/issues/18307
	//
	// This also supports GitHub Security Advisory URLs, e.g.
	// https://github.com/ballcat-projects/ballcat-codegen/security/advisories/GHSA-fv3m-xhqw-9m79

	if (parsedURL.Hostname() == "github.com" || strings.HasPrefix(parsedURL.Hostname(), "gitlab.")) &&
		(strings.Contains(parsedURL.Path, "commit") ||
			strings.Contains(parsedURL.Path, "blob") ||
			strings.Contains(parsedURL.Path, "releases/tag") ||
			strings.Contains(parsedURL.Path, "releases") ||
			strings.Contains(parsedURL.Path, "tags") ||
			strings.Contains(parsedURL.Path, "security/advisories") ||
			strings.Contains(parsedURL.Path, "issues")) {
		return fmt.Sprintf("%s://%s%s", parsedURL.Scheme,
				parsedURL.Hostname(),
				strings.Join(strings.Split(parsedURL.Path, "/")[0:3], "/")),
			nil
	}

	// GitHub pull request and comparison URLs are structured differently, e.g.
	// https://github.com/kovidgoyal/kitty/compare/v0.26.1...v0.26.2
	// https://gitlab.com/mayan-edms/mayan-edms/-/compare/development...master
	// https://git.drupalcode.org/project/views/-/compare/7.x-3.21...7.x-3.x
	if strings.Contains(parsedURL.Path, "compare") {
		return fmt.Sprintf("%s://%s%s", parsedURL.Scheme,
				parsedURL.Hostname(),
				strings.Join(strings.Split(parsedURL.Path, "/")[0:3], "/")),
			nil
	}

	// GitHub pull request URLs are structured differently, e.g.
	// https://github.com/google/osv.dev/pull/738
	if parsedURL.Hostname() == "github.com" &&
		strings.Contains(parsedURL.Path, "pull") {
		return fmt.Sprintf("%s://%s%s", parsedURL.Scheme,
				parsedURL.Hostname(),
				strings.Join(strings.Split(parsedURL.Path, "/")[0:3], "/")),
			nil
	}

	// Gitlab merge request URLs are structured differently, e.g.
	// https://gitlab.com/libtiff/libtiff/-/merge_requests/378
	if strings.HasPrefix(parsedURL.Hostname(), "gitlab.") &&
		strings.Contains(parsedURL.Path, "merge_requests") {
		return fmt.Sprintf("%s://%s%s", parsedURL.Scheme,
				parsedURL.Hostname(),
				strings.Join(strings.Split(parsedURL.Path, "/")[0:3], "/")),
			nil
	}

	// Bitbucket.org URLs are another snowflake, e.g.
	// https://bitbucket.org/ianb/pastescript/changeset/a19e462769b4
	// https://bitbucket.org/jespern/django-piston/commits/91bdaec89543/
	// https://bitbucket.org/openpyxl/openpyxl/commits/3b4905f428e1
	// https://bitbucket.org/snakeyaml/snakeyaml/pull-requests/35
	// https://bitbucket.org/snakeyaml/snakeyaml/issues/566
	// https://bitbucket.org/snakeyaml/snakeyaml/downloads/?tab=tags
	if parsedURL.Hostname() == "bitbucket.org" &&
		(strings.Contains(parsedURL.Path, "changeset") ||
			strings.Contains(parsedURL.Path, "downloads") ||
			strings.Contains(parsedURL.Path, "wiki") ||
			strings.Contains(parsedURL.Path, "issues") ||
			strings.Contains(parsedURL.Path, "security") ||
			strings.Contains(parsedURL.Path, "pull-requests") ||
			strings.Contains(parsedURL.Path, "commits")) {
		return fmt.Sprintf("%s://%s%s", parsedURL.Scheme,
				parsedURL.Hostname(),
				strings.Join(strings.Split(parsedURL.Path, "/")[0:3], "/")),
			nil
	}

	// If we get to here, we've encountered an unsupported URL.
	return "", fmt.Errorf("Repo(): unsupported URL: %s", u)
}

// isGitHubTagURL reports whether u looks like a GitHub release/tag URL (e.g. https://github.com/owner/repo/releases/tag/v1.0.0).
func isGitHubTagURL(u string) bool {
	parsedURL, err := url.Parse(u)
	if err != nil {
		return false
	}
	if parsedURL.Host != "github.com" {
		return false
	}
	dir, tag := path.Split(strings.TrimSuffix(parsedURL.Path, "/"))

	return strings.HasSuffix(dir, "tag/") && tag != ""
}

// Commit returns the commit ID, the original tag (if resolved from a release tag URL),
// and the version source from supported links.
func Commit(u string, httpClient *http.Client, cache git.RepoTagsCache) (string, string, models.VersionSource, error) {
	parsedURL, err := url.Parse(u)
	if err != nil {
		return "", "", models.VersionSourceNone, err
	}

	// "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=ee1fee900537b5d9560e9f937402de5ddc8412f3"

	// cGit URLs are structured another way, e.g.
	// https://git.dpkg.org/cgit/dpkg/dpkg.git/commit/?id=faa4c92debe45412bfcf8a44f26e827800bb24be
	// https://git.kernel.org/cgit/linux/kernel/git/torvalds/linux.git/commit/?id=817b8b9c5396d2b2d92311b46719aad5d3339dbe
	if strings.HasPrefix(parsedURL.Path, "/cgit") &&
		strings.HasSuffix(parsedURL.Path, "commit/") &&
		strings.HasPrefix(parsedURL.RawQuery, "id=") {
		return strings.Split(parsedURL.RawQuery, "=")[1], "", models.VersionSourceRefsCommit, nil
	}

	// Canonicalized git.kernel.org URLs lose /cgit in the path...
	if parsedURL.Hostname() == "git.kernel.org" &&
		strings.HasSuffix(parsedURL.Path, "commit/") &&
		strings.HasPrefix(parsedURL.RawQuery, "id=") {
		return strings.Split(parsedURL.RawQuery, "=")[1], "", models.VersionSourceRefsCommit, nil
	}

	// GitWeb cgi-bin URLs are structured another way, e.g.
	// https://git.gnupg.org/cgi-bin/gitweb.cgi?p=libksba.git;a=commit;h=f61a5ea4e0f6a80fd4b28ef0174bee77793cf070
	if strings.HasPrefix(parsedURL.Path, "/cgi-bin/gitweb.cgi") &&
		strings.Contains(parsedURL.RawQuery, "a=commit") {
		params := strings.FieldsFunc(parsedURL.RawQuery, func(r rune) bool { return r == ';' || r == '&' })
		for _, param := range params {
			if !strings.HasPrefix(param, "h=") {
				continue
			}

			return strings.Split(param, "=")[1], "", models.VersionSourceRefsCommit, nil
		}
	}

	// FFMpeg's GitWeb seems to be it's own unique snowflake, e.g.
	// https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/c94875471e3ba3dc396c6919ff3ec9b14539cd71
	if strings.HasPrefix(parsedURL.Path, "/gitweb/") && len(strings.Split(parsedURL.Path, "/")) == 5 {
		return strings.Split(parsedURL.Path, "/")[4], "", models.VersionSourceRefsCommit, nil
	}

	// GitHub and GitLab commit URLs are structured one way, e.g.
	// https://github.com/MariaDB/server/commit/b1351c15946349f9daa7e5297fb2ac6f3139e4a8
	// https://gitlab.freedesktop.org/virgl/virglrenderer/-/commit/b05bb61f454eeb8a85164c8a31510aeb9d79129c
	// https://gitlab.com/qemu-project/qemu/-/commit/4367a20cc4

	parsedURL.Path = strings.TrimSuffix(parsedURL.Path, "/")
	directory, possibleCommitHash := path.Split(parsedURL.Path)
	if strings.HasSuffix(directory, "commit/") && gitSHA1Regex.MatchString(possibleCommitHash) {
		return strings.TrimSuffix(possibleCommitHash, ".patch"), "", models.VersionSourceRefsCommit, nil
	}

	// and Bitbucket.org commit URLs are similar yet slightly different:
	// https://bitbucket.org/openpyxl/openpyxl/commits/3b4905f428e1
	//
	// Some bitbucket.org commit URLs have been observed in the wild with a trailing /, which will
	// change the behaviour of path.Split(), so normalize the path to be tolerant of this.
	if parsedURL.Host == "bitbucket.org" {
		parsedURL.Path = strings.TrimSuffix(parsedURL.Path, "/")
		directory, possibleCommitHash := path.Split(parsedURL.Path)
		if strings.HasSuffix(directory, "commits/") && gitSHA1Regex.MatchString(possibleCommitHash) {
			return possibleCommitHash, "", models.VersionSourceRefsCommit, nil
		}
	}

	// TODO(apollock): add support for resolving a GitHub PR to a commit hash

	// Support for resolving a Github tag to a commit hash
	// example: https://github.com/redis/redis/releases/tag/6.2.17
	if parsedURL.Host == "github.com" {
		dir, tag := path.Split(parsedURL.Path)
		if strings.HasSuffix(dir, "tag/") && tag != "" {
			possibleCommitHash, originalTag, err := resolveGitTag(parsedURL, u, gitSHA1Regex, httpClient, cache)
			if err != nil {
				return "", "", models.VersionSourceNone, err
			}
			if possibleCommitHash != "" {
				return possibleCommitHash, originalTag, models.VersionSourceRefsTag, nil
			}
		}
	}
	// If we get to here, we've encountered an unsupported URL.
	return "", "", models.VersionSourceNone, fmt.Errorf("Commit(): unsupported URL: %s", u)
}

func resolveGitTag(parsedURL *url.URL, u string, gitSHA1Regex *regexp.Regexp, httpClient *http.Client, cache git.RepoTagsCache) (string, string, error) {
	directory, tag := path.Split(parsedURL.Path)
	if !strings.HasSuffix(directory, "tag/") || tag == "" {
		return "", "", errors.New("no tag found")
	}
	originalTag := tag
	tag, err := git.NormalizeVersion(tag)
	if err != nil {
		return "", "", err
	}

	maybeRepoURL, err := Repo(u)
	if err != nil {
		return "", "", err
	}
	if cache != nil {
		if canonicalRepo, ok := cache.GetCanonicalLink(maybeRepoURL); ok {
			maybeRepoURL = canonicalRepo
		}
	}

	normalizedTags, err := git.NormalizeRepoTags(maybeRepoURL, cache, httpClient)
	if err != nil {
		return "", "", fmt.Errorf("failed to resolve tags for %s: %w", maybeRepoURL, err)
	}

	for t, nTag := range normalizedTags {
		if tag == t && gitSHA1Regex.MatchString(nTag.Commit) {
			return nTag.Commit, originalTag, nil
		}
	}

	return "", "", errors.New("no tag found")
}

// compareURLVersionPattern matches the side of a Git compare URL that begins
// like a version tag (an optional "v" prefix followed by a digit), as opposed
// to a branch or tag name like "development" or "master".
var compareURLVersionPattern = regexp.MustCompile(`(?i)^v?\d`)

// compareURLWildcardSuffix matches a trailing wildcard component, which
// projects like Drupal use for branches rather than versions, e.g. "3.x".
var compareURLWildcardSuffix = regexp.MustCompile(`(?i)[.-]x$`)

// ExtractVersionRangeFromCompareURL returns an introduced..fixed version
// range when u is a Git repository comparison URL with version-like tags on
// both sides, e.g.
//
//	https://github.com/JSONPath-Plus/JSONPath/compare/v9.0.0...v10.1.0
//	https://github.com/kovidgoyal/kitty/compare/v0.26.1...v0.26.2
//
// The left side is where the vulnerable range starts and the right side is
// where it is fixed, consistent with the existing assumption that reference
// links are fixes. Branch comparisons ("development...master"), commit
// comparisons ("e5dd0a3...8b4f5c2") and wildcard branches ("7.x-3.x") are
// rejected.
func ExtractVersionRangeFromCompareURL(u string) (models.RangeWithMetadata, error) {
	parsedURL, err := url.Parse(u)
	if err != nil {
		return models.RangeWithMetadata{}, err
	}

	_, comparison, found := strings.Cut(parsedURL.Path, "/compare/")
	if !found {
		return models.RangeWithMetadata{}, fmt.Errorf("not a supported comparison URL: %s", u)
	}

	comparison, err = url.PathUnescape(strings.TrimSuffix(comparison, "/"))
	if err != nil {
		return models.RangeWithMetadata{}, err
	}

	base, head, err := splitCompareSides(comparison)
	if err != nil {
		return models.RangeWithMetadata{}, err
	}

	normalizedBase, err := validateCompareSide(base)
	if err != nil {
		return models.RangeWithMetadata{}, err
	}

	normalizedHead, err := validateCompareSide(head)
	if err != nil {
		return models.RangeWithMetadata{}, err
	}

	if normalizedBase == normalizedHead {
		return models.RangeWithMetadata{}, fmt.Errorf("comparison of %q with itself in %s", base, u)
	}

	repo, err := Repo(u)
	if err != nil {
		return models.RangeWithMetadata{}, err
	}

	versionRange := BuildVersionRange(base, "", head)
	versionRange.Repo = repo

	return models.RangeWithMetadata{
		Range: versionRange,
		Metadata: models.Metadata{
			Source:   models.VersionSourceRefsCompare,
			Versions: []string{base, head},
		},
	}, nil
}

// splitCompareSides splits the comparison part of a compare URL into its two
// sides. Three-dot comparisons are the norm; two-dot ones also occur.
func splitCompareSides(comparison string) (string, string, error) {
	if base, head, found := strings.Cut(comparison, "..."); found {
		return base, head, nil
	}
	if base, head, found := strings.Cut(comparison, ".."); found {
		return base, head, nil
	}

	return "", "", fmt.Errorf("unsupported comparison: %q", comparison)
}

// validateCompareSide checks that one side of a compare URL looks like a
// version tag rather than a branch or commit, returning its normalized form.
func validateCompareSide(side string) (string, error) {
	switch {
	case side == "":
		return "", fmt.Errorf("empty side in comparison")
	case strings.Contains(side, "/"):
		return "", fmt.Errorf("side %q contains a path separator, so is not a version tag", side)
	case isLikelyGitSHA(side):
		return "", fmt.Errorf("side %q looks like a commit hash", side)
	case !compareURLVersionPattern.MatchString(side):
		return "", fmt.Errorf("side %q does not look like a version tag", side)
	case compareURLWildcardSuffix.MatchString(side):
		return "", fmt.Errorf("side %q looks like a wildcard branch", side)
	}

	normalized, err := git.NormalizeVersion(side)
	if err != nil {
		return "", fmt.Errorf("side %q is not a supported version: %w", side, err)
	}

	return normalized, nil
}

// For URLs referencing commits in supported Git repository hosts, return a cloneable AffectedCommit.
func ExtractCommitsFromRefs(references []models.Reference, httpClient *http.Client, cache git.RepoTagsCache) ([]models.AffectedCommit, error) {
	var commits []models.AffectedCommit

	for _, ref := range references {
		// (Potentially faulty) Assumption: All viable Git commit reference links are fix commits.
		ac, err := extractGitAffectedCommit(ref.URL, models.Fixed, httpClient, cache)
		if err != nil {
			if git.IsRateLimit(err) {
				return nil, err
			}

			continue
		}

		commits = append(commits, ac)
	}

	return commits, nil
}

// For URLs referencing commits in supported Git repository hosts, return a cloneable AffectedCommit.
func extractGitAffectedCommit(link string, commitType models.CommitType, httpClient *http.Client, cache git.RepoTagsCache) (models.AffectedCommit, error) {
	var ac models.AffectedCommit
	c, r, tag, source, err := ExtractGitCommit(link, httpClient, 0, cache)
	if err != nil {
		return ac, err
	}

	ac.SetRepo(r)
	ac.Source = source
	ac.OriginalTag = tag

	models.SetCommitByType(&ac, commitType, c)

	return ac, nil
}

func ExtractGitCommit(link string, httpClient *http.Client, depth int, cache git.RepoTagsCache) (string, string, string, models.VersionSource, error) {
	if depth > 10 {
		return "", "", "", models.VersionSourceNone, fmt.Errorf("max recursion depth exceeded for %s", link)
	}

	r, err := Repo(link)
	if err != nil {
		return "", "", "", models.VersionSourceNone, err
	}

	// Canonicalize GitHub release tag URLs before resolving tags so redirected repos
	// do not incur tag lookups on the old repository URL.
	if isGitHubTagURL(link) {
		possiblyDifferentLink, err := git.FindCanonicalLink(link, httpClient, cache)
		if err != nil {
			return "", "", "", models.VersionSourceNone, err
		}
		if possiblyDifferentLink != link {
			return ExtractGitCommit(possiblyDifferentLink, httpClient, depth+1, cache)
		}
		commit, tag, source, err := Commit(link, httpClient, cache)
		if err != nil {
			return "", "", "", models.VersionSourceNone, err
		}

		return commit, r, tag, source, nil
	}

	commit, tag, source, err := Commit(link, httpClient, cache)
	if err != nil {
		return "", "", "", models.VersionSourceNone, err
	}

	// If URL doesn't validate, treat it as linkrot.
	possiblyDifferentLink, err := git.FindCanonicalLink(link, httpClient, cache)
	if err != nil {
		return "", "", "", models.VersionSourceNone, err
	}

	// restart the entire extraction process when the URL changes (i.e. handle a
	// redirect to a completely different host, instead of a redirect within
	// GitHub)
	if possiblyDifferentLink != link {
		return ExtractGitCommit(possiblyDifferentLink, httpClient, depth+1, cache)
	}

	return commit, r, tag, source, nil
}

func HasVersion(validVersions []string, version string) bool {
	if len(validVersions) == 0 {
		return true
	}

	return versionIndex(validVersions, version) != -1
}

func versionIndex(validVersions []string, version string) int {
	for i, cur := range validVersions {
		if cur == version {
			return i
		}
	}

	return -1
}

func nextVersion(validVersions []string, version string) (string, error) {
	idx := versionIndex(validVersions, version)
	if idx == -1 {
		return "", fmt.Errorf("warning: %s is not a valid version", version)
	}

	idx += 1
	if idx >= len(validVersions) {
		return "", fmt.Errorf("warning: %s does not have a version that comes after", version)
	}

	return validVersions[idx], nil
}

// checkRangeOrder adds a warning note when introduced does not come before
// fixed, or comes after last_affected, in validVersions. validVersions must be
// sorted in ascending order. Versions that are not in validVersions are not
// checked, since their position is unknown.
//
// Such a range is almost always bad data. For example, introduced 1.0 and
// fixed 1.0b4 in PyPI marks every version from 1.0 on as affected, because
// 1.0b4 comes before 1.0.
func checkRangeOrder(validVersions []string, introduced, fixed, lastAffected string, metrics *models.ConversionMetrics) {
	if introduced == "" || introduced == "0" {
		return
	}
	introducedIdx := versionIndex(validVersions, introduced)
	if introducedIdx == -1 {
		return
	}
	if fixed != "" {
		if fixedIdx := versionIndex(validVersions, fixed); fixedIdx != -1 && fixedIdx <= introducedIdx {
			metrics.AddNotef("Warning: introduced version %s does not come before fixed version %s", introduced, fixed)
		}
	}
	if lastAffected != "" {
		if lastAffectedIdx := versionIndex(validVersions, lastAffected); lastAffectedIdx != -1 && lastAffectedIdx < introducedIdx {
			metrics.AddNotef("Warning: introduced version %s comes after last_affected version %s", introduced, lastAffected)
		}
	}
}

func processExtractedVersion(version string) string {
	version = strings.Trim(version, ".")
	// Version should contain at least a "." or a number.
	if !strings.ContainsAny(version, ".") && !strings.ContainsAny(version, "0123456789") {
		return ""
	}

	return version
}

var (
	textRangePattern             = regexp.MustCompile(`(?i)(?:([vV]?[0-9][\w.+\-]*)\s+)?(through|before|prior\s+to|earlier\s+than|up\s+to(?:\s+and\s+including)?|fixed\s+in|patched\s+in|resolved\s+in|versions?\s*<=?)\s+(?:versions?\s+)?[vV]?([0-9][\w.+\-]*)`)
	textTrailingInclusivePattern = regexp.MustCompile(`(?i)\b[vV]?([0-9]+(?:\.[0-9a-zA-Z.+\-]+)+)\s+and\s+(?:earlier|before|below|prior|older)\b`)
	textBeforeCommitPattern      = regexp.MustCompile(`(?i)\b(?:before|prior\s+to|fixed\s+in)\s+commits?\s+([0-9a-f]{7,40})\b`)
	textThroughCommitPattern     = regexp.MustCompile(`(?i)\b(?:through|up\s+to|at|in)\s+commits?\s+([0-9a-f]{7,40})\b`)
	textVulnerableCommitPattern  = regexp.MustCompile(`(?i)\b([0-9a-f]{7,40})\s+(?:is\s+vulnerable|l?contains\s+a\b|has\s+a\b)`)
)

func isInclusiveKeyword(kw string) bool {
	kw = strings.ToLower(strings.TrimSpace(kw))
	return kw == "through" || strings.HasPrefix(kw, "up to") || strings.HasSuffix(kw, "<=")
}

// isLikelyGitSHA checks whether a hex string is likely a Git commit hash.
func isLikelyGitSHA(s string) bool {
	if !isHexCommitPrefix(s) {
		return false
	}

	// We guess it's a commit if it contains both at least one decimal digit and a hex letter.
	return strings.ContainsAny(s, "0123456789") && strings.ContainsAny(strings.ToLower(s), "abcdef")
}

func ExtractVersionsFromText(validVersions []string, text string, metrics *models.ConversionMetrics, source models.VersionSource) []models.RangeWithMetadata {
	var versions []models.RangeWithMetadata

	// 1. Check for explicit git commit references in prose (e.g., "before commit 6187a4e").
	for _, m := range textBeforeCommitPattern.FindAllStringSubmatch(text, -1) {
		sha := strings.Trim(m[1], ".")
		if isLikelyGitSHA(sha) {
			versions = append(versions, models.RangeWithMetadata{
				Range:    BuildGitVersionRange("0", "", sha, ""),
				Metadata: models.Metadata{Source: source},
			})
		}
	}
	for _, m := range textThroughCommitPattern.FindAllStringSubmatch(text, -1) {
		sha := strings.Trim(m[1], ".")
		if isLikelyGitSHA(sha) {
			versions = append(versions, models.RangeWithMetadata{
				Range:    BuildGitVersionRange("0", sha, "", ""),
				Metadata: models.Metadata{Source: source},
			})
		}
	}

	// 2. Match leading/infix relative version phrases:
	//  - x.x.x before/through x.x.x
	//  - before/through/prior to/earlier than/up to/fixed in x.x.x
	matches := textRangePattern.FindAllStringSubmatch(text, -1)
	for _, match := range matches {
		introduced := processExtractedVersion(strings.TrimLeft(match[1], "vV"))
		target := processExtractedVersion(match[3])
		if target == "" || isLikelyGitSHA(target) {
			continue
		}

		fixed := ""
		lastaffected := ""
		if isInclusiveKeyword(match[2]) {
			if validVersions != nil {
				var err error
				fixed, err = nextVersion(validVersions, target)
				if err != nil {
					metrics.AddNotef("Failed to determine next version after %s: %s", target, err.Error())
					lastaffected = cleanVersion(target)
					metrics.AddNotef("Using %s as last_affected version instead", lastaffected)
				}
			} else {
				lastaffected = cleanVersion(target)
			}
		} else {
			fixed = cleanVersion(target)
		}

		if introduced == "" && fixed == "" && lastaffected == "" {
			metrics.AddNotef("Failed to match version range from text")
			continue
		}

		if introduced != "" && !HasVersion(validVersions, introduced) {
			metrics.AddNotef("Extracted introduced version %s is not a valid version", introduced)
		}
		if fixed != "" && !HasVersion(validVersions, fixed) {
			metrics.AddNotef("Extracted fixed version %s is not a valid version", fixed)
		}
		if lastaffected != "" && !HasVersion(validVersions, lastaffected) {
			metrics.AddNotef("Extracted last_affected version %s is not a valid version", lastaffected)
		}
		if fixed != "" && lastaffected != "" {
			lastaffected = ""
		}

		vr := BuildVersionRange(introduced, lastaffected, fixed)
		versions = append(versions, models.RangeWithMetadata{
			Range: vr,
			Metadata: models.Metadata{
				Source: source,
			},
		})
	}

	// 3. Match trailing inclusive bounds (e.g., "25.11 and before", "3.0.1 and earlier").
	for _, match := range textTrailingInclusivePattern.FindAllStringSubmatch(text, -1) {
		target := cleanVersion(processExtractedVersion(match[1]))
		if target == "" {
			continue
		}
		fixed := ""
		lastaffected := target
		if validVersions != nil {
			if nextVer, err := nextVersion(validVersions, target); err == nil {
				fixed = nextVer
				lastaffected = ""
			}
		}
		versions = append(versions, models.RangeWithMetadata{
			Range:    BuildVersionRange("0", lastaffected, fixed),
			Metadata: models.Metadata{Source: source},
		})
	}

	// 4. Fallback: commit hash immediately preceding "is vulnerable" / "contains a" (e.g. "stomper 5e2741e is vulnerable").
	if len(versions) == 0 {
		for _, m := range textVulnerableCommitPattern.FindAllStringSubmatch(text, -1) {
			sha := strings.Trim(m[1], ".")
			if isLikelyGitSHA(sha) {
				versions = append(versions, models.RangeWithMetadata{
					Range:    BuildGitVersionRange("0", sha, "", ""),
					Metadata: models.Metadata{Source: source},
				})
			}
		}
	}

	if len(versions) == 0 {
		metrics.AddNotef("Failed to parse versions from text")
		return nil
	}

	return versions
}

func cleanVersion(version string) string {
	// Versions can end in ":" for some reason.
	return strings.TrimRight(version, ":")
}

func DeduplicateAffectedCommits(commits []models.AffectedCommit) []models.AffectedCommit {
	if len(commits) == 0 {
		return []models.AffectedCommit{}
	}
	for i, commit := range commits {
		if commit.Introduced == "" {
			commits[i].Introduced = "0"
		}
	}
	slices.SortStableFunc(commits, models.AffectedCommitCompare)
	uniqueCommits := slices.Compact(commits)

	return uniqueCommits
}

func ExtractVersionsFromCPEs(cve models.NVDCVE, validVersions []string, vpRepoCache *VPRepoCache, metrics *models.ConversionMetrics) []models.RangeWithMetadata {
	versions := []models.RangeWithMetadata{}

	for _, config := range cve.Configurations {
		for _, node := range config.Nodes {
			if node.Operator != "OR" {
				continue
			}

			for _, match := range node.CPEMatch {
				if !match.Vulnerable {
					continue
				}

				introduced := ""
				fixed := ""
				lastaffected := ""
				source := models.VersionSourceCPERange

				if match.VersionStartIncluding != nil {
					introduced = cleanVersion(*match.VersionStartIncluding)
				} else if match.VersionStartExcluding != nil {
					var err error
					introduced, err = nextVersion(validVersions, cleanVersion(*match.VersionStartExcluding))
					if err != nil {
						metrics.AddNotef("%v", err.Error())
					}
				}

				if match.VersionEndExcluding != nil {
					fixed = cleanVersion(*match.VersionEndExcluding)
				} else if match.VersionEndIncluding != nil {
					var err error
					// Infer the fixed version from the next version after.
					fixed, err = nextVersion(validVersions, cleanVersion(*match.VersionEndIncluding))
					if err != nil {
						metrics.AddNotef("%v", err.Error())
						// if that inference failed, we know this version was definitely still vulnerable.
						lastaffected = cleanVersion(*match.VersionEndIncluding)
						metrics.AddNotef("Using %s as last_affected version instead", cleanVersion(*match.VersionEndIncluding))
					}
				}
				CPE, err := ParseCPE(match.Criteria)
				if err != nil {
					continue
				}
				var metadataVersions []string
				if introduced == "" && fixed == "" && lastaffected == "" {
					// See if a last affected version is inferable from the CPE string.
					// In this situation there is no known introduced version.

					if CPE.Part != "a" && CPE.Part != "o" {
						continue
					}
					if slices.Contains([]string{"NA", "ANY"}, CPE.Version) {
						// These are meaningless converting to commits.
						continue
					}
					lastaffected = CPE.Version
					if CPE.Update != "ANY" {
						lastaffected += "-" + CPE.Update
					}
					source = models.VersionSourceCPEString
					// Set introduced to lastaffected to represent a single standalone version.
					// Otherwise, an empty introduced would default to "0" and mark all historical
					// versions as affected.
					introduced = lastaffected
					metadataVersions = []string{lastaffected}
				}

				if introduced == "" {
					if fixed == "" && lastaffected == "" {
						continue
					}
					introduced = "0"
				}

				if introduced != "" && !HasVersion(validVersions, introduced) {
					metrics.AddNotef("Warning: %s is not a valid introduced version", introduced)
				}

				if introduced == "" {
					introduced = "0"
				}

				if fixed != "" && !HasVersion(validVersions, fixed) {
					metrics.AddNotef("Warning: %s is not a valid fixed version", fixed)
				}

				// Get the repositories attached to this CPE
				var associatedRepos []string
				if vpRepoCache != nil {
					vp := VendorProduct{Vendor: CPE.Vendor, Product: CPE.Product}
					if repos, ok := vpRepoCache.Get(vp); ok {
						associatedRepos = repos
					}
				}

				if len(associatedRepos) > 0 {
					for _, repo := range associatedRepos {
						vr := BuildGitVersionRange(introduced, lastaffected, fixed, repo)
						versions = append(versions,
							models.RangeWithMetadata{
								Range: vr,
								Metadata: models.Metadata{
									CPE:      match.Criteria,
									Source:   source,
									Versions: metadataVersions,
								},
							},
						)
					}
				} else {
					vr := BuildVersionRange(introduced, lastaffected, fixed)
					versions = append(versions,
						models.RangeWithMetadata{
							Range: vr,
							Metadata: models.Metadata{
								CPE:      match.Criteria,
								Source:   source,
								Versions: metadataVersions,
							},
						},
					)
				}
			}
		}
	}
	if len(versions) == 0 {
		return nil
	}
	metrics.AddNotef("Extracted versions from CPEs: %v", versions)

	return versions
}

// ExtractVersionInfo extracts version information from a CVE and saves to a VersionInfo struct.
// This is mostly deprecated, but is still used by the PyPi converter.
func ExtractVersionInfo(cve models.NVDCVE, validVersions []string, metrics *models.ConversionMetrics) (v models.VersionInfo) {
	// Extract versions from CPEs.
	for _, config := range cve.Configurations {
		for _, node := range config.Nodes {
			if node.Operator != "OR" {
				continue
			}

			for _, match := range node.CPEMatch {
				if !match.Vulnerable {
					continue
				}

				introduced := ""
				fixed := ""
				lastaffected := ""
				if match.VersionStartIncluding != nil {
					introduced = cleanVersion(*match.VersionStartIncluding)
				} else if match.VersionStartExcluding != nil {
					var err error
					introduced, err = nextVersion(validVersions, cleanVersion(*match.VersionStartExcluding))
					if err != nil {
						metrics.AddNotef("%v", err.Error())
					}
				}

				if match.VersionEndExcluding != nil {
					fixed = cleanVersion(*match.VersionEndExcluding)
				} else if match.VersionEndIncluding != nil {
					var err error
					// Infer the fixed version from the next version after.
					fixed, err = nextVersion(validVersions, cleanVersion(*match.VersionEndIncluding))
					if err != nil {
						metrics.AddNotef("%v", err.Error())
						// if that inference failed, we know this version was definitely still vulnerable.
						lastaffected = cleanVersion(*match.VersionEndIncluding)
						metrics.AddNotef("Using %s as last_affected version instead", cleanVersion(*match.VersionEndIncluding))
					}
				}

				if introduced == "" && fixed == "" && lastaffected == "" {
					// See if a last affected version is inferable from the CPE string.
					// In this situation there is no known introduced version.
					CPE, err := ParseCPE(match.Criteria)
					if err != nil {
						continue
					}
					if CPE.Part != "a" {
						// Skip operating system CPEs.
						continue
					}
					if slices.Contains([]string{"NA", "ANY"}, CPE.Version) {
						// These are meaningless converting to commits.
						continue
					}
					lastaffected = CPE.Version
					if CPE.Update != "ANY" {
						lastaffected += "-" + CPE.Update
					}
				}

				if introduced == "" && fixed == "" && lastaffected == "" {
					continue
				}

				if introduced != "" && !HasVersion(validVersions, introduced) {
					metrics.AddNotef("Warning: %s is not a valid introduced version", introduced)
				}

				if fixed != "" && !HasVersion(validVersions, fixed) {
					metrics.AddNotef("Warning: %s is not a valid fixed version", fixed)
				}

				checkRangeOrder(validVersions, introduced, fixed, lastaffected, metrics)

				// gotVersions = true
				possibleNewAffectedVersion := models.AffectedVersion{
					Introduced:   introduced,
					Fixed:        fixed,
					LastAffected: lastaffected,
				}
				if slices.Contains(v.AffectedVersions, possibleNewAffectedVersion) {
					// Avoid appending duplicates
					continue
				}
				v.AffectedVersions = append(v.AffectedVersions, possibleNewAffectedVersion)
			}
		}
	}

	if len(v.AffectedVersions) == 0 {
		metrics.AddNotef("No versions detected.")
	}

	// Valid versions should only be output if there are errors generating the record
	if len(metrics.Notes) > 0 && len(validVersions) > 0 {
		metrics.AddNotef("Valid versions:")
		for _, version := range validVersions {
			metrics.AddNotef("  - %v", version)
		}
	}

	// Remove any lastaffected versions in favour of fixed versions.
	if v.HasFixedVersions() {
		affectedVersionsWithoutLastAffected := []models.AffectedVersion{}
		for _, av := range v.AffectedVersions {
			if av.LastAffected != "" {
				continue
			}
			affectedVersionsWithoutLastAffected = append(affectedVersionsWithoutLastAffected, av)
		}
		v.AffectedVersions = affectedVersionsWithoutLastAffected
	}

	return v
}

func CPEs(cve models.NVDCVE) []string {
	var cpes []string
	for _, config := range cve.Configurations {
		for _, node := range config.Nodes {
			for _, match := range node.CPEMatch {
				cpes = append(cpes, match.Criteria)
			}
		}
	}

	return cpes
}

// There are some weird and wonderful rules about quoting with strings in CPEs
// See 5.3.2 of NISTIR 7695 for more details
// https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7695.pdf
func RemoveQuoting(s string) (result string) {
	return strings.ReplaceAll(s, "\\", "")
}

// Parse a well-formed CPE string into a struct.
func ParseCPE(formattedString string) (*models.CPEString, error) {
	if !strings.HasPrefix(formattedString, "cpe:") {
		return nil, fmt.Errorf("%q does not have expected 'cpe:' prefix", formattedString)
	}

	wfn, err := naming.UnbindFS(formattedString)

	if err != nil {
		return nil, err
	}

	return &models.CPEString{
		CPEVersion: strings.Split(formattedString, ":")[1],
		Part:       wfn.GetString("part"),
		Vendor:     RemoveQuoting(wfn.GetString("vendor")),
		Product:    RemoveQuoting(wfn.GetString("product")),
		Version:    RemoveQuoting(wfn.GetString("version")),
		Update:     wfn.GetString("update"),
		Edition:    wfn.GetString("edition"),
		Language:   wfn.GetString("language"),
		SWEdition:  wfn.GetString("sw_edition"),
		TargetSW:   wfn.GetString("target_sw"),
		TargetHW:   wfn.GetString("target_hw"),
		Other:      wfn.GetString("other")}, nil
}

func (vp *VendorProduct) UnmarshalText(text []byte) error {
	s := strings.Split(string(text), ":")
	if len(s) != 2 {
		return fmt.Errorf("expected exactly 2 parts, got %d", len(s))
	}
	var err error
	vp.Vendor, err = url.QueryUnescape(s[0])
	if err != nil {
		return err
	}
	vp.Product, err = url.QueryUnescape(s[1])
	if err != nil {
		return err
	}

	return nil
}

// MarshalText is a helper for JSON rendering of a map with a struct key.
func (vp VendorProduct) MarshalText() ([]byte, error) {
	return []byte(url.QueryEscape(vp.Vendor) + ":" + url.QueryEscape(vp.Product)), nil
}

func RefAcceptable(ref models.Reference, tagDenyList []string) bool {
	for _, deniedTag := range tagDenyList {
		if slices.Contains(ref.Tags, deniedTag) {
			return false
		}
	}

	return true
}

// Adds the repo to the cache for the Vendor/Product combination if not already present.
// *** Does external calls to verify repos ***
func (c *VPRepoCache) MaybeUpdate(vp *VendorProduct, repo string, httpClient *http.Client) {
	if vp == nil {
		return
	}
	c.Lock()
	defer c.Unlock()

	if slices.Contains(c.m[*vp], repo) {
		return
	}
	// Avoid polluting the cache with existent-but-useless repos.
	if valid, _ := git.ValidRepoAndHasUsableRefs(repo, httpClient); valid {
		c.m[*vp] = append(c.m[*vp], repo)
	}
}

// Removes the repo from the cache for the Vendor/Product combination if already present.
func (c *VPRepoCache) MaybeRemove(vp *VendorProduct, repo string) {
	if vp == nil {
		return
	}
	c.Lock()
	defer c.Unlock()
	if c.m == nil {
		return
	}
	cacheEntry, ok := c.m[*vp]
	if !ok {
		return
	}
	if !slices.Contains(cacheEntry, repo) {
		return
	}
	i := slices.Index(cacheEntry, repo)
	if i == -1 {
		return
	}
	// If there is only one entry, delete the entry cache entry.
	if len(cacheEntry) == 1 {
		delete(c.m, *vp)
		return
	}
	cacheEntry = slices.Delete(cacheEntry, i, i+1)
	c.m[*vp] = cacheEntry
}

func (c *VPRepoCache) Initialize(vpMap VendorProductToRepoMap) {
	c.Lock()
	defer c.Unlock()
	c.m = vpMap
}

// Examines repos and tries to convert versions to commits by treating them as Git tags.
// Takes a CVE ID string (for logging), VersionInfo with AffectedVersions and
// typically no AffectedCommits and attempts to add AffectedCommits (including Fixed commits) where there aren't any.
// Refuses to add the same commit to AffectedCommits more than once.
func VersionInfoToCommits(v *models.VersionInfo, repos []string, cache git.RepoTagsCache, metrics *models.ConversionMetrics, httpClient *http.Client) {
	// versions is a VersionInfo with AffectedVersions and typically no AffectedCommits
	// v is a VersionInfo with AffectedCommits (containing Fixed commits) included
	for _, repo := range repos {
		normalizedTags, err := git.NormalizeRepoTags(repo, cache, httpClient)
		if err != nil {
			if git.IsRateLimit(err) {
				metrics.SetError(err)
				return
			}
			metrics.AddNotef("Failed to normalize tags %s %s", repo, err)

			continue
		}
		for _, av := range v.AffectedVersions {
			metrics.AddNotef("Attempting version resolution for %s in %s", av, repo)
			introducedEquivalentCommit := ""
			if av.Introduced != "" && av.Introduced != "0" {
				ac, err := git.VersionToAffectedCommit(av.Introduced, repo, models.Introduced, normalizedTags)
				if err != nil {
					metrics.AddNotef("Failed to get a Git commit for introduced version %s %s", repo, av.Introduced)
				} else {
					metrics.AddNotef("Successfully derived commit %s for introduced version %s", ac, av.Introduced)
					introducedEquivalentCommit = ac.Introduced
				}
			}
			if av.Introduced == "0" {
				introducedEquivalentCommit = "0"
			}
			// Only try and convert fixed versions to commits via tags if there aren't any Fixed commits already.
			// ExtractVersionInfo() opportunistically returns
			// AffectedCommits (with Fixed commits) when the CVE has appropriate references, and assuming these references are indeed
			// Fixed commits, they're also assumed to be more precise than what may be derived from tag to commit mapping.
			fixedEquivalentCommit := ""
			if v.HasFixedCommits(repo) && av.Fixed != "" && len(v.AffectedVersions) == 1 {
				fixedEquivalentCommit = v.FixedCommits(repo)[0]
				metrics.AddNotef("Using preassumed fixed commits instead of deriving from fixed version %s", av.Fixed)
			} else if av.Fixed != "" {
				ac, err := git.VersionToAffectedCommit(av.Fixed, repo, models.Fixed, normalizedTags)
				if err != nil {
					metrics.AddNotef("Failed to get a Git commit for fixed version %s %s", repo, av.Fixed)
				} else {
					metrics.AddNotef("Successfully derived commit %s for fixed version %s", ac, av.Fixed)
					fixedEquivalentCommit = ac.Fixed
				}
			}
			// Only try and convert last_affected versions to commits via tags if there aren't any Fixed commits already (to maintain schema compliance).
			// ExtractVersionInfo() opportunistically returns
			// AffectedCommits (with Fixed commits) when the CVE has appropriate references.
			lastAffectedEquivalentCommit := ""
			if !v.HasFixedCommits(repo) && av.LastAffected != "" {
				ac, err := git.VersionToAffectedCommit(av.LastAffected, repo, models.LastAffected, normalizedTags)
				if err != nil {
					metrics.AddNotef("Failed to get a Git commit for last_affected version %s %s", repo, av.LastAffected)
				} else {
					metrics.AddNotef("Successfully derived commit %s for last_affected version %s", ac, av.LastAffected)
					lastAffectedEquivalentCommit = ac.LastAffected
				}
			}
			// Assemble a single AffectedCommit from what was resolved, iff it
			// doesn't result in a half-resolved (false positive-causing)
			// situation with a successfully resolved introduced version and an
			// unsuccessfully resolved fixed or last_affected version.
			ac := models.AffectedCommit{}
			if fixedEquivalentCommit != "" || lastAffectedEquivalentCommit != "" {
				ac.SetRepo(repo)
				if introducedEquivalentCommit != "" {
					ac.SetIntroduced(introducedEquivalentCommit)
				}
				ac.SetFixed(fixedEquivalentCommit)
				ac.SetLastAffected(lastAffectedEquivalentCommit)
			}
			if ac == (models.AffectedCommit{}) {
				// Nothing resolved, move on to the next AffectedVersion
				metrics.AddNotef("Sufficient resolution not possible for %s %s", repo, av)
				continue
			}
			if ac.InvalidRange() {
				metrics.AddNotef("Invalid range for %s %s", repo, ac)
				continue
			}
			if v.Duplicated(ac) {
				metrics.AddNotef("Duplicate commit for %s %s", repo, ac)
				continue
			}
			v.AffectedCommits = append(v.AffectedCommits, ac)
		}
	}
}

// Examines the CVE references for a CVE and derives repos for it, optionally caching it.
// *** Does external calls to verify repos ***
func ReposFromReferences(cache *VPRepoCache, vp *VendorProduct, refs []models.Reference, tagDenyList []string, repoTagsCache git.RepoTagsCache, metrics *models.ConversionMetrics, httpClient *http.Client) (repos []string) {
	for _, ref := range refs {
		// If any of the denylist tags are in the ref's tag set, it's out of consideration.
		if !RefAcceptable(ref, tagDenyList) {
			cache.MaybeRemove(vp, ref.URL)
			metrics.AddNotef("Disregarding %q due to a denied tag in %q", ref.URL, ref.Tags)

			continue
		}
		repo, err := Repo(ref.URL)
		if err != nil {
			// Failed to parse as a valid repo.
			continue
		}

		if repoTagsCache != nil && repoTagsCache.IsInvalid(repo) {
			continue
		}
		origRepo := repo
		// Check if the repo URL has changed (e.g. via redirect)
		canonicalRepo, err := git.FindCanonicalLink(repo, httpClient, repoTagsCache)
		if err == nil {
			repo = canonicalRepo
		} else {
			metrics.AddNotef("Failed to find canonical link for %s: %v", repo, err)
			if git.IsRateLimit(err) {
				metrics.SetError(err)
				return nil
			}
		}

		if slices.Contains(repos, repo) {
			continue
		}
		// Check if the redirected canonical repo was previously found to be bad.
		if repo != origRepo && repoTagsCache != nil && repoTagsCache.IsInvalid(repo) {
			continue
		}
		// If the reference is a commit URL, the repo is inherently useful (but only if the repo still ultimately works).
		_, _, _, err = Commit(ref.URL, httpClient, repoTagsCache)
		if git.IsRateLimit(err) {
			metrics.SetError(err)
			return nil
		}
		// If it's any other repo-shaped URL, it's only useful if it has tags.
		if isValid, _ := validateRepo(repo, err == nil, repoTagsCache, httpClient); !isValid {
			continue
		}
		repos = append(repos, repo)
		// cache.MaybeUpdate(vp, repo) // TODO: fix this so that only relevant repos to the project are added to cache
	}
	if len(repos) == 0 {
		return repos
	}

	return repos
}

// Examines the CVE references for a CVE and derives repos for it, optionally caching it.
func ReposFromReferencesCVEList(refs []models.Reference, tagDenyList []string, metrics *models.ConversionMetrics) (repos []string) {
	for _, ref := range refs {
		// If any of the denylist tags are in the ref's tag set, it's out of consideration.
		if !RefAcceptable(ref, tagDenyList) {
			metrics.AddNotef("Disregarding %q due to a denied tag in %q", ref.URL, ref.Tags)
			continue
		}
		// if it ends with .md it is likely a researcher repo and _currently_ useless.
		if strings.HasSuffix(ref.URL, ".md") {
			continue
		}
		repoURL := strings.ToLower(ref.URL)
		repo, err := Repo(repoURL)
		if err != nil {
			// Failed to parse as a valid repo.
			continue
		}
		if slices.Contains(repos, repo) {
			continue
		}

		repos = append(repos, repo)
	}
	if len(repos) == 0 {
		metrics.AddNotef("Failed to identify any repos using references")
	} else {
		metrics.AddNotef("Derived %q (no CPEs) using references", repos)
	}

	return repos
}

func validateRepo(repo string, isCommit bool, cache git.RepoTagsCache, httpClient *http.Client) (bool, error) {
	if cache != nil {
		if tagsMap, ok := cache.Get(repo); ok {
			if isCommit {
				return true, nil
			}

			return len(tagsMap.Tag) > 0 || len(tagsMap.NormalizedTag) > 0, nil
		}
		if cache.IsInvalid(repo) {
			return false, errors.New("repo previously found to be invalid")
		}
		tags, err := git.RepoTags(repo, cache, httpClient)
		if err != nil {
			return false, err
		}

		return isCommit || len(tags) > 0, nil
	}
	var valid bool
	var err error
	if isCommit {
		valid, err = git.ValidRepo(repo, httpClient)
	} else {
		valid, err = git.ValidRepoAndHasUsableRefs(repo, httpClient)
	}

	return valid, err
}
